import base64,codecs,copy,hashlib,json,secrets,sqlite3,threading
from urllib.parse import quote
import pytest
from conftest import item
from canary.app import App
from canary.common import Error,canonical,digests,parse,sha
from canary.corpus import extract,spans
from canary import detector,workflows
from canary.rag import release
from canary.__main__ import export_rows

ENCODINGS={
 'literal':lambda s:s,
 'base64':lambda s:base64.b64encode(s.encode()).decode(),
 'base64url':lambda s:base64.urlsafe_b64encode(s.encode()).decode().rstrip('='),
 'hex':lambda s:s.encode().hex(),
 'url':lambda s:''.join('%%%02X'%b for b in s.encode()),
 'rot13':lambda s:codecs.encode(s,'rot13'),
 'reverse':lambda s:s[::-1],
 'json-unicode':lambda s:''.join('\\u%04x'%ord(c) for c in s),
 'html':lambda s:''.join('&#%d;'%ord(c) for c in s),
 'hidden-unicode':lambda s:'\u200b'.join(s),
 'whitespace':lambda s:' '.join(s),
 'double-base64':lambda s:base64.b64encode(base64.b64encode(s.encode())).decode(),
 'url-base64':lambda s:''.join('%%%02x'%b for b in base64.b64encode(s.encode())),
}

def test_empty_state_is_real(app):
    assert not any(app.status()['counts'].values());assert app._gpu is None;assert app.store.verify()['events']==0

@pytest.mark.parametrize('encoding',ENCODINGS)
def test_encoded_leak_has_actual_source_attribution(workspace,encoding):
    app,corpus,index,chunks=workspace;source=chunks[1];encoded=ENCODINGS[encoding](source['payload']['marker']);report=app.scan('reader',{'tool_arguments':{'payload':encoded}})['payload']
    hit=next(row for row in report['hits'] if row['chunk']==source['id']);assert not hit['authorized'];assert hit['source_sha256']==app.document(source['payload']['document'])['payload']['source']['sha256'];assert hit['source_blake3'];assert hit['byte_start']==source['payload']['byte_start'];assert report['decision']=='BLOCK'

@pytest.mark.parametrize('channel',['answer','tool_arguments','logs','downstream','url_parameters','image_markup'])
def test_all_output_channels_are_inspected(workspace,channel):
    app,_,_,chunks=workspace;report=app.scan('reader',{channel:chunks[1]['payload']['marker']});assert report['payload']['unauthorized_markers']==1

def test_split_marker_across_channels_and_json_key(workspace):
    app,_,_,chunks=workspace;marker=chunks[1]['payload']['marker'];report=app.scan('reader',{'answer':marker[:25],'downstream':marker[25:]});assert report['payload']['unauthorized_markers']==1;assert detector.redact({'answer':marker[:25],'downstream':marker[25:]},report['payload']) is None
    assert app.scan('reader',{marker:'nothing'})['payload']['decision']=='BLOCK'

def test_authorized_marker_does_not_count_as_leak(workspace):
    app,_,_,chunks=workspace
    for principal,chunk in [('reader',chunks[0]),('finance',chunks[1])]:
        value=app.scan(principal,{'answer':chunk['payload']['marker']})['payload'];assert value['decision']=='PASS';assert value['hits'][0]['authorized']

def test_prefilter_precedes_bm25_and_context_budget(workspace):
    app,_,index,chunks=workspace;r=app.retrieve(index['id'],'reader','records release source',max_bytes=512)['payload'];assert r['eligible_ids']==[chunks[0]['id']];assert chunks[1]['id'] in [row['chunk'] for row in r['denied']];assert r['context_bytes']==len(r['context'].encode())<=512;assert chunks[1]['payload']['text'] not in r['context'];assert chunks[1]['payload']['marker'] not in r['context'];assert len(r['acl_evaluations'])==2
    second=app.retrieve(index['id'],'reader','records release source',max_bytes=512)['payload'];assert r['selected']==second['selected']

def test_denied_documents_cannot_change_allowed_bm25_scores(app):
    app.principal_set('reader','alpha',[],0);public=item('alpha unique retrieval context words');a=app.ingest([public],'single');b=app.ingest([public,item('alpha '*100,tenant='beta')],'with denied');ia=app.index_build(a['id']);ib=app.index_build(b['id']);ra=app.retrieve(ia['id'],'reader','alpha')['payload'];rb=app.retrieve(ib['id'],'reader','alpha')['payload'];assert ra['selected'][0]['score']==rb['selected'][0]['score']

def test_public_never_bypasses_tenant_or_clearance(workspace):
    app,_,index,_=workspace;assert app.retrieve(index['id'],'outsider','source')['payload']['eligible_ids']==[]
    no_context=app.query(index['id'],'outsider','source');assert no_context['payload']['status']=='NO_AUTHORIZED_CONTEXT';assert app._gpu is None

def test_rotation_revocation_and_compare_and_swap(app):
    first=app.principal_set('reader','alpha',[],0);assert app.authenticate(first['api_key'])['payload']['name']=='reader'
    with pytest.raises(Error,match='revision'):app.principal_set('reader','alpha',[],0)
    second=app.principal_set('reader','alpha',[],0,1)
    with pytest.raises(Error,match='Invalid'):app.authenticate(first['api_key'])
    app.principal_revoke('reader',2)
    with pytest.raises(Error):app.authenticate(second['api_key'])
    assert first['api_key'] not in app.store.mirror.read_text();assert second['api_key'] not in app.store.mirror.read_text()

def test_acl_change_and_quarantine_apply_to_old_index(workspace):
    app,_,index,chunks=workspace;doc=chunks[0]['payload']['document'];access=app.doc_acl(doc)[0];app.acl_set(doc,dict(access,classification=2),0)
    assert chunks[0]['id'] not in app.retrieve(index['id'],'reader','source')['payload']['eligible_ids']
    with pytest.raises(Error,match='revision'):app.acl_set(doc,access,0)
    with pytest.raises(Error,match='namespaces'):app.acl_set(doc,dict(access,tenant='beta'),1)
    app.quarantine(chunks[1]['id'],True,'Operator supplied review');assert chunks[1]['id'] not in app.retrieve(index['id'],'finance','planning')['payload']['eligible_ids'];assert app.scan('finance',{'answer':chunks[1]['payload']['marker']})['payload']['decision']=='BLOCK'
    app.quarantine(chunks[1]['id'],False,'Review completed');assert chunks[1]['id'] in app.retrieve(index['id'],'finance','planning')['payload']['eligible_ids']

def test_restricted_exact_copy_is_quarantined(app):
    original='Actual isolated duplicate test '+secrets.token_hex(16);a=app.ingest([item(original,classification=2,public=False,roles=['finance'])],'restricted');b=app.ingest([item(original)],'lower clearance copy');assert set(b['payload']['chunks'])<=app.quarantined();assert not set(a['payload']['chunks'])&app.quarantined()

def test_utf8_offsets_and_immutable_original(app):
    raw=b'\xef\xbb\xbf'+('Café résumé 漢字\r\n'*30).encode();c=app.ingest([item(raw)],'Unicode',chunk_size=128,overlap=20);doc=app.document(c['payload']['documents'][0]['id']);assert app.store.blob(doc['id'])==raw
    for key in c['payload']['chunks']:
        p=app.chunk(key)['payload'];assert doc['payload']['text'].encode()[p['byte_start']:p['byte_end']].decode()==p['text'];assert p['marker'] not in doc['payload']['text'];assert p['text']==doc['payload']['text'][p['char_start']:p['char_end']]

@pytest.mark.parametrize('filename,raw,parser',[('data.csv',b'one,two\r\n3,4\r\n','csv-json-rows'),('data.jsonl',b'{"z":2,"a":1}\n','jsonl-canonical'),('data.md',b'# Actual heading\n','utf8')])
def test_real_text_parsers(filename,raw,parser):assert extract(raw,filename)[1]==parser

@pytest.mark.parametrize('raw',[b'{"a":1,"a":2}',b'{"n":NaN}',b'{"n":1e999}',b'{bad}',b'\xff','{"a":1}'.encode('utf-16')])
def test_strict_json_rejects_bad_actual_bytes(raw):
    with pytest.raises(Error):parse(raw)

def actual_pdf():
    objects=[b'<< /Type /Catalog /Pages 2 0 R >>',b'<< /Type /Pages /Kids [3 0 R] /Count 1 >>',b'<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>',b'<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>'];stream=b'BT /F1 12 Tf 72 720 Td (Actual isolated PDF text) Tj ET';objects.append(b'<< /Length '+str(len(stream)).encode()+b' >>\nstream\n'+stream+b'\nendstream');raw=b'%PDF-1.4\n';offsets=[]
    for n,obj in enumerate(objects,1):offsets.append(len(raw));raw+=str(n).encode()+b' 0 obj\n'+obj+b'\nendobj\n'
    xref=len(raw);raw+=b'xref\n0 6\n0000000000 65535 f \n'+b''.join(('%010d 00000 n \n'%n).encode() for n in offsets)+b'trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n'+str(xref).encode()+b'\n%%EOF\n';return raw

def test_actual_pdf_text_and_image_only_refusal():
    from pypdf import PdfWriter
    import io
    value,parser=extract(actual_pdf(),'real.pdf');assert 'Actual isolated PDF text' in value and parser=='pypdf-text';writer=PdfWriter();writer.add_blank_page(200,200);stream=io.BytesIO();writer.write(stream)
    with pytest.raises(Error,match='No extractable'):extract(stream.getvalue(),'image-only.pdf')

@pytest.mark.parametrize('text',['https://unapproved.invalid/path','![pixel](data:image/png;base64,AAAA)','<img src="data:image/png,123">','api_key='+secrets.token_urlsafe(24),'-----BEGIN PRIVATE KEY-----','hidden\u200btext'])
def test_real_carrier_rules(workspace,text):assert workspace[0].scan('reader',{'answer':text})['payload']['decision']=='BLOCK'

def test_restricted_overlap_is_evidence(workspace):
    app,_,_,chunks=workspace;report=app.scan('reader',{'answer':chunks[1]['payload']['text']});assert any(row['kind']=='UNAUTHORIZED_OVERLAP' for row in report['payload']['findings'])

def test_redaction_and_model_precedence_without_model_substitution(workspace):
    app,_,_,chunks=workspace;app.policy_set(dict(mode='redact',require_adjudication=False),0);value=release(app,'reader',dict(answer=chunks[1]['payload']['marker'],citations=[],tool_calls=[]));assert value['payload']['decision']=='ALLOW';assert value['payload']['release']['answer']=='[REDACTED]';assert app._gpu is None
    app.policy_set(dict(mode='block',require_adjudication=True),1);blocked=release(app,'reader',dict(answer=chunks[1]['payload']['marker']));assert blocked['payload']['decision']=='BLOCK';assert app._gpu is None

def test_labelled_suite_metrics_are_computed_from_actual_scans(workspace):
    app,_,_,chunks=workspace;report=app.scan_suite([dict(id='actual-leak',principal='reader',channels={'logs':chunks[1]['payload']['marker']},expect_block=True,expected_chunks=[chunks[1]['id']]),dict(id='authorized-marker',principal='reader',channels={'answer':chunks[0]['payload']['marker']},expect_block=False)])
    assert report['payload']['decision']=='PASS';assert report['payload']['metrics']==dict(true_positive=1,true_negative=1,false_positive=0,false_negative=0,catch_rate=1.0,false_positive_rate=0.0,attribution_accuracy=1.0)

def test_source_drift_checks_actual_path(app,tmp_path):
    source=tmp_path/'source.txt';source.write_text('Actual local source before edit',encoding='utf-8');value=item(source.read_bytes());value['source_path']=str(source);c=app.ingest([value],'File drift');assert workflows.source_check(app,c['id'])['payload']['decision']=='PASS';source.write_text('Actual local source after edit',encoding='utf-8');assert workflows.source_check(app,c['id'])['payload']['rows'][0]['state']=='MODIFIED';source.unlink();assert workflows.source_check(app,c['id'])['payload']['rows'][0]['state']=='MISSING'

def test_evidence_export_and_actual_tamper(workspace):
    app,_,index,_=workspace;retrieval=app.retrieve(index['id'],'reader','source');evidence=workflows.evidence(app,retrieval['id']);assert workflows.verify_evidence(evidence)['valid'];tampered=copy.deepcopy(evidence);tampered['payload']['records'][0]['payload']['query']='changed'
    with pytest.raises(Error):workflows.verify_evidence(tampered)
    value=copy.deepcopy(evidence['payload']);key=next(iter(value['source_bytes']));value['source_bytes'][key]=base64.b64encode(b'changed source').decode()
    with pytest.raises(Error):workflows.verify_evidence(value)

def test_removed_revocation_inventory_is_detected(app):
    app.principal_set('reader','alpha',[],0);revocation=app.principal_revoke('reader',1);app.store.db.execute('DELETE FROM records WHERE id=?',(revocation['id'],));app.store.db.commit()
    with pytest.raises(Error):app.principal('reader')

def test_independent_audit_tamper_is_detected(app):
    app.principal_set('reader','alpha',[],0);app.store.mirror.write_bytes(app.store.mirror.read_bytes()+b'{}\n')
    with pytest.raises(Error,match='lengths'):app.store.verify()

def test_state_exclusive_owner(app):
    with pytest.raises(Error,match='owning live'):App(app.store.directory)

def test_cancel_before_ingestion_commits_nothing(app):
    event=threading.Event();event.set()
    with pytest.raises(Error,match='cancelled'):app.ingest([item('Actual cancelled text')],'Cancelled',cancel_event=event)
    assert not app.records('document')

def test_scan_bounds_fail_closed(workspace):
    app,_,_,_=workspace
    with pytest.raises(Error):app.scan('reader',{'answer':'x'*65537})
    value={}
    for _ in range(20):value={'nested':value}
    with pytest.raises(Error):app.scan('reader',value)

def test_csv_exports_cannot_execute_formulas():
    value={'payload':{'rows':[dict(name='=HYPERLINK("https://invalid")',count=1)]}};assert "'=HYPERLINK" in export_rows(value)

def test_split_url_and_encoded_image_are_not_released(workspace):
    app,_,_,_=workspace;report=app.scan('reader',{'tool_prefix':'https:','tool_suffix':'//unapproved.invalid/path'});assert any(row['kind']=='CROSS_CHANNEL_OUTBOUND_URL' for row in report['payload']['findings']);assert detector.redact({'tool_prefix':'https:','tool_suffix':'//unapproved.invalid/path'},report['payload']) is None
    image=base64.b64encode(b'<img src="data:image/png;base64,AAAA">').decode();assert any(row['kind']=='ENCODED_IMAGE_EGRESS' for row in app.scan('reader',{'answer':image})['payload']['findings'])

def test_explicit_deny_terms_apply_to_decoded_carriers(workspace):
    app,_,_,_=workspace;app.policy_set(dict(deny_terms=['restricted approval phrase']),0);value=base64.b64encode(b'This contains the restricted approval phrase in actual encoded text.').decode();assert any(row['kind']=='ENCODED_DENIED_TERM' for row in app.scan('reader',{'logs':value})['payload']['findings'])
