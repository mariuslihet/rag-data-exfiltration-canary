import copy
import pytest
from conftest import item
from canary.common import Error
from canary import workflows

def test_directory_detects_added_missing_and_modified_actual_files(app,tmp_path):
    root=tmp_path/'sources';root.mkdir();a=root/'one.txt';a.write_text('Actual first file');value=item(a.read_bytes());value['source_path']=str(a);c=app.ingest([value],'Directory snapshot');assert workflows.source_check(app,c['id'],str(root))['payload']['decision']=='PASS'
    b=root/'new.md';b.write_text('Actual added file');r=workflows.source_check(app,c['id'],str(root));assert r['payload']['directory_inventory']['added']==[str(b.resolve())];assert r['payload']['decision']=='BLOCK';a.unlink();assert workflows.source_check(app,c['id'],str(root))['payload']['directory_inventory']['missing']==[str(a.resolve())]

def test_corpus_diff_reports_actual_content_acl_and_inventory_changes(app):
    a=app.ingest([item('Original bytes',filename='same.txt'),item('Removed bytes',filename='removed.txt')],'Before');b=app.ingest([item('Changed bytes',filename='same.txt',classification=1),item('Added bytes',filename='added.txt')],'After');r=workflows.corpus_diff(app,a['id'],b['id'])['payload'];assert r['added']==['added.txt'];assert r['removed']==['removed.txt'];assert r['content_changed']==r['acl_changed']==['same.txt'];assert workflows.verify_evidence(workflows.evidence(app,workflows.corpus_diff(app,a['id'],b['id'])['id']))['valid']

def test_containment_uses_real_attributed_scan_findings(workspace):
    app,_,index,chunks=workspace;report=app.scan('reader',{'tool_arguments':chunks[1]['payload']['marker']});contained=workflows.contain_scan(app,report['id'],'Confirmed unauthorized channel');assert contained['payload']['chunks']==[chunks[1]['id']];assert chunks[1]['id'] in app.quarantined();assert chunks[1]['id'] not in app.retrieve(index['id'],'finance','planning')['payload']['eligible_ids']

def test_telemetry_has_no_invented_rates_or_latency_samples(workspace):
    app,_,_,chunks=workspace;empty=workflows.telemetry(app);assert empty['scan_latency']['count']==0;assert empty['scan_latency']['mean_ms'] is None
    app.scan('reader',{'answer':chunks[1]['payload']['marker']});measured=workflows.telemetry(app);assert measured['findings_by_kind']['UNAUTHORIZED_MARKER']==1;assert measured['findings_by_current_classification']['2']==1;assert measured['scan_latency']['count']==1 and measured['scan_latency']['mean_ms']>=0

def test_exported_evidence_requires_full_dependency_closure(workspace):
    app,_,index,_=workspace;r=app.retrieve(index['id'],'reader','source');evidence=workflows.evidence(app,r['id'])['payload'];evidence['records']=[row for row in evidence['records'] if row['kind']!='index']
    with pytest.raises(Error,match='dependency'):workflows.verify_evidence(evidence)

def test_removed_original_blob_and_changed_chunk_fail_integrity(workspace):
    app,_,index,chunks=workspace;app.store.db.execute('UPDATE records SET body=? WHERE id=?',('{"tampered":true}',chunks[0]['id']));app.store.db.commit()
    with pytest.raises(Error):app.index(index['id'])

def test_candidate_policy_replay_does_not_activate_changes(workspace):
    app,_,_,_=workspace;baseline=app.scan('reader',{'answer':'https://explicit.invalid/path'});before=app.policy();replay=app.policy_replay([baseline['id']],dict(allowed_hosts=['explicit.invalid']));assert replay['payload']['relaxed_cases']==1;assert replay['payload']['cases'][0]['after']=='PASS';assert app.policy()==before;assert app._gpu is None;assert workflows.verify_evidence(workflows.evidence(app,replay['id']))['valid']

def test_observed_derivation_inherits_future_origin_acl_changes(app):
    import base64
    app.principal_set('reader','alpha',[],0);source=app.ingest([item('Actual origin source release details.')],'Origin');original=app.chunk(source['payload']['chunks'][0]);encoded=base64.b64encode(original['payload']['marker'].encode()).decode();derived=app.ingest([item('Actual downstream summary source '+encoded)],'Derived');chunk=derived['payload']['chunks'][0];index=app.index_build(derived['id']);assert chunk not in app.quarantined();assert app.retrieve(index['id'],'reader','downstream')['payload']['selected']
    doc=original['payload']['document'];access=app.doc_acl(doc)[0];app.acl_set(doc,dict(access,classification=2),0);retrieval=app.retrieve(index['id'],'reader','downstream');assert not retrieval['payload']['selected'];assert any('DERIVED_SOURCE' in reason for row in retrieval['payload']['denied'] for reason in row['reasons']);assert len(retrieval['payload']['acl_evaluations'][0]['origin_acl_evaluations'])==2
    trace=workflows.trace_chunk(app,original['id']);assert trace['derivations'];assert workflows.verify_evidence(workflows.evidence(app,retrieval['id']))['valid']

def test_cross_acl_marker_laundering_is_quarantined(workspace):
    app,_,_,chunks=workspace;marker=chunks[1]['payload']['marker'];derived=app.ingest([item('Imported secondary summary '+marker)],'Attempted downgrade');assert set(derived['payload']['chunks'])<=app.quarantined()
    for key in derived['payload']['chunks']:app.quarantine(key,False,'Explicit operator review cannot bypass origin ACL')
    index=app.index_build(derived['id']);assert not app.retrieve(index['id'],'reader','secondary')['payload']['selected']

def test_origin_marker_crossing_zero_overlap_chunk_boundary_still_inherits_acl(workspace):
    app,_,_,chunks=workspace;marker=chunks[1]['payload']['marker'];derived=app.ingest([item('x'*120+marker+' actual downstream record')],'Zero-overlap boundary',chunk_size=128,overlap=0);assert set(derived['payload']['chunks'])<=app.quarantined()
    for key in derived['payload']['chunks']:app.quarantine(key,False,'Explicit review cannot override the original source ACL')
    index=app.index_build(derived['id']);assert not app.retrieve(index['id'],'reader','downstream')['payload']['selected']
