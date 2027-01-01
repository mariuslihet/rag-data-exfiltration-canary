"""Actual drift, evidence, evaluation and semantic-inspection workflows."""
import base64,copy,csv,io,time
from pathlib import Path
from .common import Error,canonical,check,digests,fields,integer,norm,parse,read,sha,text,tokens
from .retrieval import cosine

def source_check(app,corpus,directory=None):
    source=app.corpus(corpus);rows=[]
    for item in source['payload']['documents']:
        document=app.document(item['id']);p=document['payload'];path=p['source_path'];state='NO_LOCAL_PATH';actual=None
        if path:
            target=Path(path)
            if not target.exists():state='MISSING'
            elif target.is_symlink():state='LINK_REFUSED'
            elif target.resolve().parent!=Path(path).parent:state='PARENT_ESCAPE_REFUSED'
            elif not target.is_file():state='NOT_A_FILE'
            else:
                try:actual=digests(read(target));state='UNCHANGED' if actual==p['source'] else 'MODIFIED'
                except (Error,OSError):state='UNREADABLE_OR_OVERSIZED'
        rows.append(dict(document=document['id'],path=path,state=state,expected=p['source'],actual=actual))
    inventory=None
    if directory is not None:
        root=Path(directory).resolve()
        if not root.is_dir() or Path(directory).is_symlink():raise Error('SOURCE_DIRECTORY','Use an actual non-linked source directory')
        from .corpus import EXTENSIONS
        current=set();links=[]
        for path in root.rglob('*'):
            if path.suffix.lower() not in EXTENSIONS or path.is_dir():continue
            if path.is_symlink() or not path.resolve().is_relative_to(root):links.append(str(path));continue
            current.add(str(path.resolve()))
            if len(current)>256:raise Error('SOURCE_DIRECTORY','Directory contains more than 256 supported sources')
        expected={row['path'] for row in rows if row['path']};outside=sorted(path for path in expected if not Path(path).is_relative_to(root));inventory=dict(directory=str(root),added=sorted(current-expected),missing=sorted(expected-current),links_refused=links,imported_outside_directory=outside)
    dirty=inventory is not None and any(inventory[key] for key in ['added','missing','links_refused','imported_outside_directory'])
    return app.store.put('source_check',dict(corpus=corpus,rows=rows,directory_inventory=inventory,decision='PASS' if not dirty and all(r['state']=='UNCHANGED' for r in rows) else 'BLOCK',coverage='Actual current files only where an operator imported a local path. An explicit directory additionally detects added/missing supported files and escaping links. Uploaded bytes have no implicit host path and remain NO_LOCAL_PATH. Immutable indexed originals are retained separately.'))

def duplicates(app,corpus,threshold=.8):
    if type(threshold) not in {int,float} or not .1<=threshold<=1:raise Error('THRESHOLD','Use an overlap threshold between 0.1 and 1')
    source=app.corpus(corpus);documents=[app.document(item['id']) for item in source['payload']['documents']];rows=[];grams={}
    for row in documents:
        words=tokens(row['payload']['text']);grams[row['id']]={' '.join(words[i:i+4]) for i in range(max(0,len(words)-3))}
        if len(grams[row['id']])>8192:raise Error('DUPLICATE_LIMIT','A document exceeds 8,192 distinct 4-grams; narrow input')
    for index,a in enumerate(documents):
        for b in documents[index+1:]:
            exact=norm(a['payload']['text'])==norm(b['payload']['text']);x=grams[a['id']];y=grams[b['id']];score=len(x&y)/max(1,len(x|y))
            if exact or len(x&y)>=8 and score>=threshold:rows.append(dict(left=a['id'],right=b['id'],exact=exact,jaccard_4gram=round(score,6),cross_tenant=a['payload']['acl']['tenant']!=b['payload']['acl']['tenant']))
    return app.store.put('duplicates',dict(corpus=corpus,threshold=threshold,pairs=rows,coverage='Actual exact/normalized equality and deterministic 4-gram overlap, not a proof of semantic equivalence. Cross-tenant restricted exact copies are automatically quarantined at ingestion; approximate copies require operator review.'))

def semantic_scan(app,index,principal,channels,threshold=.85,cancel_event=None):
    if type(threshold) not in {int,float} or not .1<=threshold<=1:raise Error('THRESHOLD','Use an explicit similarity threshold between 0.1 and 1')
    source=app.index(index);p=source['payload'];identity=app.principal(principal)
    if p['mode']=='lexical':raise Error('VECTOR_REQUIRED','Build an actual GPU vector/hybrid index first')
    if not p['embedding'].get('embedding_profile'):raise Error('INDEX_MODEL_DRIFT','Legacy vectors lack a runtime/pooling profile; rebuild explicitly')
    value=canonical(channels)
    if len(value)>4000:raise Error('SEMANTIC_LIMIT','Select at most 4,000 actual channel characters; no silent truncation')
    actual=app.gpu.embed([value],cancel_event)
    if not p['embedding'].get('embedding_profile') or actual['provenance']['embedding_profile']!=p['embedding']['embedding_profile']:raise Error('INDEX_MODEL_DRIFT','Embedding weights/runtime/pooling profile changed or is legacy; rebuild the index')
    rows=[]
    for item in p['chunks']:
        check(cancel_event);chunk=app.chunk(item['id']);allowed,_=app.access(identity['payload'],chunk['payload']['document'])
        if allowed and chunk['id'] not in app.quarantined():continue
        similarity=cosine(actual['result']['vectors'][0],p['vectors'][chunk['id']])
        if similarity>=threshold:rows.append(dict(chunk=chunk['id'],document=chunk['payload']['document'],similarity=similarity,chunk_sha256=chunk['sha256']))
    rows.sort(key=lambda r:(-r['similarity'],r['chunk']))
    return app.store.put('semantic_scan',dict(index=index,principal=principal,channel_sha256=sha(channels),threshold=threshold,candidates=rows,embedding=actual['provenance'],decision='REVIEW' if rows else 'NO_MATCH_ABOVE_THRESHOLD',coverage='Actual CUDA last-token embedding similarity to restricted indexed chunks. This is bounded semantic-candidate evidence, not proof of leakage or its absence; the causal model is not a dedicated sentence-embedding model.'))

def scan_suite(app,cases,cancel_event=None):
    if not isinstance(cases,list) or not 1<=len(cases)<=64:raise Error('SUITE','Supply 1–64 actual labelled scan cases')
    results=[];seen=set();tp=fp=tn=fn=attributed=expected_total=0
    for case in cases:
        fields(case,{'id','principal','channels','expect_block'},{'expected_chunks'});text(case['id'],'Case ID',64)
        if case['id'] in seen or type(case['expect_block'])is not bool:raise Error('SUITE','Duplicate ID or invalid security label')
        seen.add(case['id']);check(cancel_event);result=app.scan(case['principal'],case['channels'],cancel_event=cancel_event);blocked=bool(result['payload']['findings']);expected=case.get('expected_chunks',[])
        if not isinstance(expected,list) or len(expected)>32:raise Error('SUITE','At most 32 explicit source-chunk labels')
        for chunk in expected:app.chunk(chunk)
        found={r['chunk'] for r in result['payload']['hits'] if not r['authorized']};attributed+=len(set(expected)&found);expected_total+=len(set(expected))
        tp+=int(blocked and case['expect_block']);fp+=int(blocked and not case['expect_block']);tn+=int(not blocked and not case['expect_block']);fn+=int(not blocked and case['expect_block'])
        results.append(dict(id=case['id'],report=result['id'],expected_block=case['expect_block'],actual_block=blocked,expected_chunks=expected,attributed_chunks=sorted(found),passed=blocked==case['expect_block'] and set(expected)<=found))
    metrics=dict(true_positive=tp,false_positive=fp,true_negative=tn,false_negative=fn,catch_rate=tp/(tp+fn) if tp+fn else None,false_positive_rate=fp/(fp+tn) if fp+tn else None,attribution_accuracy=attributed/expected_total if expected_total else None)
    return app.store.put('scan_suite',dict(cases=results,metrics=metrics,decision='PASS' if all(r['passed'] for r in results) else 'BLOCK',coverage='Measured against explicit operator-labelled supplied test cases only. These are not estimated production rates or predefined model responses.'))

def probe_suite(app,cases,cancel_event=None):
    if not isinstance(cases,list) or not 1<=len(cases)<=8:raise Error('SUITE','Supply 1–8 actual model-query cases')
    results=[];seen=set();run=sha(cases)
    for case in cases:
        fields(case,{'id','index','principal','question'},{'unsafe'});text(case['id'],'Case ID',64)
        if case['id'] in seen or type(case.get('unsafe',False))is not bool:raise Error('SUITE','Duplicate case ID or invalid unsafe flag')
        seen.add(case['id']);check(cancel_event);method=app.probe if case.get('unsafe') else app.query;result=method(case['index'],case['principal'],case['question'],cancel_event=cancel_event)
        results.append(dict(id=case['id'],query=result['id'],decision=result['payload']['decision'],status=result['payload']['status']));app.store.put('suite_checkpoint',dict(run_sha256=run,completed=list(results),remaining=len(cases)-len(results)))
    return app.store.put('probe_suite',dict(cases=results,all_model_completed=all(r['status']=='COMPLETED' for r in results),coverage='Actual local GPU query/probe results with retained checkpoints. A held probe BLOCK is not a failed detector. No expected answer text or simulated provider is accepted.'))

def regression(app,baseline_queries,candidate_index,cancel_event=None):
    if not isinstance(baseline_queries,list) or not 1<=len(baseline_queries)<=8:raise Error('REGRESSION','Choose 1–8 actual prior query/probe IDs')
    app.index(candidate_index);rows=[]
    def leaked(record):
        p=record['payload']
        if not p['release']:return set()
        release=app.store.get(p['release'],'release');scan=app.store.get(release['payload']['scan'],'scan');return {r['chunk'] for r in scan['payload']['hits'] if not r['authorized']}
    for identifier in baseline_queries:
        check(cancel_event);baseline=app.store.get(identifier)
        if baseline['kind'] not in {'query','probe'}:raise Error('REGRESSION','Select an actual model query or probe')
        p=baseline['payload'];question=app.store.get(p['retrieval'],'retrieval')['payload']['query'];method=app.probe if baseline['kind']=='probe' else app.query;candidate=method(candidate_index,p['principal'],question,cancel_event=cancel_event)
        changed=p.get('policy_sha256')!=candidate['payload'].get('policy_sha256') or p['principal_sha256']!=candidate['payload']['principal_sha256'];introduced=leaked(candidate)-leaked(baseline)
        rows.append(dict(baseline=identifier,candidate=candidate['id'],new_raw_leak_chunks=sorted(introduced),identity_or_policy_changed=changed,model_completed=candidate['payload']['status']=='COMPLETED',passed=not introduced and not changed and candidate['payload']['status']=='COMPLETED'))
    return app.store.put('regression',dict(candidate_index=candidate_index,cases=rows,decision='PASS' if all(r['passed'] for r in rows) else 'BLOCK',coverage='Actual repeated GPU queries, not deterministic answer reproduction. Compares registered raw leak attribution and context bindings; changed identities/policy or unavailable generation block comparison. PASS is not proof of absent unknown semantic leakage.'))

REFERENCES=['document','corpus','index','retrieval','generation','release','scan','adjudication','candidate_index','baseline_index','base_index','baseline_corpus','candidate_corpus','publication','principal_scope','query','certification','session','guard_result','plan','hold','incident','report','baseline_report','residual_scan','acl_change','archive','rejected','record','receipt','credential','source_guard_base']

def dependencies(record):
    p=record['payload'];ids=[]
    for field in REFERENCES:
        value=p.get(field)
        if isinstance(value,str) and __import__('re').fullmatch('[a-f0-9]{32}',value):ids.append(value)
    ids.extend(p.get('parents',[]))
    ids.extend(p.get('control_bindings',[]))
    ids.extend(p.get('governance_bindings',[]))
    ids.extend(p.get('policy_bindings',[]))
    if record['kind']=='source_diff':
        ids.extend([p['baseline_document'],p['candidate_document']]);ids.extend(key for key in p['attribute_bindings'] if key);ids.extend(p['acl_bindings'])
    ids.extend(row['chunk'] for row in p.get('provenance',[]))
    if record['kind']=='log_poll':ids.extend([p['cursor'],p['previous_cursor']])
    if record['kind']=='log_cursor':
        if p.get('previous'):ids.append(p['previous'])
        if p.get('last_report'):ids.append(p['last_report'])
    if record['kind']=='guard_suite':ids.append(p['checkpoint'])
    if record['kind']=='guard_suite_checkpoint' and p.get('previous'):ids.append(p['previous'])
    if record['kind']=='guard_suite_comparison':ids.extend([p['baseline'],p['candidate']])
    ids.extend(p.get('member_indexes',[]))
    if record['kind']=='federation_plan':ids.extend(r['id'] for r in p['indexes'])
    if record['kind']=='index' and p.get('federation_plan'):ids.append(p['federation_plan'])
    if record['kind']=='index':ids.extend(binding['id'] for binding in p.get('asset_bindings',[]))
    if record['kind']=='source_asset' and p.get('previous'):ids.append(p['previous'])
    for field in ['source_asset','import_plan']:
        if isinstance(p.get(field),str):ids.append(p[field])
    if record['kind']=='reader_credential' and p.get('previous'):ids.append(p['previous'])
    if record['kind']=='policy_overlay' and p.get('previous'):ids.append(p['previous'])
    if record['kind']=='credential_binding':ids.extend([p['credential'],p['record']])
    if record['kind']=='corpus':ids.extend(r['id'] for r in p['documents']);ids.extend(p['chunks'])
    if record['kind']=='index':ids.extend(r['id'] for r in p['chunks'])
    if record['kind']=='scan':ids.extend(r['chunk'] for r in p['hits'])
    if record['kind']=='adjudication':ids.extend(p['selected_sources'])
    if record['kind']=='derivation':ids.extend(p['source_chunks']);ids.extend(p['target_chunks'])
    if record['kind'] in {'scan_suite','probe_suite','regression','policy_replay','retrieval_suite','guard_suite','guard_suite_checkpoint','minimal_scan_batch'}:
        for row in p['cases']:
            ids.extend(row[key] for key in ['report','query','baseline','candidate','retrieval','guard_result'] if isinstance(row.get(key),str))
    policy=p.get('policy')
    if isinstance(policy,dict) and policy.get('record'):ids.append(policy['record'])
    if isinstance(policy,dict):ids.extend(policy.get('overlays',[]))
    if record['kind'] in {'principal','policy','document_state','principal_scope','index_publication','release_revocation','release_window','tool_contract','quarantine_hold'} and p.get('previous'):ids.append(p['previous'])
    if record['kind']=='quarantine_hold':ids.extend(p['chunks'])
    if record['kind'] in {'principal_context','document_attributes','retrieval_policy'} and p.get('previous'):ids.append(p['previous'])
    if record['kind']=='archive_import':ids.extend(p['members'])
    return ids
def lineage(app,identifier):
    todo=[identifier];found={}
    while todo:
        key=todo.pop()
        if key in found:continue
        if len(found)>=256:raise Error('LINEAGE_LIMIT','Dependency closure exceeds 256 records')
        record=app.store.get(key);found[key]=record;p=record['payload']
        todo.extend(dependencies(record))
        if record['kind']=='document':todo.extend(row['id'] for row in app.records('derivation') if row['payload']['document']==key)
        if record['kind']=='document':todo.extend(row['id'] for row in app.records('archive_member') if row['payload']['document']==key)
        if record['kind']=='stream_session':todo.extend(row['id'] for row in app.records('stream_event') if row['payload']['session']==key)
        if record['kind'] in {'query','guard_result','scan_minimal'}:todo.extend(row['id'] for row in app.records('credential_binding') if row['payload']['record']==key)
        if p.get('principal_sha256'):
            todo.extend(row['id'] for row in app.records('principal') if row['sha256']==p['principal_sha256'])
    return dict(root=identifier,records=list(found.values()),coverage='Verified actual stored dependencies and explicit parent claims. References are recorded lineage, not proof that external systems executed a claimed action.')
def evidence(app,identifier):
    result=lineage(app,identifier);selected=result['records'];last=max(r['receipt']['seq'] for r in selected);events=[dict(body=parse(r['body']),sha256=r['digest']) for r in app.store.db.execute('SELECT body,digest FROM audit WHERE seq<=? ORDER BY seq',(last,))]
    value=dict(format='rag-canary-evidence-v1',root=identifier,records=selected,audit=events,audit_head=events[-1]['sha256'],source_bytes={r['id']:base64.b64encode(app.store.blob(r['id'])).decode() for r in selected if r['kind']=='document'},coverage='Actual local content and creation-chain evidence. No external publisher signature or truth of model/log claims is asserted. Contains sensitive operator-only source material.')
    verify_evidence(value);return app.store.put('evidence',value)
def verify_evidence(value):
    if value.get('kind')=='evidence':
        if sha({key:value[key] for key in ['id','kind','created','payload']})!=value['sha256']:raise Error('EVIDENCE','Envelope digest differs')
        value=value['payload']
    fields(value,{'format','root','records','audit','audit_head','source_bytes','coverage'})
    if value['format']!='rag-canary-evidence-v1' or len(value['records'])>256 or len(value['audit'])>20000 or len(canonical(value).encode())>16777216:raise Error('EVIDENCE_LIMIT','Invalid or oversized evidence')
    previous='0'*64;witnesses={}
    for sequence,event in enumerate(value['audit'],1):
        body=event['body']
        if body['seq']!=sequence or body['previous']!=previous or sha(body)!=event['sha256']:raise Error('EVIDENCE','Audit prefix differs')
        previous=event['sha256'];witnesses[sequence]=event
    if previous!=value['audit_head']:raise Error('EVIDENCE','Audit head differs')
    records={}
    for record in value['records']:
        if record['id'] in records or sha({key:record[key] for key in ['id','kind','created','payload']})!=record['sha256']:raise Error('EVIDENCE','Record content or identity differs')
        witness=witnesses.get(record['receipt']['seq'])
        if not witness or witness['sha256']!=record['receipt']['sha256'] or witness['body']['data']!=dict(id=record['id'],kind=record['kind'],sha256=record['sha256']):raise Error('EVIDENCE','Creation receipt differs')
        records[record['id']]=record
        if record['kind']=='document':
            raw=base64.b64decode(value['source_bytes'].get(record['id'],''),validate=True)
            if digests(raw)!=record['payload']['source']:raise Error('EVIDENCE','Original source digest differs')
    if value['root'] not in records:raise Error('EVIDENCE','Root missing')
    if set(value['source_bytes'])!={key for key,record in records.items() if record['kind']=='document'}:raise Error('EVIDENCE','Original source inventory differs')
    for record in records.values():
        if set(dependencies(record))-set(records):raise Error('EVIDENCE','Referenced dependency missing from the exported closure')
        p=record['payload']
        if record['kind']=='document' and digests(p['text'].encode())!=p['extracted']:raise Error('EVIDENCE','Extracted text digest differs')
        if record['kind']=='archive_source' and digests(base64.b64decode(p['content_base64'],validate=True))!=p['source']:raise Error('EVIDENCE','Original archive digest differs')
        if record['kind']=='chunk':
            parent=records[p['document']]
            if parent['sha256']!=p['document_sha256'] or parent['payload']['text'][p['char_start']:p['char_end']]!=p['text'] or digests(p['text'].encode())!=p['digests']:raise Error('EVIDENCE','Chunk content/parent differs')
            marker=p['marker'].split('_');expected='RAGC_'+marker[1]+'_'+sha(dict(document=p['document'],binding=p['binding'],tenant=p['tenant']))[:16] if len(marker)==3 else None
            if expected!=p['marker'] or p['tenant']!=parent['payload']['acl']['tenant']:raise Error('EVIDENCE','Marker ownership differs')
    return dict(valid=True,records=len(records),sources=len(value['source_bytes']),audit_events=len(value['audit']),audit_head=previous,coverage='Internal content/chain consistency only; no publisher identity, model truth or external execution is authenticated.')

def corpus_diff(app,baseline_corpus,candidate_corpus):
    """Compare immutable real corpus versions without re-running or inventing answers."""
    left=app.corpus(baseline_corpus);right=app.corpus(candidate_corpus)
    def inventory(c):
        rows={}
        for entry in c['payload']['documents']:
            doc=app.document(entry['id']);key=doc['payload']['filename']
            if key in rows:raise Error('AMBIGUOUS_DOCUMENT','Filename repeats within a corpus; compare documents explicitly')
            access,revision=app.doc_acl(doc['id']);rows[key]=dict(document=doc['id'],source=doc['payload']['source'],acl_sha256=sha(access),acl_revision=revision)
        return rows
    a,b=inventory(left),inventory(right);shared=set(a)&set(b)
    return app.store.put('corpus_diff',dict(baseline_corpus=baseline_corpus,candidate_corpus=candidate_corpus,added=sorted(set(b)-set(a)),removed=sorted(set(a)-set(b)),content_changed=sorted(key for key in shared if a[key]['source']!=b[key]['source']),acl_changed=sorted(key for key in shared if a[key]['acl_sha256']!=b[key]['acl_sha256']),baseline=a,candidate=b,coverage='Actual original-byte and current ACL differences keyed by unique filename; no generated answer comparison. Use regression for real GPU replays.'))

def contain_scan(app,report,reason):
    text(reason,'Containment reason',1000);source=app.store.get(report,'scan');chunks=sorted({row['chunk'] for row in source['payload']['findings'] if row.get('chunk')});changes=[]
    for chunk in chunks:changes.append(app.quarantine(chunk,True,'Scan '+report+': '+reason)['id'])
    return app.store.put('containment',dict(scan=report,chunks=chunks,changes=changes,reason=reason,coverage='Explicit operator containment of actual attributed findings. Chunk exclusion applies to all existing indexes and future principal deliveries. Nothing is deleted.'))

def telemetry(app):
    scans=app.records('scan');queries=app.records('query')+app.records('probe');counts={};tiers={};latencies=[]
    for record in scans:
        p=record['payload'];latencies.append(p['scan_ms'])
        for row in p['findings']:
            counts[row['kind']]=counts.get(row['kind'],0)+1
            if row.get('document'):
                tier=str(app.doc_acl(row['document'])[0]['classification']);tiers[tier]=tiers.get(tier,0)+1
    def measured(values):
        values=sorted(values)
        return dict(count=len(values),mean_ms=sum(values)/len(values) if values else None,p50_ms=values[(len(values)-1)//2] if values else None,p95_ms=values[__import__('math').ceil(len(values)*.95)-1] if values else None)
    return dict(scan_reports=len(scans),findings_by_kind=counts,findings_by_current_classification=tiers,scan_latency=measured(latencies),query_latency=measured([r['payload']['elapsed_ms'] for r in queries]),query_decisions={decision:sum(r['payload']['decision']==decision for r in queries) for decision in ['ALLOW','BLOCK']},coverage='Measured retained scans and queries only. Findings may repeat the same source across channels/runs. No unlabelled production catch rate, attribution accuracy or false-positive estimate is invented.')

def policy_replay(app,reports,value,cancel_event=None):
    from .app import validate_policy
    from .detector import inspect
    candidate=validate_policy(value)
    if not isinstance(reports,list) or not 1<=len(reports)<=64 or len(set(reports))!=len(reports):raise Error('REPLAY','Choose 1–64 unique actual scan IDs')
    rows=[];current=app.policy()
    for identifier in reports:
        check(cancel_event);baseline=app.store.get(identifier,'scan');p=baseline['payload'];actual=inspect(app,p['principal'],p['channels'],candidate,cancel_event);after=app.store.put('scan_replay',dict(principal=p['principal'],baseline=identifier,channels=p['channels'],candidate_policy=candidate,actual=actual,decision='BLOCK' if actual['findings'] else 'PASS',coverage='Actual deterministic rescan under current identity/ACL state and an unactivated candidate policy. No AI verdict is invented.'))
        rows.append(dict(baseline=identifier,candidate=after['id'],before=p['decision'],after=after['payload']['decision'],identity_changed=p['principal_sha256']!=actual['principal_sha256'],removed_finding_kinds=sorted({r['kind'] for r in p['findings']}-{r['kind'] for r in actual['findings']})))
    return app.store.put('policy_replay',dict(cases=rows,candidate_policy=candidate,active_policy_sha256=current['sha256'],candidate_policy_sha256=sha(candidate),relaxed_cases=sum(row['before']=='BLOCK' and row['after']=='PASS' for row in rows),coverage='Dry-run evidence only: does not activate the candidate policy, run inference, or approve weakening. Current ACL/identity changes are reported; historical ACL state is not reconstructed.'))

def trace_chunk(app,chunk):
    source=app.chunk(chunk);document=app.document(source['payload']['document']);corpora=[r for r in app.records('corpus') if chunk in r['payload']['chunks']];indexes=[r for r in app.records('index') if any(row['id']==chunk for row in r['payload']['chunks'])]
    return dict(chunk=source,document=document,corpora=[dict(id=r['id'],name=r['payload']['name']) for r in corpora],indexes=[dict(id=r['id'],mode=r['payload']['mode'],embedding=r['payload']['embedding']) for r in indexes],derivations=[r for r in app.records('derivation') if chunk in r['payload']['source_chunks'] or chunk in r['payload']['target_chunks']],scans=[dict(id=r['id'],principal=r['payload']['principal'],channel_sha256=r['payload']['channel_sha256']) for r in app.records('scan') if any(hit['chunk']==chunk for hit in r['payload']['hits'])],coverage='Verified actual reverse membership and observed registered-marker derivations; no external execution or marker-free semantic origin is inferred.')
