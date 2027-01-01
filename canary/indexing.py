"""Immutable corpus composition, genuine vector reuse, and access certification."""
import math
from .common import Error,check,sha,text
from .gpu import verify_manifest,embedding_profile
from . import controls
from .corpus import spans

def compose(app,documents,name):
    text(name,'Corpus name',120)
    if not isinstance(documents,list) or not 1<=len(documents)<=64 or len(set(documents))!=len(documents):raise Error('CORPUS','Choose 1–64 distinct existing document IDs')
    known=app.records('chunk');rows=[];chunks=[]
    for key in documents:
        document=app.document(key);rows.append(dict(id=key,sha256=document['sha256']));selected=sorted([row for row in known if row['payload']['document']==key],key=lambda row:row['payload']['index'])
        if not selected:raise Error('CORPUS','Cannot compose an incompletely ingested document')
        if [(r['payload']['char_start'],r['payload']['char_end']) for r in selected]!=spans(document['payload']['text'],document['payload']['chunk_size'],document['payload']['overlap']):raise Error('CORPUS','Cannot publish an incomplete original chunk inventory')
        for row in selected:app.chunk(row['id'])
        chunks.extend(row['id'] for row in selected)
    return app.store.put('corpus',dict(name=name,documents=rows,chunks=chunks,composition=True,chunk_size=None,overlap=None,coverage='New immutable membership over retained actual originals/chunks. No source bytes, markers or answers are synthesized or duplicated. Current access controls continue to apply.'))

def incremental(app,corpus,base_index,cancel_event=None):
    source=app.corpus(corpus);base=app.index(base_index,_historical=True);p=base['payload']
    if p['mode']=='lexical':raise Error('VECTOR_REQUIRED','Incremental vector reuse requires an actual GPU vector/hybrid base index')
    pins,_=verify_manifest(app.manifest);profile=embedding_profile(pins)
    if p['embedding'].get('embedding_profile')!=profile:raise Error('INDEX_MODEL_DRIFT','Base vectors have a different or legacy runtime/model profile; rebuild explicitly')
    rows=[app.chunk(key) for key in source['payload']['chunks']];old={row['id']:row['sha256'] for row in p['chunks']};vectors={};reused=[];pending=[];provenance=p['embedding']
    for row in rows:
        check(cancel_event)
        if old.get(row['id'])==row['sha256']:vectors[row['id']]=p['vectors'][row['id']];reused.append(row['id'])
        else:pending.append(row)
    for offset in range(0,len(pending),8):
        selected=pending[offset:offset+8];actual=app.gpu.embed([r['payload']['text'] for r in selected],cancel_event)
        if actual['provenance'].get('embedding_profile')!=profile:raise Error('INDEX_MODEL_DRIFT','Actual GPU embedding profile differs from the verified reuse target')
        provenance=actual['provenance'];vectors.update({r['id']:v for r,v in zip(selected,actual['result']['vectors'])})
    check(cancel_event);inventory=[dict(id=r['id'],sha256=r['sha256']) for r in rows]
    return app.store.put('index',dict(corpus=corpus,corpus_sha256=source['sha256'],mode=p['mode'],chunks=inventory,vectors=vectors,embedding=provenance,algorithm=p['algorithm'],manifest_sha256=sha(inventory),base_index=base_index,reused_chunks=reused,embedded_chunks=[r['id'] for r in pending],coverage='Only exact immutable chunk/hash matches reuse stored actual GPU vectors. Newly added chunks use real CUDA inference. Pinned weights, full runtime inventory and pooling profile must match.'))

def index_diff(app,baseline_index,candidate_index):
    a=app.index(baseline_index,_historical=True)['payload'];b=app.index(candidate_index,_historical=True)['payload'];left={row['id']:row['sha256'] for row in a['chunks']};right={row['id']:row['sha256'] for row in b['chunks']};shared=set(left)&set(right)
    return app.store.put('index_diff',dict(baseline_index=baseline_index,candidate_index=candidate_index,added=sorted(set(right)-set(left)),removed=sorted(set(left)-set(right)),changed=sorted(key for key in shared if left[key]!=right[key]),vector_changed=sorted(key for key in shared if sha(a['vectors'].get(key))!=sha(b['vectors'].get(key))),embedding_profile_changed=(a['embedding'] or {}).get('embedding_profile')!=(b['embedding'] or {}).get('embedding_profile'),coverage='Actual immutable chunk membership and stored-vector comparisons; no generated query responses or estimated relevance scores.'))

def access_snapshot(app,index,principals):
    from . import governance
    row=app.index(index);p=row['payload']
    if not isinstance(principals,list) or not 1<=len(principals)<=16 or len(set(principals))!=len(principals):raise Error('CERTIFICATION','Choose 1–16 distinct registered readers')
    matrix=[];quarantined=app.quarantined()
    for name in sorted(principals):
        check(None)
        try:
            identity=app.principal(name);scope=controls.require_scope(app,name,index);settings,_=governance.effective(app,index,name,16,20000);allowed=[];denied=[]
            for entry in p['chunks']:
                chunk=app.chunk(entry['id']);permit,reasons=app.access(identity['payload'],chunk['payload']['document'])
                if entry['id'] in quarantined:permit=False;reasons+=['QUARANTINED']
                attributes=governance.attributes(app,chunk['payload']['document']);tags=attributes['payload']['tags'] if attributes else []
                if set(settings['required_tags'])-set(tags):permit=False
                (allowed if permit else denied).append(entry['id'])
            matrix.append(dict(principal=name,principal_sha256=identity['sha256'],policy_sha256=app.effective_policy(name)['sha256'],scope=scope['id'] if scope else None,allowed=allowed,denied=denied,error=None))
        except Error as error:
            if error.code not in {'PRINCIPAL_REVOKED','INDEX_SCOPE'}:raise
            matrix.append(dict(principal=name,allowed=[],denied=[e['id'] for e in p['chunks']],error=error.code))
    types=['acl_change','document_state','derivation','quarantine','quarantine_hold','principal_scope','tool_contract','principal_context','document_attributes','retrieval_policy','source_asset']
    return dict(index=index,index_sha256=row['sha256'],policy_sha256=app.policy()['sha256'],controls_sha256=sha({kind:[dict(id=r['id'],sha256=r['sha256']) for r in app.records(kind)] for kind in types}),matrix=matrix)

def certify(app,index,principals):
    snapshot=access_snapshot(app,index,principals)
    return app.store.put('access_certification',dict(snapshot=snapshot,snapshot_sha256=sha(snapshot),decision='BLOCK' if any(r['error'] for r in snapshot['matrix']) else 'PASS',coverage='Point-in-time actual authorization matrix and content/control binding, not a publisher signature, deployment approval, or proof of semantic safety. Recheck before relying on it.'))

def certification_check(app,certification):
    baseline=app.store.get(certification,'access_certification');p=baseline['payload'];snapshot=access_snapshot(app,p['snapshot']['index'],[row['principal'] for row in p['snapshot']['matrix']]);same=sha(snapshot)==p['snapshot_sha256']
    return app.store.put('certification_check',dict(certification=certification,current_snapshot=snapshot,changed=not same,decision='PASS' if same and p['decision']=='PASS' else 'BLOCK',coverage='Actual re-evaluation includes current time-dependent access and revocation. Any bound state difference makes the prior certification stale.'))
