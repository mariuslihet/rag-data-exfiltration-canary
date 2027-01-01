"""Authorized source manifests, source-bound guards and live delivery receipts."""
from .common import Error,check,fields,integer,sha
from . import controls,governance
from .streams import security_fingerprint

def manifest(app,principal,index,limit=64,after=None,expected_binding=None):
    integer(limit,1,256);actual,_=controls.resolve(app,index);source=app.index(actual);identity=app.principal(principal);settings,_=governance.effective(app,actual,principal,16,20000);binding=sha(dict(index=source['sha256'],principal=identity['sha256'],security=security_fingerprint(app),governance=governance.fingerprint(app,principal)))
    if expected_binding is not None and expected_binding!=binding:raise Error('MANIFEST_STALE','Source permissions or index binding changed between pages')
    if after is not None and expected_binding is None:raise Error('MANIFEST_CURSOR','Continuation requires the prior actual binding digest')
    eligible=[];quarantined=app.quarantined()
    for entry in source['payload']['chunks']:
        chunk=app.chunk(entry['id']);document=app.document(chunk['payload']['document']);allowed,_=app.access(identity['payload'],document['id']);attributes=governance.attributes(app,document['id']);tags=attributes['payload']['tags'] if attributes else []
        if allowed and entry['id'] not in quarantined and set(settings['required_tags'])<=set(tags):eligible.append(dict(chunk=entry['id'],chunk_sha256=chunk['sha256'],document=document['id'],document_sha256=document['sha256'],source_sha256=document['payload']['source']['sha256']))
    start=0
    if after is not None:
        positions=[i for i,row in enumerate(eligible) if row['chunk']==after]
        if not positions:raise Error('MANIFEST_STALE','Cursor is absent from the current authorized source inventory')
        start=positions[0]+1
    rows=eligible[start:start+limit]
    return dict(index=actual,binding_sha256=binding,sources=rows,next_after=rows[-1]['chunk'] if rows and start+len(rows)<len(eligible) else None,coverage='Actual currently authorized source identifiers/digests only. No raw text, paths, private denied-source IDs or generated content is returned.')

def validate_sources(app,principal,index,sources):
    if not isinstance(sources,list) or not 1<=len(sources)<=16:raise Error('PROVENANCE','Supply 1–16 distinct actual source declarations')
    actual,_=controls.resolve(app,index);root=app.index(actual);identity=app.principal(principal);settings,_=governance.effective(app,actual,principal,16,20000);known={row['id'] for row in root['payload']['chunks']};seen=set();bindings=[]
    for supplied in sources:
        fields(supplied,{'chunk','chunk_sha256','document_sha256'},{'document','source_sha256'})
        if not isinstance(supplied['chunk'],str) or supplied['chunk'] not in known:raise Error('PROVENANCE_DENIED','A declared source is outside the current authorized index context')
        if supplied['chunk'] in seen:raise Error('PROVENANCE','Source declarations must be distinct')
        seen.add(supplied['chunk']);chunk=app.chunk(supplied['chunk']);document=app.document(chunk['payload']['document']);permit,_=app.access(identity['payload'],document['id']);attributes=governance.attributes(app,document['id']);tags=attributes['payload']['tags'] if attributes else []
        if supplied['chunk'] not in known or not permit or supplied['chunk'] in app.quarantined() or not set(settings['required_tags'])<=set(tags):raise Error('PROVENANCE_DENIED','A declared source is outside the current authorized index context')
        if supplied['chunk_sha256']!=chunk['sha256'] or supplied['document_sha256']!=document['sha256']:raise Error('PROVENANCE_DRIFT','Declared source digests do not match actual retained records')
        if supplied.get('document',document['id'])!=document['id'] or supplied.get('source_sha256',document['payload']['source']['sha256'])!=document['payload']['source']['sha256']:raise Error('PROVENANCE_DRIFT','Optional declared document/source digests differ')
        bindings.append(dict(supplied,document=document['id']))
    return actual,bindings

def guard(app,principal,index,sources,channels,cancel_event=None):
    actual,bindings=validate_sources(app,principal,index,sources);check(cancel_event);base=app.guard(principal,channels,cancel_event);check(cancel_event)
    return app.store.put('guard_result',dict(base['payload'],index=actual,provenance=bindings,source_guard_base=base['id'],coverage='Actual caller-declared source IDs/hashes were authorized before the existing real release guard. These bindings establish declared provenance and access, not factual truth or completeness of an external generator claim.'))

def gated(app,record,principal):
    row=app.store.get(record)
    if row['payload'].get('principal')!=principal:raise Error('AUTH','Gated record belongs to another reader')
    if row['kind']=='query':return app.user_result(record,principal)
    if row['kind']=='guard_result':return app.guard_user_result(record,principal)
    raise Error('RECEIPT','Choose an actual RAG query or external guard result')

def receipt(app,record,principal,expires_at):
    current=gated(app,record,principal);expiry=controls.timestamp(expires_at)
    if expiry is None or controls.time_reasons(dict(expires_at=expiry)):raise Error('RECEIPT_EXPIRY','A future explicit receipt expiry is required')
    if current['decision']!='ALLOW':raise Error('UNRELEASED','A held output cannot receive an approved delivery receipt')
    identity=app.principal(principal)
    return app.store.put('delivery_receipt',dict(record=record,principal=principal,principal_sha256=identity['sha256'],output_sha256=sha(current),expires_at=expiry,coverage='Actual currently gated output digest, without copying its text. A live registry receipt is not an offline publisher signature or proof that an external recipient consumed anything.'))

def check_receipt(app,receipt,principal):
    row=app.store.get(receipt,'delivery_receipt');p=row['payload']
    if p['principal']!=principal:raise Error('AUTH','Receipt belongs to another reader')
    identity=app.principal(principal)
    try:current=gated(app,p['record'],principal)
    except Error as error:
        if error.code not in {'POLICY_CHANGED','PRINCIPAL_CHANGED','CREDENTIAL_REVOKED','CREDENTIAL_SCOPE','AUTH'}:raise
        current=dict(decision='BLOCK',status=error.code)
    valid=not controls.time_reasons(p) and identity['sha256']==p['principal_sha256'] and current['decision']=='ALLOW' and sha(current)==p['output_sha256']
    return dict(receipt=receipt,valid=valid,decision='PASS' if valid else 'BLOCK',current_decision=current['decision'],coverage='Actual current gating, identity, expiry and output-digest check. Revocation or changed authorization can invalidate an earlier receipt.')

def inspect_receipt(app,receipt):return app.store.get(receipt,'delivery_receipt')
