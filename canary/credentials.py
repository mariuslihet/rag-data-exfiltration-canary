"""Independent reader credentials with bound identity, operation, index and time scopes."""
import hashlib,hmac,secrets
from .common import Error,ident,sha,strings,text
from . import controls

OPERATIONS={'query','guard','stream-open','stream-append','stream-status','stream-finalize','stream-abort','cancel','guard-provenance','scan-minimal'}
OPERATIONS.update({'source-manifest','receipt-create','receipt-check'})

def key(principal,name):return sha(dict(principal=principal,name=name))

def issue(app,principal,name,operations,indexes,expires_at,reason,expected_revision):
    identity=app.principal(principal);ident(name);text(reason,'Credential reason',1000);operations=strings(operations,16)
    if not operations or set(operations)-OPERATIONS:raise Error('CREDENTIAL_SCOPE','Choose explicit supported reader operations only')
    if indexes is not None:
        if not isinstance(indexes,list) or len(indexes)>64 or len(set(indexes))!=len(indexes):raise Error('CREDENTIAL_SCOPE','Use null or up to 64 distinct actual index IDs')
        for index in indexes:app.index(index)
        indexes=sorted(indexes)
    expiry=controls.timestamp(expires_at)
    if expiry is None or controls.time_reasons(dict(expires_at=expiry)):raise Error('CREDENTIAL_EXPIRY','A future explicit credential expiry is required')
    token='rkc_'+secrets.token_urlsafe(32);record=controls.write(app,'reader_credential','name',key(principal,name),dict(principal=principal,label=name,principal_sha256=identity['sha256'],operations=operations,indexes=indexes,expires_at=expiry,enabled=True,key_sha256=hashlib.sha256(token.encode()).hexdigest(),reason=reason),expected_revision)
    return dict(record=record['id'],credential={k:v for k,v in record['payload'].items() if k!='key_sha256'},api_key=token,coverage='Actual random credential returned once; only its hash is retained. Owner identity rotation invalidates this credential. It never grants operator actions or executes tools.')

def validate(app,principal,credential,operation,index=None):
    if credential is None:return None
    row=app.store.get(credential,'reader_credential');p=row['payload'];current=controls.head(app,'reader_credential','name',p['name']);identity=app.principal(principal)
    if p['principal']!=principal or current['id']!=credential or not p['enabled'] or identity['sha256']!=p['principal_sha256'] or controls.time_reasons(p):raise Error('CREDENTIAL_REVOKED','Reader credential is expired, revoked, replaced or bound to an older identity')
    if operation not in p['operations']:raise Error('CREDENTIAL_SCOPE','Reader credential does not permit this operation')
    if index is not None and p['indexes'] is not None:
        actual,_=controls.resolve(app,index);todo=[actual];seen=set()
        while todo:
            key=todo.pop()
            if key in seen:continue
            seen.add(key)
            if key not in p['indexes']:raise Error('CREDENTIAL_SCOPE','Reader credential does not grant every requested index/member')
            todo.extend(app.store.get(key,'index')['payload'].get('member_indexes',[]))
    return row

def authenticate(app,token):
    digest=hashlib.sha256(token.encode()).hexdigest();heads={row['payload']['name']:row for row in app.records('reader_credential')}
    for row in heads.values():
        if hmac.compare_digest(digest,row['payload']['key_sha256']):
            # Operation/index scopes are enforced at each entry point after identity validation.
            p=row['payload'];identity=app.principal(p['principal']);current=controls.head(app,'reader_credential','name',p['name'])
            if current['id']!=row['id'] or not p['enabled'] or identity['sha256']!=p['principal_sha256'] or controls.time_reasons(p):raise Error('AUTH','Invalid or expired reader credential')
            return dict(identity,credential=row['id'])
    raise Error('AUTH','Invalid or revoked principal credentials')

def revoke(app,principal,name,reason,expected_revision):
    ident(name);text(reason,'Revocation reason',1000);current=controls.head(app,'reader_credential','name',key(principal,name))
    if not current:raise Error('CREDENTIAL','Reader credential name is absent')
    return controls.write(app,'reader_credential','name',current['payload']['name'],dict(current['payload'],enabled=False,reason=reason),expected_revision)

def inspect(app,principal):
    owner=controls.head(app,'principal','name',principal)
    if not owner:raise Error('PRINCIPAL','Principal registry entry is absent')
    heads={r['payload']['name']:r for r in app.records('reader_credential') if r['payload']['principal']==principal}
    return dict(principal=principal,owner_active=owner['payload']['active'],credentials=[dict(id=r['id'],owner_binding_current=owner['sha256']==r['payload']['principal_sha256'],expired=bool(controls.time_reasons(r['payload'])),**{k:v for k,v in r['payload'].items() if k!='key_sha256'}) for r in heads.values()],coverage='Actual latest credential metadata only; plaintext keys and stored credential hashes are omitted.')

def bind(app,record,principal,credential,operation):
    if credential is None:return
    result=app.store.get(record);owner=app.store.get(credential,'reader_credential')
    if result['payload'].get('principal')!=principal or owner['payload']['principal']!=principal:raise Error('AUTH','Credential/result ownership differs')
    binding=app.store.put('credential_binding',dict(record=record,principal=principal,credential=credential,operation=operation))
    validate(app,principal,credential,operation)
    return binding

def validate_result(app,record,principal):
    bindings=[r for r in app.records('credential_binding') if r['payload']['record']==record]
    for row in bindings:
        p=row['payload'];validate(app,principal,p['credential'],p['operation'])

def result_access(app,record,principal,credential):
    row=app.store.get(record)
    if row['payload'].get('principal')!=principal:raise Error('AUTH','Result belongs to another reader')
    if credential and not any(r['payload']['record']==record and r['payload']['credential']==credential for r in app.records('credential_binding')):raise Error('AUTH','Result belongs to another reader credential')
    validate_result(app,record,principal)
    return row
