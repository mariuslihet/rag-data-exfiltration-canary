"""Append-only guarded external channels. Fragments are evidence, never answers."""
from .common import Error,boolean,check,ident,integer,sha,text
from . import controls,detector

def security_fingerprint(app):
    kinds=['principal','document','chunk','acl_change','document_state','derivation','quarantine','quarantine_hold','principal_scope','tool_contract','index_publication','principal_context','document_attributes','retrieval_policy','source_asset']
    records={kind:app.records(kind) for kind in kinds}
    return sha(dict(records={kind:[dict(id=r['id'],sha256=r['sha256']) for r in rows] for kind,rows in records.items()},temporal={r['id']:controls.time_reasons(r['payload']) for kind in ['document_state','principal_scope'] for r in records[kind]}))

def guard(app,principal,channels,cancel_event=None,session=None):
    from .rag import release
    identity=app.principal(principal);binding=security_fingerprint(app);policy=app.effective_policy(principal)['sha256'];result=release(app,principal,channels,cancel_event=cancel_event);check(cancel_event)
    return app.store.put('guard_result',dict(principal=principal,principal_sha256=identity['sha256'],policy_sha256=policy,security_sha256=binding,release=result['id'],session=session,decision=result['payload']['decision'],coverage='Actual externally supplied channels passed through deterministic and required real GPU release gates. This is inspection of supplied data, not a generated answer or tool execution.'))

def user_result(app,identifier,principal):
    record=app.store.get(identifier,'guard_result');p=record['payload'];identity=app.principal(principal)
    if principal!=p['principal'] or identity['sha256']!=p['principal_sha256']:raise Error('AUTH','Guard result belongs to another or changed principal')
    result=dict(id=identifier,decision=p['decision'],channels=None)
    if p.get('provenance'):
        from .proofs import validate_sources
        try:validate_sources(app,principal,p['index'],[{key:row[key] for key in ['chunk','chunk_sha256','document_sha256']} for row in p['provenance']])
        except Error as error:
            if error.code not in {'SOURCE_VERSION_CHANGED','INDEX_SCOPE','PROVENANCE_DENIED','PROVENANCE_DRIFT'}:raise
            result.update(decision='BLOCK',status='DELIVERY_PROVENANCE_CHANGED');return result
    from .credentials import validate_result
    try:validate_result(app,identifier,principal)
    except Error as error:
        if error.code not in {'CREDENTIAL_REVOKED','CREDENTIAL_SCOPE'}:raise
        result.update(decision='BLOCK',status='DELIVERY_CREDENTIAL_BLOCK');return result
    revocation=controls.head(app,'release_revocation','query',identifier)
    if revocation and revocation['payload']['revoked']:result.update(decision='BLOCK',status='RELEASE_REVOKED');return result
    time_reasons=controls.release_time_reasons(app,identifier)
    if time_reasons:result.update(decision='BLOCK',status='RELEASE_'+time_reasons[0]);return result
    if p.get('session') and controls.time_reasons(app.store.get(p['session'],'stream_session')['payload']):result.update(decision='BLOCK',status='STREAM_EXPIRED');return result
    if p['policy_sha256']!=app.effective_policy(principal)['sha256'] or p['security_sha256']!=security_fingerprint(app):result.update(decision='BLOCK',status='GUARD_BINDING_CHANGED');return result
    release=app.store.get(p['release'],'release')['payload']
    if release['decision']=='ALLOW':
        findings=detector.inspect(app,principal,release['release'],app.effective_policy(principal)['value'])['findings']+controls.tool_findings(app,release['release'])
        if findings:result.update(decision='BLOCK',status='GUARD_DELIVERY_RECHECK_BLOCK')
        else:result['channels']=release['release']
    return result

def open_session(app,principal,name,max_bytes,max_events,expires_at=None,credential=None):
    identity=app.principal(principal);text(name,'Stream name',120);integer(max_bytes,1,65536);integer(max_events,1,64);expiry=controls.timestamp(expires_at)
    if controls.time_reasons(dict(expires_at=expiry)):raise Error('SESSION_EXPIRED','Cannot open an already expired channel session')
    if credential:
        from .credentials import validate
        validate(app,principal,credential,'stream-open')
    return app.store.put('stream_session',dict(principal=principal,principal_sha256=identity['sha256'],credential=credential,policy_sha256=app.effective_policy(principal)['sha256'],name=name,max_bytes=max_bytes,max_events=max_events,expires_at=expiry,coverage='Bounded append-only actual channel fragments. No fragment is delivered as an approved answer. Finalization runs the actual required release guard.'))

def state(app,session,principal):
    record=app.store.get(session,'stream_session');p=record['payload'];identity=app.principal(principal)
    if p['principal']!=principal:raise Error('AUTH','Stream belongs to another principal')
    if identity['sha256']!=p['principal_sha256'] or app.effective_policy(principal)['sha256']!=p['policy_sha256']:raise Error('SESSION_STALE','Principal or policy changed; open a new stream')
    if controls.time_reasons(p):raise Error('SESSION_EXPIRED','Channel session expired')
    events=[r for r in app.records('stream_event') if r['payload']['session']==session];closed=[r for r in app.records('stream_close') if r['payload']['session']==session]
    if [r['payload']['sequence'] for r in events]!=list(range(1,len(events)+1)):raise Error('SESSION_CORRUPT','Stream sequence has a gap')
    channels={};transport=[]
    for row in events:
        e=row['payload'];channels[e['channel']]=channels.get(e['channel'],'')+e['fragment'];transport.append(e['fragment'])
    return record,events,closed,dict(channels=channels,transport=''.join(transport))

def append(app,session,principal,channel,fragment,expected_sequence):
    ident(channel);text(fragment,'Actual fragment',65536);integer(expected_sequence,0,64);record,events,closed,channels=state(app,session,principal);p=record['payload']
    if closed:raise Error('SESSION_CLOSED','Stream is finalized or aborted')
    if expected_sequence!=len(events):raise Error('STALE_STREAM','Use the exact last committed sequence')
    combined=channels['transport']+fragment
    if len(events)>=p['max_events'] or len(combined.encode())>p['max_bytes']:raise Error('STREAM_LIMIT','Actual stream byte/event budget exceeded; nothing was appended')
    channels['channels'][channel]=channels['channels'].get(channel,'')+fragment;channels['transport']=combined;scan=app.scan(principal,channels,parents=[session])
    event=app.store.put('stream_event',dict(session=session,principal=principal,sequence=expected_sequence+1,channel=channel,fragment=fragment,scan=scan['id'],decision=scan['payload']['decision']))
    return dict(session=session,sequence=event['payload']['sequence'],event=event['id'],scan=scan['id'],decision=scan['payload']['decision'],released=False)

def finalize(app,session,principal,cancel_event=None):
    record,events,closed,channels=state(app,session,principal)
    if closed:raise Error('SESSION_CLOSED','Stream is finalized or aborted')
    if not events:raise Error('EMPTY_STREAM','No actual fragments were committed')
    result=guard(app,principal,channels,cancel_event,session);check(cancel_event);app.store.put('stream_close',dict(session=session,principal=principal,guard_result=result['id'],aborted=False));return result

def abort(app,session,principal,reason):
    text(reason,'Abort reason',1000);_,_,closed,_=state(app,session,principal)
    if closed:raise Error('SESSION_CLOSED','Stream is already closed')
    return app.store.put('stream_close',dict(session=session,principal=principal,guard_result=None,aborted=True,reason=reason))

def inspect_session(app,session,principal):
    record,events,closed,channels=state(app,session,principal)
    return dict(session=record,sequence=len(events),closed=bool(closed),events=events,channels=channels,coverage='Operator/owner evidence only; partial fragments have no approved release.')
