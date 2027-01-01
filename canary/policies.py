"""Monotonic tenant/reader policy overlays and actual-channel dry-run replay."""
from .common import Error,boolean,fields,ident,sha,text
from . import controls,detector

def configure(app,scope,target,value,enabled,reason,expected_revision):
    if scope not in {'tenant','principal'}:raise Error('POLICY_SCOPE','Choose tenant or principal scope')
    ident(target);boolean(enabled);text(reason,'Overlay reason',1000)
    if scope=='principal':app.principal(target)
    from .app import DEFAULT_POLICY,validate_policy
    fields(value,set(),set(DEFAULT_POLICY));validate_policy(dict(app.policy()['value'],**value))
    return controls.write(app,'policy_overlay','name',sha(dict(scope=scope,target=target)),dict(scope=scope,target=target,value=value,enabled=enabled,reason=reason),expected_revision)

def matching(app,principal):
    identity=app.principal(principal)['payload'];rows=[]
    for scope,target in [('tenant',identity['tenant']),('principal',principal)]:
        row=controls.head(app,'policy_overlay','name',sha(dict(scope=scope,target=target)))
        if row:rows.append(row)
    return rows

def restrict(base,overlay):
    value=dict(base)
    for name in ['block_images','block_invisibles','block_email','overlap_guard','require_adjudication']:
        if name in overlay:value[name]=value[name] or overlay[name]
    if overlay.get('mode')=='block':value['mode']='block'
    if 'allowed_hosts' in overlay:value['allowed_hosts']=sorted(set(value['allowed_hosts'])&set(overlay['allowed_hosts']))
    if 'deny_terms' in overlay:value['deny_terms']=sorted(set(value['deny_terms'])|set(overlay['deny_terms']))
    if 'overlap_threshold' in overlay:value['overlap_threshold']=min(value['overlap_threshold'],overlay['overlap_threshold'])
    return value

def effective(app,principal,candidate=None):
    base=app.policy();rows=matching(app,principal);value=base['value']
    for row in rows:
        if row['payload']['enabled']:value=restrict(value,row['payload']['value'])
    if candidate is not None:
        from .app import DEFAULT_POLICY,validate_policy
        fields(candidate,set(),set(DEFAULT_POLICY));validate_policy(dict(base['value'],**candidate));value=restrict(value,candidate)
    bindings=[dict(id=row['id'],sha256=row['sha256']) for row in rows]
    return dict(base,value=value,sha256=sha(dict(value=value,base=base['sha256'],overlays=bindings,candidate=candidate)) if rows or candidate is not None else base['sha256'],overlays=[row['id'] for row in rows],coverage='Actual global policy intersected with stricter tenant/reader rules. Overlays cannot weaken global guards or expand its outbound hosts.')

def replay(app,report,value):
    source=app.store.get(report,'scan');p=source['payload'];policy=effective(app,p['principal'],value);actual=detector.inspect(app,p['principal'],p['channels'],policy['value']);actual['findings'].extend(controls.tool_findings(app,p['channels']))
    return app.store.put('contextual_policy_replay',dict(report=report,principal=p['principal'],policy=policy,actual=actual,decision='BLOCK' if actual['findings'] else 'PASS',coverage='Actual deterministic scan under an unactivated stricter contextual policy. No AI verdict is generated or substituted.'))
