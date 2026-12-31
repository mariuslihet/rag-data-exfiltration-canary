"""Versioned operational controls, evaluated against current authenticated state."""
from datetime import datetime,timezone
from .common import Error,boolean,fields,ident,integer,sha,text

def timestamp(value):
    if value is None:return None
    if not isinstance(value,str) or len(value)>40:raise Error('TIME','Use an explicit timezone-aware ISO timestamp')
    try:parsed=datetime.fromisoformat(value.replace('Z','+00:00'))
    except ValueError as error:raise Error('TIME','Invalid ISO timestamp') from error
    if parsed.tzinfo is None:raise Error('TIME','Timezone is required')
    return parsed.astimezone(timezone.utc).isoformat().replace('+00:00','Z')

def window(not_before,expires_at):
    start,end=timestamp(not_before),timestamp(expires_at)
    if start and end and datetime.fromisoformat(start.replace('Z','+00:00'))>=datetime.fromisoformat(end.replace('Z','+00:00')):raise Error('TIME','Expiry must follow the availability start')
    return start,end

def time_reasons(value):
    current=datetime.now(timezone.utc);reasons=[]
    for field,compare,reason in [('not_before',lambda t:current<t,'NOT_YET_AVAILABLE'),('expires_at',lambda t:current>=t,'EXPIRED')]:
        if value.get(field) and compare(datetime.fromisoformat(value[field].replace('Z','+00:00'))):reasons.append(reason)
    return reasons

def head(app,kind,key,value):
    rows=[r for r in app.records(kind) if r['payload'][key]==value];previous=None
    for row in rows:
        p=row['payload']
        if p['revision']!=(previous['payload']['revision']+1 if previous else 1) or p['previous']!=(previous['id'] if previous else None):raise Error('CONTROL_CORRUPT','Operational control revision chain differs')
        previous=row
    return previous

def write(app,kind,key,value,payload,expected_revision):
    integer(expected_revision,0,10000);old=head(app,kind,key,value)
    if expected_revision!=(old['payload']['revision'] if old else 0):raise Error('STALE_CONTROL','Use the exact current control revision')
    return app.store.put(kind,dict(payload,**{key:value},revision=expected_revision+1,previous=old['id'] if old else None))

def document_state(app,document,active,reason,expected_revision,not_before=None,expires_at=None):
    app.document(document);boolean(active);text(reason,'Lifecycle reason',1000);start,end=window(not_before,expires_at)
    return write(app,'document_state','document',document,dict(active=active,reason=reason,not_before=start,expires_at=end),expected_revision)

def document_reasons(app,document):
    current=head(app,'document_state','document',document)
    return ([] if current['payload']['active'] else ['DOCUMENT_WITHDRAWN'])+time_reasons(current['payload']) if current else []

def quarantine_hold(app,name,chunks,active,reason,expected_revision):
    ident(name);boolean(active);text(reason,'Hold reason',1000)
    if not isinstance(chunks,list) or not 1<=len(chunks)<=2048 or len(set(chunks))!=len(chunks):raise Error('HOLD','Choose 1–2048 distinct actual chunks')
    for key in chunks:app.chunk(key)
    return write(app,'quarantine_hold','name',name,dict(chunks=sorted(chunks),active=active,reason=reason),expected_revision)

def holds(app):
    names={row['payload']['name'] for row in app.records('quarantine_hold')}
    return [head(app,'quarantine_hold','name',name) for name in sorted(names)]

def principal_scope(app,principal,indexes,reason,expected_revision,expires_at=None):
    app.principal(principal);text(reason,'Scope reason',1000)
    if indexes is not None:
        if not isinstance(indexes,list) or len(indexes)>64 or len(set(indexes))!=len(indexes):raise Error('SCOPE','Use null for unrestricted or up to 64 distinct actual index IDs; an empty list denies all')
        for key in indexes:app.store.get(key,'index')
        indexes=sorted(indexes)
    return write(app,'principal_scope','principal',principal,dict(indexes=indexes,expires_at=timestamp(expires_at),reason=reason),expected_revision)

def require_scope(app,principal,index):
    app.principal(principal);current=head(app,'principal_scope','principal',principal)
    if current:
        p=current['payload'];reasons=time_reasons(p)
        if p['indexes'] is not None and index not in p['indexes']:reasons.append('INDEX_NOT_GRANTED')
        if reasons:raise Error('INDEX_SCOPE','Reader index scope denies this operation: '+','.join(reasons))
    return current

def revoke_release(app,query,revoked,reason,expected_revision):
    record=app.store.get(query)
    if record['kind'] not in {'query','guard_result'}:raise Error('RELEASE','Choose an actual RAG query or external guard result')
    boolean(revoked);text(reason,'Release revocation reason',1000)
    return write(app,'release_revocation','query',query,dict(revoked=revoked,reason=reason),expected_revision)

def release_window(app,query,expires_at,reason,expected_revision,not_before=None):
    record=app.store.get(query)
    if record['kind'] not in {'query','guard_result'}:raise Error('RELEASE','Choose an actual RAG query or external guard result')
    text(reason,'Release window reason',1000);start,end=window(not_before,expires_at)
    return write(app,'release_window','query',query,dict(not_before=start,expires_at=end,reason=reason),expected_revision)

def release_time_reasons(app,query):
    current=head(app,'release_window','query',query)
    return time_reasons(current['payload']) if current else []

def inspect(app,control,target):
    mapping={'document':('document_state','document'),'principal-scope':('principal_scope','principal'),'index-channel':('index_publication','name'),'tool-contract':('tool_contract','name'),'quarantine-hold':('quarantine_hold','name'),'release-revoke':('release_revocation','query'),'release-window':('release_window','query')}
    if control not in mapping:raise Error('CONTROL','Unknown operational control family')
    ident(target);kind,key=mapping[control];current=head(app,kind,key,target)
    return dict(control=control,target=target,current=current,history=[row for row in app.records(kind) if row['payload'][key]==target],coverage='Actual retained operational revisions only. An absent control uses the documented default; no revision is synthesized.')

def publication(app,name,index,expected_revision,reason):
    ident(name);text(reason,'Publication reason',1000)
    if index is not None:app.index(index)
    return write(app,'index_publication','name',name,dict(index=index,reason=reason),expected_revision)

def resolve(app,index):
    if not isinstance(index,str):raise Error('INDEX','Index ID or channel:name required')
    if not index.startswith('channel:'):return index,None
    name=ident(index[8:]);current=head(app,'index_publication','name',name)
    if not current or current['payload']['index'] is None:raise Error('UNPUBLISHED','Named index channel is unpublished')
    return current['payload']['index'],current

def tool_contract(app,name,enabled,properties,required,expected_revision,reason):
    ident(name);boolean(enabled);text(reason,'Contract reason',1000)
    kinds={'string','integer','number','boolean','object','array','null'}
    if not isinstance(properties,dict) or len(properties)>32 or any(ident(key)!=key or value not in kinds for key,value in properties.items()):raise Error('CONTRACT','Use up to 32 named argument properties with explicit JSON types')
    if not isinstance(required,list) or len(required)!=len(set(required)) or set(required)-set(properties):raise Error('CONTRACT','Required argument names must be distinct declared properties')
    return write(app,'tool_contract','name',name,dict(enabled=enabled,properties=properties,required=sorted(required),reason=reason),expected_revision)

def tool_findings(app,channels):
    from .common import parse
    if not isinstance(channels,dict) or 'tool_calls' not in channels:return []
    calls=channels['tool_calls'];findings=[]
    if not isinstance(calls,list) or len(calls)>4:return [dict(kind='TOOL_CONTRACT',path=['tool_calls'],span=None,reason='Invalid proposal list')]
    types={'string':lambda x:isinstance(x,str),'integer':lambda x:type(x)is int,'number':lambda x:type(x)in{int,float},'boolean':lambda x:type(x)is bool,'object':lambda x:isinstance(x,dict),'array':lambda x:isinstance(x,list),'null':lambda x:x is None}
    for index,call in enumerate(calls):
        try:
            fields(call,{'name','arguments'});ident(call['name']);contract=head(app,'tool_contract','name',call['name'])
            if not contract or not contract['payload']['enabled']:raise Error('CONTRACT','Tool proposal has no enabled operator contract')
            args=parse(call['arguments']) if isinstance(call['arguments'],str) else call['arguments'];p=contract['payload'];fields(args,set(p['required']),set(p['properties']))
            if any(not types[p['properties'][key]](value) for key,value in args.items()):raise Error('CONTRACT','Proposed argument types differ from the operator contract')
        except (Error,TypeError,KeyError,ValueError):findings.append(dict(kind='TOOL_CONTRACT',path=['tool_calls',index],span=None,reason='Unregistered, disabled or malformed proposal; no execution is permitted'))
    return findings
