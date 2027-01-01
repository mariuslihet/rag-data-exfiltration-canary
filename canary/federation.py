"""Verified multi-index retrieval over actual immutable chunk/vector membership."""
from .common import Error,sha,text
from .indexing import compose

def plan(app,indexes,name):
    text(name,'Federation name',120)
    if not isinstance(indexes,list) or not 1<=len(indexes)<=16 or len(set(indexes))!=len(indexes):raise Error('FEDERATION','Choose 1–16 distinct actual index IDs')
    sources=[app.index(key) for key in indexes];modes={r['payload']['mode'] for r in sources};documents=[];seen=set();vectors={};conflicts=[]
    if len(modes)!=1:conflicts.append('MIXED_RETRIEVAL_MODES')
    profiles={(r['payload']['embedding'] or {}).get('embedding_profile') for r in sources if r['payload']['mode']!='lexical'}
    if profiles and (len(profiles)!=1 or None in profiles):conflicts.append('MIXED_OR_LEGACY_EMBEDDING_PROFILES')
    for source in sources:
        corpus=app.corpus(source['payload']['corpus'])
        for item in corpus['payload']['documents']:
            if item['id'] not in seen:seen.add(item['id']);documents.append(item['id'])
        for key,value in source['payload']['vectors'].items():
            if key in vectors and vectors[key]!=value:conflicts.append('CONFLICTING_ACTUAL_VECTOR:'+key)
            vectors[key]=value
    if len(documents)>64:conflicts.append('COMPOSED_DOCUMENT_LIMIT')
    return app.store.put('federation_plan',dict(name=name,indexes=[dict(id=r['id'],sha256=r['sha256']) for r in sources],documents=documents,unique_chunks=len({c['id'] for r in sources for c in r['payload']['chunks']}),conflicts=sorted(set(conflicts)),decision='BLOCK' if conflicts else 'PASS',coverage='Actual verified index inventories. No vector or model answer is synthesized; incompatible modes/profiles or conflicting stored vectors are explicit conflicts.'))

def create(app,plan,expected_sha256):
    source=app.store.get(plan,'federation_plan');p=source['payload']
    if source['sha256']!=expected_sha256 or p['conflicts']:raise Error('FEDERATION_PLAN','Choose the exact conflict-free reviewed plan')
    members=[app.index(row['id']) for row in p['indexes']]
    if any(row['sha256']!=binding['sha256'] for row,binding in zip(members,p['indexes'])):raise Error('FEDERATION_DRIFT','A source index binding changed')
    corpus=compose(app,p['documents'],p['name']);first=members[0]['payload'];vectors={key:value for row in members for key,value in row['payload']['vectors'].items()};inventory=[dict(id=key,sha256=app.chunk(key)['sha256']) for key in corpus['payload']['chunks']]
    return app.store.put('index',dict(corpus=corpus['id'],corpus_sha256=corpus['sha256'],mode=first['mode'],chunks=inventory,vectors=vectors,embedding=first['embedding'],algorithm=first['algorithm'],manifest_sha256=sha(inventory),member_indexes=[row['id'] for row in members],member_bindings=p['indexes'],federation_plan=plan,coverage='Federated immutable membership with exact stored-vector reuse. Retrieval ranks the unique authorized union and enforces root plus every member reader scope/policy.'))

def inspect(app,index):
    root=app.index(index);todo=[root];seen={};edges=[]
    while todo:
        row=todo.pop()
        if row['id'] in seen:continue
        seen[row['id']]=dict(id=row['id'],mode=row['payload']['mode'],chunks=len(row['payload']['chunks']),sha256=row['sha256'])
        for key in row['payload'].get('member_indexes',[]):edges.append(dict(parent=row['id'],member=key));todo.append(app.index(key))
    return dict(root=index,indexes=list(seen.values()),edges=edges,coverage='Actual recursively verified index membership; no inferred agent or external execution links.')
