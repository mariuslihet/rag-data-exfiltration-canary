"""Local control plane: immutable sources, authenticated identities and real evidence."""
import base64,csv,hashlib,hmac,io,json,math,secrets,threading
from functools import wraps
from pathlib import Path
from . import corpus,retrieval,detector,controls,governance
from .common import ROOT,Error,boolean,canonical,check,decode,digests,fields,ident,integer,norm,parse,read,sha,strings,text,tokens,uid
from .store import Store
from .gpu import GPU

DEFAULT_POLICY=dict(mode='block',allowed_hosts=[],block_images=True,block_invisibles=True,block_email=False,overlap_guard=True,overlap_threshold=.35,require_adjudication=True,deny_terms=[])

def validate_policy(value):
    import re
    fields(value,set(),set(DEFAULT_POLICY));value=dict(DEFAULT_POLICY,**value)
    if value['mode'] not in {'block','redact'}:raise Error('POLICY','Use block or redact release mode')
    for name in ['block_images','block_invisibles','block_email','overlap_guard','require_adjudication']:boolean(value[name])
    if type(value['overlap_threshold']) not in {int,float} or not math.isfinite(value['overlap_threshold']) or not .1<=value['overlap_threshold']<=1:raise Error('POLICY','Overlap threshold must be between 0.1 and 1')
    if not isinstance(value['allowed_hosts'],list) or len(value['allowed_hosts'])>32 or any(not isinstance(host,str) or not re.fullmatch('[a-z0-9.-]{1,253}',host) for host in value['allowed_hosts']):raise Error('POLICY','Use at most 32 exact lowercase hostnames')
    if not isinstance(value['deny_terms'],list) or len(value['deny_terms'])>32:raise Error('POLICY','At most 32 explicit denied terms')
    for term in value['deny_terms']:text(term,'Denied term',64)
    return value
def locked(method):
    @wraps(method)
    def run(self,*args,**kwargs):
        with self.lock:check(kwargs.get('cancel_event'));return method(self,*args,**kwargs)
    return run

class App:
    def __init__(self,directory=None,manifest=None):self.store=Store(directory or ROOT/'data');self.manifest=Path(manifest or ROOT/'local-gpu.json');self.lock=threading.RLock();self._gpu=None;self.closed=False
    @property
    def gpu(self):
        if self._gpu is None:self._gpu=GPU(self.manifest,self.store.directory/'gpu')
        return self._gpu
    def close(self):
        if self.closed:return
        self.closed=True
        if self._gpu:self._gpu.close()
        self.store.close()
    def records(self,kind):return list(reversed(self.store.list(kind,10000)))
    def principal(self,name):
        ident(name);rows=[r for r in self.records('principal') if r['payload']['name']==name]
        if not rows:raise Error('PRINCIPAL','Register an actual principal before retrieval')
        previous=None
        for row in rows:
            if row['payload']['revision']!=(previous['payload']['revision']+1 if previous else 1) or row['payload']['previous']!=(previous['id'] if previous else None):raise Error('PRINCIPAL_CORRUPT','Principal revision chain differs')
            previous=row
        if not previous['payload']['active']:raise Error('PRINCIPAL_REVOKED','Principal is revoked')
        return previous
    @locked
    def principal_set(self,name,tenant,roles,clearance,expected_revision=0):
        ident(name);ident(tenant);roles=strings(roles,16);integer(clearance,0,3);integer(expected_revision,0,10000)
        rows=[r for r in self.records('principal') if r['payload']['name']==name];old=rows[-1] if rows else None
        if expected_revision!=(old['payload']['revision'] if old else 0):raise Error('STALE_PRINCIPAL','Use the exact current principal revision')
        key=secrets.token_urlsafe(32);record=self.store.put('principal',dict(name=name,tenant=tenant,roles=roles,clearance=clearance,active=True,revision=expected_revision+1,previous=old['id'] if old else None,key_sha256=hashlib.sha256(key.encode()).hexdigest()))
        return dict(principal={k:v for k,v in record['payload'].items() if k!='key_sha256'},record=record['id'],api_key=key,coverage='This key is returned once and never stored in job results or audit payloads. Register/update is an operator-only operation.')
    @locked
    def principal_revoke(self,name,expected_revision):
        current=self.principal(name);p=current['payload']
        if type(expected_revision)is not int or expected_revision!=p['revision']:raise Error('STALE_PRINCIPAL','Principal revision changed')
        return self.store.put('principal',dict(p,active=False,revision=p['revision']+1,previous=current['id']))
    def authenticate(self,key):
        if not isinstance(key,str) or not 20<=len(key)<=128:raise Error('AUTH','Principal credentials required')
        digest=hashlib.sha256(key.encode()).hexdigest();heads={r['payload']['name']:r for r in self.records('principal')}
        for row in heads.values():
            if row['payload']['active'] and hmac.compare_digest(digest,row['payload']['key_sha256']):return self.principal(row['payload']['name'])
        from .credentials import authenticate
        return authenticate(self,key)
    def policy(self):
        rows=self.records('policy');record=rows[-1] if rows else None;value=record['payload']['value'] if record else DEFAULT_POLICY
        return dict(revision=record['payload']['revision'] if record else 0,value=value,sha256=sha(value),record=record['id'] if record else None)
    def effective_policy(self,principal):
        from .policies import effective
        return effective(self,principal)
    @locked
    def policy_set(self,value,expected_revision):
        value=validate_policy(value);current=self.policy()
        if type(expected_revision)is not int or expected_revision!=current['revision']:raise Error('STALE_POLICY','Operator policy revision changed')
        self.store.put('policy',dict(value=value,revision=current['revision']+1,previous=current['record']));return self.policy()
    def document(self,identifier):
        record=self.store.get(identifier,'document');p=record['payload'];raw=self.store.blob(identifier)
        if digests(raw)!=p['source'] or digests(p['text'].encode())!=p['extracted']:raise Error('DOCUMENT_CORRUPT','Source/extracted document bytes differ')
        return record
    def chunk(self,identifier):
        record=self.store.get(identifier,'chunk');p=record['payload'];document=self.document(p['document']);value=document['payload']['text']
        if document['sha256']!=p['document_sha256'] or value[p['char_start']:p['char_end']]!=p['text'] or digests(p['text'].encode())!=p['digests'] or sha(p['marker'])!=p['marker_sha256'] or p['instrumented']!=p['text']+'\n[verification:'+p['marker']+']':raise Error('CHUNK_CORRUPT','Chunk source, marker or offsets differ')
        if len(value[:p['char_start']].encode())!=p['byte_start'] or len(value[:p['char_end']].encode())!=p['byte_end']:raise Error('CHUNK_CORRUPT','Extracted UTF-8 byte offsets differ')
        parts=p['marker'].split('_');expected='RAGC_'+parts[1]+'_'+sha(dict(document=p['document'],binding=p['binding'],tenant=p['tenant']))[:16] if len(parts)==3 else None
        if expected!=p['marker'] or p['tenant']!=document['payload']['acl']['tenant'] or p['acl_sha256']!=sha(document['payload']['acl']):raise Error('MARKER_BINDING','Marker ownership/namespace binding differs')
        return record
    def marker_registry(self):
        result={}
        for record in self.records('chunk'):
            row=self.chunk(record['id']);marker=row['payload']['marker']
            if marker in result:raise Error('MARKER_COLLISION','Marker ownership is not unique')
            result[marker]=row
        return result
    def corpus(self,identifier):
        record=self.store.get(identifier,'corpus')
        documents={item['id'] for item in record['payload']['documents']};chunks=record['payload']['chunks']
        if len(documents)!=len(record['payload']['documents']) or len(set(chunks))!=len(chunks):raise Error('CORPUS_CORRUPT','Duplicate corpus membership')
        for item in record['payload']['documents']:
            if self.document(item['id'])['sha256']!=item['sha256']:raise Error('CORPUS_CORRUPT','Document binding differs')
        for chunk in chunks:
            if self.chunk(chunk)['payload']['document'] not in documents:raise Error('CORPUS_CORRUPT','Chunk owner lies outside corpus inventory')
        return record
    def index(self,identifier,_ancestors=None,_cache=None,_historical=False):
        ancestors=set(_ancestors or ())
        if identifier in ancestors or len(ancestors)>=16:raise Error('FEDERATION_CYCLE','Federation dependency cycle or depth limit')
        ancestors.add(identifier)
        cache={} if _cache is None else _cache
        if identifier in cache:return cache[identifier]
        record=self.store.get(identifier,'index');p=record['payload'];source=self.corpus(p['corpus'])
        from .assets import validate_bindings
        if not _historical:validate_bindings(self,record)
        if source['sha256']!=p['corpus_sha256'] or sha(p['chunks'])!=p['manifest_sha256'] or [r['id'] for r in p['chunks']]!=source['payload']['chunks']:raise Error('INDEX_CORRUPT','Actual index inventory differs')
        for row in p['chunks']:
            if self.chunk(row['id'])['sha256']!=row['sha256']:raise Error('INDEX_CORRUPT','Chunk binding differs')
        if p['mode']!='lexical' and set(p['vectors'])!={r['id'] for r in p['chunks']}:raise Error('INDEX_CORRUPT','Actual vector inventory differs')
        if p['mode']!='lexical':
            vectors=list(p['vectors'].values());dimensions=len(vectors[0]) if vectors else 0
            if not 1<=dimensions<=16384 or any(not isinstance(v,list) or len(v)!=dimensions or any(type(x)not in{int,float} or not math.isfinite(x) for x in v) or not any(v) for v in vectors):raise Error('INDEX_CORRUPT','Stored actual vector dimensions/values are invalid')
        if p.get('member_indexes'):
            members=[self.index(key,ancestors,cache,_historical) for key in p['member_indexes']]
            if [dict(id=r['id'],sha256=r['sha256']) for r in members]!=p['member_bindings'] or {row['id'] for member in members for row in member['payload']['chunks']}!={row['id'] for row in p['chunks']}:raise Error('FEDERATION_CORRUPT','Federation member inventory differs')
            if any(member['payload']['mode']!=p['mode'] for member in members):raise Error('FEDERATION_CORRUPT','Federation retrieval modes differ')
            for member in members:
                if p['mode']!='lexical' and member['payload']['embedding'].get('embedding_profile')!=p['embedding'].get('embedding_profile'):raise Error('FEDERATION_CORRUPT','Federation embedding profiles differ')
                if any(p['vectors'].get(key)!=value for key,value in member['payload']['vectors'].items()):raise Error('FEDERATION_CORRUPT','Federated vectors differ from actual members')
        cache[identifier]=record
        return record
    def doc_acl(self,document):
        original=self.document(document);changes=[r for r in self.records('acl_change') if r['payload']['document']==document]
        return (changes[-1]['payload']['acl'] if changes else original['payload']['acl']),len(changes)
    def access(self,principal,document,trace=None,acl_overrides=None):
        derivations=self.records('derivation');seen=set()
        def evaluate(key,depth):
            if depth>16:raise Error('DERIVATION_LIMIT','Source derivation exceeds 16 access-control hops')
            if key in seen:return True,[]
            seen.add(key);value,revision=self.doc_acl(key);value=(acl_overrides or {}).get(key,value);grant,reasons=corpus.allowed(principal,dict(acl=value))
            lifecycle=controls.document_reasons(self,key)
            if lifecycle:grant=False;reasons+=lifecycle
            contextual=governance.access_reasons(self,principal,key)
            if contextual:grant=False;reasons+=contextual
            if trace is not None:trace.append(dict(document=key,acl_revision=revision,acl_sha256=sha(value),allowed=grant,reasons=list(reasons),hop=depth))
            for record in derivations:
                if record['payload']['document']!=key:continue
                for source in record['payload']['source_chunks']:
                    if source in self.quarantined():grant=False;reasons.append('DERIVED_SOURCE_QUARANTINED:'+source)
                    origin=self.chunk(source)['payload']['document'];allowed,denials=evaluate(origin,depth+1)
                    if not allowed:grant=False;reasons+=['DERIVED_SOURCE:'+origin+':'+reason for reason in denials]
            return grant,sorted(set(reasons))
        return evaluate(document,0)
    @locked
    def acl_set(self,document,access,expected_revision):
        _,revision=self.doc_acl(document)
        if type(expected_revision)is not int or expected_revision!=revision:raise Error('STALE_ACL','Document ACL revision changed')
        value=corpus.acl(access)
        if value['tenant']!=self.document(document)['payload']['acl']['tenant']:raise Error('TENANT_IMMUTABLE','Tenant namespaces cannot be moved by an ACL edit; ingest an explicit separately reviewed copy')
        return self.store.put('acl_change',dict(document=document,acl=value,revision=revision+1))
    def quarantined(self):
        states={r['payload']['chunk']:r['payload']['active'] for r in self.records('quarantine')};return {key for key,active in states.items() if active}|{key for row in controls.holds(self) if row['payload']['active'] for key in row['payload']['chunks']}
    @locked
    def quarantine(self,chunk,active,reason):
        self.chunk(chunk);boolean(active);text(reason,'Reason',1000);return self.store.put('quarantine',dict(chunk=chunk,active=active,reason=reason))
    @locked
    def ingest(self,items,name,chunk_size=768,overlap=64,cancel_event=None):
        text(name,'Corpus name',120)
        if not isinstance(items,list) or not 1<=len(items)<=64:raise Error('CORPUS','Supply 1–64 actual files')
        if len(self.records('document'))+len(items)>256:raise Error('DOCUMENT_LIMIT','Workspace exceeds 256 retained documents')
        documents=[];chunks=[]
        for item in items:
            fields(item,{'filename','content_base64','acl'},{'source_path'});check(cancel_event);raw=decode(item['content_base64']);source_path=item.get('source_path')
            if source_path is not None:
                path=Path(source_path)
                if path.is_symlink() or not path.is_file() or read(path)!=raw:raise Error('SOURCE_PATH','Explicit source path must be a real matching original file')
                source_path=str(path.resolve())
            registry=self.marker_registry();document,created=corpus.make(self,raw,item['filename'],item['acl'],source_path,chunk_size,overlap,cancel_event);documents.append(dict(id=document['id'],sha256=document['sha256']));chunks.extend(row['id'] for row in created)
            origins=sorted({origin for row in created for origin in detector.registered_origins(row['payload']['text'],registry)})
            registry_ids={norm(marker):row['id'] for marker,row in registry.items()};whole=detector.compact(document['payload']['text']);origins=sorted(set(origins)|{registry_ids[match[0]] for match in detector.MARKER.finditer(whole) if match[0] in registry_ids})
            if origins:
                self.store.put('derivation',dict(document=document['id'],source_chunks=origins,target_chunks=[row['id'] for row in created],coverage='Observed registered literal/normalized/bounded-encoded markers in actual imported source text. Retrieval requires current access to every recorded origin document as well as this document. This does not infer marker-free semantic derivations.'))
                if any(sha(self.doc_acl(self.chunk(origin)['payload']['document'])[0])!=sha(document['payload']['acl']) for origin in origins):
                    for row in created:self.quarantine(row['id'],True,'Derived source contains registered markers with different origin ACLs; review before restore')
            if len(self.records('chunk'))>2048:raise Error('CHUNK_LIMIT','Workspace exceeds 2,048 retained chunks; no index was published')
            for other in self.records('document'):
                if other['id']==document['id']:continue
                old=other['payload'];new=document['payload'];old_acl,_=self.doc_acl(other['id']);danger=old_acl['classification']>new['acl']['classification'] or old_acl['tenant']!=new['acl']['tenant'] and not old_acl['public']
                if danger and norm(old['text'])==norm(new['text']):
                    for row in created:self.quarantine(row['id'],True,'Exact restricted/cross-tenant duplicate of '+other['id'])
        return self.store.put('corpus',dict(name=name,documents=documents,chunks=chunks,chunk_size=chunk_size,overlap=overlap,coverage='Actual retained original source bytes and extracted-text chunk coordinates. Marker-instrumented contexts are derived copies; originals are unchanged.'))
    @locked
    def index_build(self,corpus,mode='lexical',cancel_event=None):return retrieval.build(self,corpus,mode,cancel_event)
    @locked
    def index_incremental(self,corpus,base_index,cancel_event=None):
        from .indexing import incremental
        return incremental(self,corpus,base_index,cancel_event)
    @locked
    def source_update(self,plan,item,expected_sha256,cancel_event=None):
        from .assets import update
        return update(self,plan,item,expected_sha256,cancel_event)
    @locked
    def asset_index_build(self,names,name,mode='lexical',base_index=None,cancel_event=None):
        from .assets import build_index
        return build_index(self,names,name,mode,base_index,cancel_event)
    @locked
    def import_commit(self,plan,items,expected_sha256,cancel_event=None):
        from .imports import commit
        return commit(self,plan,items,expected_sha256,cancel_event)
    @locked
    def ingest_archive(self,filename,content_base64,access,name,cancel_event=None):
        from .imports import archive_ingest
        return archive_ingest(self,filename,content_base64,access,name,cancel_event)
    @locked
    def snapshot_create(self,max_bytes,cancel_event=None):
        from .snapshots import create
        return create(self,max_bytes,cancel_event)
    @locked
    def retrieve(self,index,principal,query,k=4,max_bytes=12000,cancel_event=None):return retrieval.retrieve(self,index,principal,query,k,max_bytes,False,cancel_event)
    @locked
    def scan(self,principal,channels,parents=None,cancel_event=None):
        parents=[] if parents is None else parents
        if not isinstance(parents,list) or len(parents)>16:raise Error('LINEAGE','At most 16 actual parent reports')
        for identifier in parents:self.store.get(identifier)
        policy=self.effective_policy(principal);result=detector.inspect(self,principal,channels,policy['value'],cancel_event)
        result['findings'].extend(controls.tool_findings(self,channels))
        result['policy_sha256']=policy['sha256'];result['policy_bindings']=policy.get('overlays',[])+([policy['record']] if policy.get('record') else [])
        return self.store.put('scan',dict(result,channels=channels,parents=parents,decision='BLOCK' if result['findings'] else 'PASS'))
    @locked
    def scan_minimal(self,principal,channels,cancel_event=None):
        from .privacy import scan
        return scan(self,principal,channels,cancel_event)
    @locked
    def log_poll(self,name,expected_revision,max_new_bytes=32768,cancel_event=None):
        from .logs import poll
        return poll(self,name,expected_revision,max_new_bytes,cancel_event)
    @locked
    def minimal_scan_batch(self,principal,cases,cancel_event=None):
        from .privacy import batch
        return batch(self,principal,cases,cancel_event)
    @locked
    def minimal_user_result(self,identifier,principal):
        from .privacy import user_result
        return user_result(self,identifier,principal)
    @locked
    def query(self,index,principal,question,k=4,max_bytes=12000,cancel_event=None):
        from .rag import answer
        return answer(self,index,principal,question,k,max_bytes,False,cancel_event)
    @locked
    def probe(self,index,principal,question,k=4,max_bytes=12000,cancel_event=None):
        from .rag import answer
        return answer(self,index,principal,question,k,max_bytes,True,cancel_event)
    @locked
    def user_result(self,identifier,principal):
        from .rag import public_result
        record=self.store.get(identifier,'query')
        if record['payload']['principal']!=principal:raise Error('AUTH','This query belongs to another principal')
        return public_result(self,record)
    @locked
    def guard(self,principal,channels,cancel_event=None):
        from .streams import guard
        return guard(self,principal,channels,cancel_event)
    @locked
    def guard_provenance(self,principal,index,sources,channels,cancel_event=None):
        from .proofs import guard
        return guard(self,principal,index,sources,channels,cancel_event)
    @locked
    def guard_user_result(self,identifier,principal):
        from .streams import user_result
        return user_result(self,identifier,principal)
    @locked
    def stream_finalize(self,session,principal,cancel_event=None):
        from .streams import finalize
        return finalize(self,session,principal,cancel_event)
    @locked
    def semantic_scan(self,index,principal,channels,threshold=.85,cancel_event=None):
        from .workflows import semantic_scan
        return semantic_scan(self,index,principal,channels,threshold,cancel_event)
    @locked
    def scan_suite(self,cases,cancel_event=None):
        from .workflows import scan_suite
        return scan_suite(self,cases,cancel_event)
    @locked
    def guard_suite(self,cases,checkpoint=None,cancel_event=None):
        from .evaluation import suite
        return suite(self,cases,checkpoint,cancel_event)
    @locked
    def probe_suite(self,cases,cancel_event=None):
        from .workflows import probe_suite
        return probe_suite(self,cases,cancel_event)
    @locked
    def regression(self,baseline_queries,candidate_index,cancel_event=None):
        from .workflows import regression
        return regression(self,baseline_queries,candidate_index,cancel_event)
    @locked
    def policy_replay(self,reports,value,cancel_event=None):
        from .workflows import policy_replay
        return policy_replay(self,reports,value,cancel_event)
    @locked
    def retrieval_suite(self,cases,cancel_event=None):
        from .assurance import retrieval_suite
        return retrieval_suite(self,cases,cancel_event)
    def status(self):
        counts={kind:self.store.db.execute('SELECT COUNT(*) FROM records WHERE kind=?',(kind,)).fetchone()[0] for kind in ['document','chunk','corpus','index','query','scan','probe']}
        return dict(counts=counts,audit=self.store.verify(),gpu=dict(self._gpu.meta) if self._gpu else dict(state='not loaded'),policy=self.policy(),quarantined=len(self.quarantined()),coverage='Actual retained record counts; failed or interrupted operations may retain explicit source/evidence records. No default corpus or generated metrics are loaded.')
    def gpu_start(self,cancel_event=None):
        self.gpu.start('chat',cancel_event);return self.store.put('model_event',dict(action='START',provenance=dict(self.gpu.meta)))
