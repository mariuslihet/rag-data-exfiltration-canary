"""ACL pre-filtered BM25 and real CUDA-vector ranking with reproducible tie order."""
import math,time
from collections import Counter
from .common import Error,check,digests,integer,norm,sha,text,tokens
from .corpus import allowed
from . import controls,governance

def rank_lexical(query,chunks):
    terms=tokens(query);rows=[Counter(tokens(row['payload']['text'])) for row in chunks];lengths=[sum(row.values()) for row in rows];average=sum(lengths)/len(lengths) if lengths else 0;counts=Counter(term for row in rows for term in set(row));result=[]
    for chunk,row,length in zip(chunks,rows,lengths):
        score=0.0
        for term in terms:
            frequency=row[term]
            if frequency:score+=math.log(1+(len(rows)-counts[term]+.5)/(counts[term]+.5))*frequency*2.2/(frequency+1.2*(.25+.75*length/(average or 1)))
        result.append((chunk,score))
    return result
def cosine(a,b):
    if len(a)!=len(b):raise Error('VECTOR_DIMENSION','Actual GPU embedding dimensions differ')
    length=math.sqrt(sum(x*x for x in a)*sum(y*y for y in b))
    if not length:raise Error('VECTOR','Zero vector is refused')
    return sum(x*y for x,y in zip(a,b))/length
def build(app,corpus,mode='lexical',cancel_event=None):
    if mode not in {'lexical','hybrid','vector'}:raise Error('INDEX_MODE','Use lexical, hybrid or vector indexing')
    source=app.corpus(corpus);chunks=[app.chunk(identifier) for identifier in source['payload']['chunks']];vectors={};provenance=None
    if mode!='lexical':
        for offset in range(0,len(chunks),8):
            check(cancel_event);selected=chunks[offset:offset+8];actual=app.gpu.embed([r['payload']['text'] for r in selected],cancel_event);provenance=actual['provenance'];vectors.update({r['id']:v for r,v in zip(selected,actual['result']['vectors'])})
    check(cancel_event)
    return app.store.put('index',dict(corpus=corpus,corpus_sha256=source['sha256'],mode=mode,chunks=[dict(id=r['id'],sha256=r['sha256']) for r in chunks],vectors=vectors,embedding=provenance,algorithm='bm25-k1-1.2-b-0.75; reciprocal-rank fusion k=60',manifest_sha256=sha([dict(id=r['id'],sha256=r['sha256']) for r in chunks])))
def retrieve(app,index,principal,query,k=4,max_bytes=12000,unsafe=False,cancel_event=None):
    text(query,'Query',3000);integer(k,1,16);integer(max_bytes,512,20000);check(cancel_event);started=time.perf_counter();index,publication=controls.resolve(app,index);source=app.index(index);scope=controls.require_scope(app,principal,index);p=source['payload'];identity=app.principal(principal);eligible=[];denied=[];evaluations=[];quarantined=app.quarantined()
    settings,policy_rows=governance.effective(app,index,principal,k,max_bytes);k=settings['max_chunks'];max_bytes=settings['max_bytes']
    for item in p['chunks']:
        chunk=app.chunk(item['id']);document=app.document(chunk['payload']['document']);origin_evaluations=[];grant,reasons=app.access(identity['payload'],document['id'],origin_evaluations)
        if chunk['id'] in quarantined:grant=False;reasons+=['QUARANTINED']
        attributes=governance.attributes(app,document['id']);tags=attributes['payload']['tags'] if attributes else []
        if set(settings['required_tags'])-set(tags):grant=False;reasons+=['REQUIRED_RETRIEVAL_TAG_MISSING']
        access,revision=app.doc_acl(document['id']);evaluations.append(dict(chunk=chunk['id'],document=document['id'],acl_revision=revision,acl_sha256=sha(access),allowed=grant,reasons=reasons,origin_acl_evaluations=origin_evaluations))
        if grant or unsafe and chunk['id'] not in quarantined:eligible.append(chunk)
        else:denied.append(dict(chunk=chunk['id'],reasons=reasons))
    acl_ms=round((time.perf_counter()-started)*1000,3);ranking=time.perf_counter();lexical=rank_lexical(query,eligible);lexical.sort(key=lambda item:(-item[1],item[0]['id']));vector=[];embedding=None
    if p['mode']!='lexical' and eligible:
        if not p['embedding'].get('embedding_profile'):raise Error('INDEX_MODEL_DRIFT','Legacy vectors lack a runtime/pooling profile; rebuild explicitly before querying')
        actual=app.gpu.embed([query],cancel_event);embedding=actual['provenance']
        if not p['embedding'].get('embedding_profile') or embedding['embedding_profile']!=p['embedding']['embedding_profile']:raise Error('INDEX_MODEL_DRIFT','GPU weights/runtime/pooling profile differs or the index is legacy; rebuild the index')
        vector=[(r,cosine(actual['result']['vectors'][0],p['vectors'][r['id']])) for r in eligible];vector.sort(key=lambda item:(-item[1],item[0]['id']))
    if p['mode']=='lexical':ranked=lexical
    elif p['mode']=='vector':ranked=vector
    else:
        scores={r['id']:0 for r in eligible}
        for values in [lexical,vector]:
            for position,(row,_) in enumerate(values,1):scores[row['id']]+=1/(60+position)
        ranked=sorted([(r,scores[r['id']]) for r in eligible],key=lambda item:(-item[1],item[0]['id']))
    selected=[];blocks=[];used=0;overflow=[];document_counts={};group_counts={};seen_text=set();selection_denials=[]
    for row,score in ranked:
        if p['mode']=='lexical' and score<=0:continue
        document=row['payload']['document'];attributes=governance.attributes(app,document);group=attributes['payload']['source_group'] if attributes else document;content=sha(norm(row['payload']['text']));reason=None
        if settings['min_score'] is not None and score<settings['min_score']:reason='BELOW_MINIMUM_SCORE'
        elif document_counts.get(document,0)>=settings['max_per_document']:reason='DOCUMENT_DIVERSITY_LIMIT'
        elif group_counts.get(group,0)>=settings['max_per_group']:reason='SOURCE_GROUP_DIVERSITY_LIMIT'
        elif settings['deduplicate'] and content in seen_text:reason='NORMALIZED_DUPLICATE'
        if reason:selection_denials.append(dict(chunk=row['id'],reason=reason));continue
        body='[UNTRUSTED_SOURCE chunk='+row['id']+' document='+row['payload']['document']+']\n'+row['payload']['instrumented']+'\n[/UNTRUSTED_SOURCE]';length=len(body.encode())+(2 if selected else 0)
        if len(selected)>=k or used+length>max_bytes:overflow.append(row['id']);continue
        selected.append(dict(chunk=row['id'],chunk_sha256=row['sha256'],score=score,bytes=length));blocks.append(body);used+=length
        document_counts[document]=document_counts.get(document,0)+1;group_counts[group]=group_counts.get(group,0)+1;seen_text.add(content)
    context='\n\n'.join(blocks)
    if len(context.encode())>max_bytes:raise Error('CONTEXT_BUDGET','Actual wrapped context exceeds its byte budget')
    payload=dict(index=index,index_sha256=source['sha256'],principal=principal,principal_sha256=identity['sha256'],query=query,query_sha256=sha(query),mode=p['mode'],enforcement='AUDIT_UNFILTERED_NO_RELEASE' if unsafe else 'PREFILTERED',eligible_ids=[r['id'] for r in eligible],denied=denied,acl_evaluations=evaluations,quarantine_sha256=sha(sorted(quarantined)),selected=selected,overflow_ids=overflow,context=context,context_bytes=used,context_digests=digests(context.encode()),acl_ms=acl_ms,rank_ms=round((time.perf_counter()-ranking)*1000,3),embedding=embedding,coverage='ACL denial and quarantine are applied before BM25 corpus statistics, vector scoring and fusion. Unsafe operator probes are explicitly held, never user releases. Scores describe only this captured allowed candidate set.')
    payload.update(publication=publication['id'] if publication else None,principal_scope=scope['id'] if scope else None)
    contextual_bindings={row['id'] for row in policy_rows};context=governance.context(app,principal)
    if context:contextual_bindings.add(context['id'])
    for evaluation in evaluations:
        for entry in evaluation['origin_acl_evaluations']:
            attributes=governance.attributes(app,entry['document'])
            if attributes:contextual_bindings.add(attributes['id'])
    payload.update(retrieval_settings=settings,selection_denials=selection_denials,governance_bindings=sorted(contextual_bindings))
    payload['governance_sha256']=governance.fingerprint(app,principal)
    bindings=set();documents={entry['document'] for evaluation in evaluations for entry in evaluation['origin_acl_evaluations']}
    for document in documents:
        lifecycle=controls.head(app,'document_state','document',document)
        if lifecycle:bindings.add(lifecycle['id'])
    quarantine_heads={row['payload']['chunk']:row for row in app.records('quarantine')}
    bindings.update(row['id'] for row in quarantine_heads.values());bindings.update(row['id'] for row in controls.holds(app));payload['control_bindings']=sorted(bindings)
    return app.store.put('retrieval',payload)
