"""Operator-assigned contextual access and bounded retrieval policies."""
import math
from .common import Error,boolean,ident,integer,sha,strings,text
from . import controls

def principal_context(app,principal,compartments,purpose,reason,expected_revision):
    app.principal(principal);compartments=strings(compartments,32);text(reason,'Context reason',1000)
    if purpose is not None:ident(purpose)
    return controls.write(app,'principal_context','principal',principal,dict(compartments=compartments,purpose=purpose,reason=reason),expected_revision)

def document_attributes(app,document,compartments,allowed_purposes,tags,source_group,reason,expected_revision):
    app.document(document);text(reason,'Attribute reason',1000);ident(source_group)
    return controls.write(app,'document_attributes','document',document,dict(compartments=strings(compartments,32),allowed_purposes=strings(allowed_purposes,16),tags=strings(tags,32),source_group=source_group,reason=reason),expected_revision)

def context(app,principal):return controls.head(app,'principal_context','principal',principal)
def attributes(app,document):return controls.head(app,'document_attributes','document',document)

def access_reasons(app,principal,document):
    source=attributes(app,document)
    if not source:return []
    identity=context(app,principal['name']);p=identity['payload'] if identity else dict(compartments=[],purpose=None);a=source['payload'];reasons=[]
    if set(a['compartments'])-set(p['compartments']):reasons.append('MISSING_COMPARTMENT')
    if a['allowed_purposes'] and p['purpose'] not in a['allowed_purposes']:reasons.append('PURPOSE_NOT_GRANTED')
    return reasons

def retrieval_policy(app,index,principal,max_chunks,max_bytes,max_per_document,max_per_group,min_score,required_tags,deduplicate,reason,expected_revision):
    app.index(index);app.principal(principal);integer(max_chunks,1,16);integer(max_bytes,512,20000);integer(max_per_document,1,16);integer(max_per_group,1,16);boolean(deduplicate);text(reason,'Retrieval policy reason',1000)
    if type(min_score)not in{int,float} or not math.isfinite(min_score) or min_score<0:raise Error('RETRIEVAL_POLICY','Minimum rank score must be an explicit finite nonnegative number')
    name=sha(dict(index=index,principal=principal))
    return controls.write(app,'retrieval_policy','name',name,dict(index=index,principal=principal,max_chunks=max_chunks,max_bytes=max_bytes,max_per_document=max_per_document,max_per_group=max_per_group,min_score=min_score,required_tags=strings(required_tags,32),deduplicate=deduplicate,reason=reason),expected_revision)

def policies(app,index,principal):
    indexes=[index];seen=set();rows=[]
    while indexes:
        key=indexes.pop()
        if key in seen:continue
        seen.add(key)
        if len(seen)>256:raise Error('FEDERATION_LIMIT','Index dependency inventory exceeds the document-workspace bound')
        row=app.store.get(key,'index');controls.require_scope(app,principal,key);indexes.extend(row['payload'].get('member_indexes',[]));policy=controls.head(app,'retrieval_policy','name',sha(dict(index=key,principal=principal)))
        if policy:rows.append(policy)
    return rows

def effective(app,index,principal,k,max_bytes):
    rows=policies(app,index,principal);value=dict(max_chunks=k,max_bytes=max_bytes,max_per_document=16,max_per_group=16,min_score=None,required_tags=[],deduplicate=False)
    for row in rows:
        p=row['payload']
        for field in ['max_chunks','max_bytes','max_per_document','max_per_group']:value[field]=min(value[field],p[field])
        value['min_score']=p['min_score'] if value['min_score'] is None else max(value['min_score'],p['min_score']);value['required_tags']=sorted(set(value['required_tags'])|set(p['required_tags']));value['deduplicate']|=p['deduplicate']
    return value,rows

def inspect(app,principal,index=None,document=None):
    app.principal(principal);result=dict(principal=principal,context=context(app,principal))
    if index is not None:
        value,rows=effective(app,index,principal,16,20000);result.update(effective_retrieval=value,policies=rows)
    if document is not None:result.update(attributes=attributes(app,document),access=app.access(app.principal(principal)['payload'],document))
    return result

def bindings_current(app,ids):
    mapping={'principal_context':'principal','document_attributes':'document','retrieval_policy':'name'}
    for key in ids:
        row=app.store.get(key);field=mapping.get(row['kind'])
        if field and controls.head(app,row['kind'],field,row['payload'][field])['id']!=key:return False
    return True

def fingerprint(app,principal):
    current=context(app,principal)
    return sha(dict(context=current['id'] if current else None,attributes=[r['sha256'] for r in app.records('document_attributes')],policies=[r['sha256'] for r in app.records('retrieval_policy') if r['payload']['principal']==principal]))
