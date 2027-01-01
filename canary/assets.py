"""Managed source revisions with explicit byte/ACL review and live index bindings."""
from .common import Error,boolean,digests,ident,integer,sha,text,check
from . import controls,imports
from .streams import security_fingerprint
from .indexing import compose

def resolve(app,name):
    ident(name);row=controls.head(app,'source_asset','name',name)
    if not row or row['payload']['document'] is None:raise Error('ASSET_WITHDRAWN','Logical source is absent or withdrawn')
    app.document(row['payload']['document']);return row

def publish(app,name,document,retire_previous,allow_acl_change,reason,expected_revision):
    ident(name);boolean(retire_previous);boolean(allow_acl_change);text(reason,'Source revision reason',1000);new=app.document(document);access,_=app.doc_acl(document);old=controls.head(app,'source_asset','name',name)
    integer(expected_revision,0,10000)
    if expected_revision!=(old['payload']['revision'] if old else 0):raise Error('STALE_CONTROL','Use the exact current logical source revision')
    if old:
        if old['payload']['tenant']!=access['tenant']:raise Error('TENANT_IMMUTABLE','A logical source cannot move tenant ownership')
        previous=old['payload']['last_document'];old_acl,_=app.doc_acl(previous)
        if sha(old_acl)!=sha(access) and not allow_acl_change:raise Error('SOURCE_ACL_REVIEW','New source ACL differs; an explicit reviewed ACL-change choice is required')
        from . import governance
        inherited=governance.attributes(app,previous);assigned=governance.attributes(app,document)
        if inherited:
            fields=['compartments','allowed_purposes','tags','source_group'];values={key:inherited['payload'][key] for key in fields}
            if assigned and any(assigned['payload'][key]!=values[key] for key in fields):raise Error('SOURCE_ATTRIBUTES_REVIEW','Existing target attributes differ from inherited source controls')
            if not assigned:governance.document_attributes(app,document,**values,reason='Inherited from logical source '+name,expected_revision=0)
    record=controls.write(app,'source_asset','name',name,dict(document=document,last_document=document,tenant=access['tenant'],reason=reason),expected_revision)
    if old and retire_previous and old['payload']['document'] and old['payload']['document']!=document:
        previous=old['payload']['document'];current=controls.head(app,'document_state','document',previous);controls.document_state(app,previous,False,'Superseded by '+record['id'],current['payload']['revision'] if current else 0)
    return record

def withdraw(app,name,withdraw_document,reason,expected_revision):
    boolean(withdraw_document);text(reason,'Withdrawal reason',1000);old=resolve(app,name);p=old['payload'];row=controls.write(app,'source_asset','name',name,dict(document=None,last_document=p['last_document'],tenant=p['tenant'],reason=reason),expected_revision)
    if withdraw_document:
        current=controls.head(app,'document_state','document',p['document']);controls.document_state(app,p['document'],False,reason,current['payload']['revision'] if current else 0)
    return row

def inspect(app,name):
    ident(name);head=controls.head(app,'source_asset','name',name)
    return dict(name=name,current=head,history=[row for row in app.records('source_asset') if row['payload']['name']==name],indexes=[row['id'] for row in app.records('index') if any(binding['name']==name for binding in row['payload'].get('asset_bindings',[]))],coverage='Actual logical-source revisions and immutable index bindings; originals are retained, never silently replaced.')

def update_plan(app,name,item,allow_acl_change,retire_previous,reason):
    old=resolve(app,name);boolean(allow_acl_change);boolean(retire_previous);text(reason,'Source update reason',1000);prepared=imports.preflight(app,[item],'Source update '+name);access=item['acl'];old_acl,_=app.doc_acl(old['payload']['document'])
    from .corpus import acl
    new_acl=acl(access)
    if new_acl['tenant']!=old['payload']['tenant']:raise Error('TENANT_IMMUTABLE','A source update cannot move tenant ownership')
    if sha(new_acl)!=sha(old_acl) and not allow_acl_change:raise Error('SOURCE_ACL_REVIEW','Actual proposed ACL differs from the current source')
    return app.store.put('source_update_plan',dict(name=name,source_asset=old['id'],import_plan=prepared['id'],input_sha256=sha(item),retire_previous=retire_previous,allow_acl_change=allow_acl_change,reason=reason,security_sha256=security_fingerprint(app),coverage='Actual preflight-bound update bytes and existing source revision. No source pointer has changed.'))

def update(app,plan,item,expected_sha256,cancel_event=None):
    row=app.store.get(plan,'source_update_plan');p=row['payload'];old=resolve(app,p['name'])
    if row['sha256']!=expected_sha256 or sha(item)!=p['input_sha256'] or old['id']!=p['source_asset'] or security_fingerprint(app)!=p['security_sha256']:raise Error('STALE_SOURCE_PLAN','Source, input or security state changed; review a new update plan')
    result=app.ingest([item],'Source update '+p['name'],cancel_event=cancel_event);check(cancel_event);document=result['payload']['documents'][0]['id'];published=publish(app,p['name'],document,p['retire_previous'],p['allow_acl_change'],p['reason'],old['payload']['revision'])
    return app.store.put('source_update',dict(plan=plan,source_asset=published['id'],corpus=result['id'],document=document))

def build_index(app,names,name,mode='lexical',base_index=None,cancel_event=None):
    if not isinstance(names,list) or not 1<=len(names)<=64 or len(set(names))!=len(names):raise Error('ASSETS','Choose 1–64 distinct logical source names')
    assets=[resolve(app,key) for key in names];documents=list(dict.fromkeys(row['payload']['document'] for row in assets));corpus=compose(app,documents,name)
    if base_index is not None:
        if app.index(base_index,_historical=True)['payload']['mode']!=mode:raise Error('INDEX_MODE','Incremental managed-source mode differs from the verified base')
        base=app.index_incremental(corpus['id'],base_index,cancel_event)
    else:base=app.index_build(corpus['id'],mode,cancel_event)
    check(cancel_event)
    payload=dict(base['payload'],base_index=base['id'],asset_bindings=[dict(name=row['payload']['name'],id=row['id'],sha256=row['sha256']) for row in assets])
    return app.store.put('index',payload)

def validate_bindings(app,index):
    for binding in index['payload'].get('asset_bindings',[]):
        current=controls.head(app,'source_asset','name',binding['name'])
        if not current or current['id']!=binding['id'] or current['sha256']!=binding['sha256']:raise Error('SOURCE_VERSION_CHANGED','Managed source revision changed; rebuild the source-backed index')

def document_diff(app,baseline_document,candidate_document,max_hunks=128,include_content=False):
    from difflib import SequenceMatcher
    from . import governance
    integer(max_hunks,1,256);boolean(include_content);left=app.document(baseline_document);right=app.document(candidate_document);a=left['payload']['text'];b=right['payload']['text'];old=a.splitlines(keepends=True);new=b.splitlines(keepends=True)
    if max(len(old),len(new))>4096:raise Error('SOURCE_DIFF_LIMIT','Compare sources with at most 4,096 extracted lines each')
    def positions(lines):
        chars=[0];bytes_=[0]
        for line in lines:chars.append(chars[-1]+len(line));bytes_.append(bytes_[-1]+len(line.encode()))
        return chars,bytes_
    ac,ab=positions(old);bc,bb=positions(new);hunks=[];added=removed=0
    for kind,i,j,k,l in SequenceMatcher(None,old,new,autojunk=True).get_opcodes():
        if kind=='equal':continue
        if len(hunks)>=max_hunks:raise Error('SOURCE_DIFF_LIMIT','Actual changes exceed the explicit hunk budget; no incomplete diff is published')
        before=''.join(old[i:j]);after=''.join(new[k:l]);removed+=len(before);added+=len(after);row=dict(operation=kind,baseline=dict(line_start=i+1,line_end_exclusive=j+1,char_start=ac[i],char_end=ac[j],byte_start=ab[i],byte_end=ab[j],digests=digests(before.encode())),candidate=dict(line_start=k+1,line_end_exclusive=l+1,char_start=bc[k],char_end=bc[l],byte_start=bb[k],byte_end=bb[l],digests=digests(after.encode())))
        if include_content:row.update(before=before,after=after)
        hunks.append(row)
    old_acl,old_revision=app.doc_acl(baseline_document);new_acl,new_revision=app.doc_acl(candidate_document);attributes=[governance.attributes(app,key) for key in [baseline_document,candidate_document]];fields=['compartments','allowed_purposes','tags','source_group'];attribute_values=[{key:row['payload'][key] for key in fields} if row else None for row in attributes]
    acl_bindings=[row['id'] for row in app.records('acl_change') if row['payload']['document'] in {baseline_document,candidate_document}]
    return app.store.put('source_diff',dict(baseline_document=baseline_document,candidate_document=candidate_document,baseline_document_sha256=left['sha256'],candidate_document_sha256=right['sha256'],baseline_source=left['payload']['source'],candidate_source=right['payload']['source'],original_bytes_equal=left['payload']['source']==right['payload']['source'],extracted_text_equal=a==b,parser_changed=left['payload']['parser']!=right['payload']['parser'],hunks=hunks,removed_characters=removed,added_characters=added,current_acl=dict(baseline=old_acl,candidate=new_acl,baseline_revision=old_revision,candidate_revision=new_revision,changed=old_acl!=new_acl),acl_bindings=acl_bindings,attribute_bindings=[row['id'] if row else None for row in attributes],attributes_changed=attribute_values[0]!=attribute_values[1],includes_content=include_content,coverage='Actual retained original digests and complete line-sequence differences in extracted UTF-8 text. Character/byte offsets are zero-based, end-exclusive; line numbers are one-based with exclusive ends. Empty insertion/deletion ranges are intentional. Current ACL/attribute comparisons describe current controls rather than historical creation-time authorization. Matching is deterministic but not a claim of a minimal edit script, semantic equivalence, or PDF object-byte coordinates. Text is omitted unless explicitly requested by the operator.'))
