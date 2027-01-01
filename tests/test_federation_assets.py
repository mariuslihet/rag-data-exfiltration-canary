import pytest
from conftest import item
from canary import assets,controls,federation,governance,indexing,workflows,snapshots
from canary.common import Error
from canary.web import action

def test_federated_union_deduplicates_actual_members_and_enforces_member_scopes(workspace):
    app,corpus,index,chunks=workspace;other=app.index_build(corpus['id']);plan=federation.plan(app,[index['id'],other['id']],'Actual union');fed=federation.create(app,plan['id'],plan['sha256']);r=app.retrieve(fed['id'],'reader','source')['payload'];assert r['eligible_ids']==[chunks[0]['id']];assert len(fed['payload']['chunks'])==2
    controls.principal_scope(app,'reader',[fed['id']],'Root-only scope must not launder member access',0)
    with pytest.raises(Error,match='INDEX_NOT_GRANTED'):app.retrieve(fed['id'],'reader','source')

def test_member_retrieval_policy_cannot_be_bypassed_through_federation(workspace):
    app,corpus,index,chunks=workspace;other=app.index_build(corpus['id']);plan=federation.plan(app,[index['id'],other['id']],'Policy union');fed=federation.create(app,plan['id'],plan['sha256']);governance.retrieval_policy(app,index['id'],'reader',1,512,1,1,0,['missing'],False,'Actual source restrictions',0);assert not app.retrieve(fed['id'],'reader','source')['payload']['selected']

def test_source_revision_update_invalidates_live_bindings_but_not_historical_integrity(workspace,tmp_path):
    app,_,_,chunks=workspace;old=chunks[0]['payload']['document'];assets.publish(app,'handbook',old,False,False,'Actual initial source',0);index=app.asset_index_build(['handbook'],'Managed source');new=item('Actual revised handbook source and retention policy.',filename='revision.txt');plan=assets.update_plan(app,'handbook',new,False,True,'Reviewed byte update');update=app.source_update(plan['id'],new,plan['sha256'])
    with pytest.raises(Error,match='revision changed'):app.retrieve(index['id'],'reader','source')
    assert app.index(index['id'],_historical=True);assert action(app,'verify',{})['valid'];new_index=app.asset_index_build(['handbook'],'Current managed source');assert app.retrieve(new_index['id'],'reader','source')['payload']['selected'];assert indexing.index_diff(app,index['id'],new_index['id'])['payload']['added'];assert workflows.verify_evidence(workflows.evidence(app,new_index['id']))['valid']
    snapshot=app.snapshot_create(8*1024*1024);assert snapshots.verify(snapshot['payload']['path'],8*1024*1024)['valid']

def test_revisions_preserve_compartments_and_refuse_unreviewed_acl_changes(workspace):
    app,_,_,chunks=workspace;document=chunks[0]['payload']['document'];governance.document_attributes(app,document,['project'],['audit'],['reviewed'],'handbook','Actual source constraints',0);assets.publish(app,'handbook',document,False,False,'Register',0);new=app.ingest([item('Actual revised source text.')],'New bytes')['payload']['documents'][0]['id'];assets.publish(app,'handbook',new,True,False,'Preserve source controls',1);assert governance.attributes(app,new)['payload']['compartments']==['project'];assert not app.access(app.principal('reader')['payload'],new)[0]
    private=chunks[1]['payload']['document']
    with pytest.raises(Error,match='ACL differs'):assets.publish(app,'handbook',private,False,False,'Unreviewed change',2)

def test_source_diff_reports_exact_actual_ranges_without_copying_text(app):
    old='Actual retained café.\nUnchanged source line.\n';new='Actual retained naïve.\nUnchanged source line.\nAdded source line.\n';corpus=app.ingest([item(old,filename='before.txt'),item(new,filename='after.txt')],'Actual diff inputs');a,b=[r['id'] for r in corpus['payload']['documents']];diff=assets.document_diff(app,a,b);p=diff['payload'];assert not p['extracted_text_equal'] and not p['includes_content'];assert old not in str(diff) and new not in str(diff)
    for row in p['hunks']:
        for key,value in [('baseline',old),('candidate',new)]:
            section=row[key];assert value.encode()[section['byte_start']:section['byte_end']].decode()==value[section['char_start']:section['char_end']]
    explicit=assets.document_diff(app,a,b,include_content=True);assert explicit['payload']['hunks'][0]['before']=='Actual retained café.\n';assert workflows.verify_evidence(workflows.evidence(app,diff['id']))['valid'];assert app._gpu is None

def test_source_diff_refuses_incomplete_hunk_budget_and_shows_current_acl(app):
    corpus=app.ingest([item('Before first.\nShared unchanged.\nBefore last.\n'),item('After first.\nShared unchanged.\nAfter last.\n')],'Actual bounded changes');a,b=[r['id'] for r in corpus['payload']['documents']]
    with pytest.raises(Error,match='hunk budget'):assets.document_diff(app,a,b,max_hunks=1)
    assert not app.records('source_diff');acl=app.doc_acl(b)[0];app.acl_set(b,dict(acl,classification=2),0);diff=assets.document_diff(app,a,b);assert diff['payload']['current_acl']['changed'] and diff['payload']['current_acl']['candidate_revision']==1
