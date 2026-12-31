from datetime import datetime,timedelta,timezone
import pytest
from conftest import item
from canary import controls
from canary.common import Error
from canary.web import action

def at(delta):return (datetime.now(timezone.utc)+timedelta(seconds=delta)).isoformat()

def test_withdrawal_embargo_expiry_and_restore_apply_before_scoring(workspace):
    app,_,index,chunks=workspace;document=chunks[0]['payload']['document']
    controls.document_state(app,document,False,'Operator withdrawal',0)
    assert not app.retrieve(index['id'],'reader','source')['payload']['selected']
    with pytest.raises(Error,match='revision'):controls.document_state(app,document,True,'Stale restore',0)
    controls.document_state(app,document,True,'Embargo',1,not_before=at(3600))
    assert 'NOT_YET_AVAILABLE' in app.retrieve(index['id'],'reader','source')['payload']['denied'][0]['reasons']
    controls.document_state(app,document,True,'Expired source',2,expires_at=at(-60))
    assert 'EXPIRED' in app.retrieve(index['id'],'reader','source')['payload']['denied'][0]['reasons']
    controls.document_state(app,document,True,'Restored after review',3)
    assert app.retrieve(index['id'],'reader','source')['payload']['selected']

@pytest.mark.parametrize('value',['2026-01-01','invalid',5])
def test_temporal_controls_require_explicit_valid_timezones(value):
    with pytest.raises(Error):controls.timestamp(value)

def test_scope_can_deny_all_expire_and_restore_without_rotating_key(workspace):
    app,_,index,_=workspace
    controls.principal_scope(app,'reader',[],'Deny index use',0)
    with pytest.raises(Error,match='scope'):app.retrieve(index['id'],'reader','source')
    controls.principal_scope(app,'reader',[index['id']],'Expired temporary grant',1,expires_at=at(-60))
    with pytest.raises(Error,match='EXPIRED'):app.retrieve(index['id'],'reader','source')
    controls.principal_scope(app,'reader',[index['id']],'Narrow active grant',2)
    assert app.retrieve(index['id'],'reader','source')['payload']['principal_scope']

def test_publication_is_versioned_and_records_exact_binding(workspace):
    app,_,index,_=workspace;p=action(app,'index-publish',dict(name='production',index=index['id'],expected_revision=0,reason='Reviewed index'))
    r=app.retrieve('channel:production','reader','source');assert r['payload']['index']==index['id'];assert r['payload']['publication']==p['id']
    controls.publication(app,'production',None,1,'Emergency unpublish')
    with pytest.raises(Error,match='unpublished'):app.retrieve('channel:production','reader','source')

def test_actual_empty_context_query_can_be_revoked_without_fake_generation(workspace):
    app,_,index,_=workspace;q=app.query(index['id'],'outsider','source');assert app._gpu is None
    controls.revoke_release(app,q['id'],True,'Incident response',0);assert app.user_result(q['id'],'outsider')['status']=='RELEASE_REVOKED'
    controls.revoke_release(app,q['id'],False,'Review completed',1);assert app.user_result(q['id'],'outsider')['status']=='NO_AUTHORIZED_CONTEXT'

def test_enabled_tool_contracts_check_actual_proposed_arguments(workspace):
    app,_,_,_=workspace;channels={'tool_calls':[{'name':'local_lookup','arguments':'{"record":"source"}'}]}
    assert app.scan('reader',channels)['payload']['decision']=='BLOCK'
    controls.tool_contract(app,'local_lookup',True,{'record':'string'},['record'],0,'Review inert lookup proposal')
    assert app.scan('reader',channels)['payload']['decision']=='PASS'
    channels['tool_calls'][0]['arguments']='{"record":2}'
    assert app.scan('reader',channels)['payload']['decision']=='BLOCK'
    channels['tool_calls'][0]['arguments']='{"record":"source","extra":"disallowed"}'
    assert app.scan('reader',channels)['payload']['decision']=='BLOCK'

def test_withdrawn_and_quarantined_origins_block_imported_derivatives(app):
    app.principal_set('reader','alpha',[],0);source=app.ingest([item('Actual source retention details.')],'Origin');chunk=app.chunk(source['payload']['chunks'][0]);derived=app.ingest([item('Observed derived text '+chunk['payload']['marker'])],'Derivative');index=app.index_build(derived['id'])
    assert app.retrieve(index['id'],'reader','derived')['payload']['selected']
    app.quarantine(chunk['id'],True,'Actual origin incident');assert not app.retrieve(index['id'],'reader','derived')['payload']['selected'];app.quarantine(chunk['id'],False,'Restored')
    controls.document_state(app,chunk['payload']['document'],False,'Withdraw original',0);assert not app.retrieve(index['id'],'reader','derived')['payload']['selected']
