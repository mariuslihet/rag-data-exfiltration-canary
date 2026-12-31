import pytest
from canary import streams,controls,workflows
from canary.common import Error
from canary.web import action
from test_http_cli import live

def open_actual(app,**kw):return action(app,'stream-open',dict(principal='reader',name='Actual channel validation',max_bytes=1024,max_events=8,**kw))['id']

def test_fragmented_registered_marker_is_detected_before_any_release(workspace):
    app,_,_,chunks=workspace;session=open_actual(app);marker=chunks[1]['payload']['marker'];a=action(app,'stream-append',dict(session=session,principal='reader',channel='z_prefix',fragment=marker[:23],expected_sequence=0));assert not a['released']
    b=action(app,'stream-append',dict(session=session,principal='reader',channel='a_suffix',fragment=marker[23:],expected_sequence=1));assert b['decision']=='BLOCK' and not b['released'];assert app._gpu is None
    result=app.stream_finalize(session,'reader');assert result['payload']['decision']=='BLOCK';assert app.guard_user_result(result['id'],'reader')['channels'] is None
    assert workflows.verify_evidence(workflows.evidence(app,result['id']))['valid']
    with pytest.raises(Error,match='finalized'):action(app,'stream-append',dict(session=session,principal='reader',channel='more',fragment='Actual later fragment',expected_sequence=2))

def test_stream_owner_sequence_and_budget_enforced(workspace):
    app,_,_,_=workspace;session=open_actual(app)
    with pytest.raises(Error,match='another principal'):streams.state(app,session,'finance')
    with pytest.raises(Error,match='sequence'):action(app,'stream-append',dict(session=session,principal='reader',channel='answer',fragment='Actual fragment',expected_sequence=1))
    with pytest.raises(Error,match='budget'):action(app,'stream-append',dict(session=session,principal='reader',channel='answer',fragment='x'*1025,expected_sequence=0))
    assert streams.inspect_session(app,session,'reader')['sequence']==0

def test_policy_change_invalidates_open_session(workspace):
    app,_,_,_=workspace;session=open_actual(app);app.policy_set(dict(block_email=True),0)
    with pytest.raises(Error,match='policy changed'):streams.state(app,session,'reader')

def test_guard_checks_real_supplied_channels_and_current_security_binding(workspace):
    app,_,_,chunks=workspace;app.policy_set(dict(require_adjudication=False),0);channels={'logs':'Actual local operation completed without outbound requests.'};record=app.guard('reader',channels);assert app.guard_user_result(record['id'],'reader')['channels']==channels;assert app._gpu is None
    controls.document_state(app,chunks[0]['payload']['document'],False,'Withdraw related workspace data',0);assert app.guard_user_result(record['id'],'reader')['status']=='GUARD_BINDING_CHANGED'

def test_unauthorized_guard_result_and_explicit_abort(workspace):
    app,_,_,chunks=workspace;record=app.guard('reader',{'logs':chunks[1]['payload']['marker']})
    with pytest.raises(Error,match='another'):app.guard_user_result(record['id'],'finance')
    session=open_actual(app);action(app,'stream-abort',dict(session=session,principal='reader',reason='Actual caller cancelled'));assert streams.inspect_session(app,session,'reader')['closed']

def test_external_guard_release_can_be_individually_revoked(workspace):
    app,_,_,_=workspace;app.policy_set(dict(require_adjudication=False),0);record=app.guard('reader',{'logs':'Actual local operation data'});controls.revoke_release(app,record['id'],True,'Operator withdrawal',0);assert app.guard_user_result(record['id'],'reader')['status']=='RELEASE_REVOKED'

def test_reader_http_stream_and_guard_do_not_expose_operator_reports(live):
    from canary.client import Client
    server,operator=live;key=operator.action('principal-set',name='reader',tenant='alpha',roles=[],clearance=0)['api_key'];other=operator.action('principal-set',name='other',tenant='alpha',roles=[],clearance=0)['api_key'];operator.action('policy-set',value={'require_adjudication':False},expected_revision=0);client=Client(server.server_port,key)
    session=client.request('/api/stream/open',dict(name='Actual HTTP fragments',max_bytes=512,max_events=4))['session'];client.request('/api/stream/append',dict(session=session,channel='logs',fragment='Actual application log fragment.',expected_sequence=0))
    status=client.request('/api/stream/status',dict(session=session));assert set(status)=={'session','sequence','closed','bytes','released'}
    with pytest.raises(Error):Client(server.server_port,other).request('/api/stream/status',dict(session=session))
    job=client.request('/api/stream/finalize',dict(session=session));release=client.wait(job,True);assert release['channels']['transport']=='Actual application log fragment.'
    with pytest.raises(Error):client.get('report',id=release['id'])
    with pytest.raises(Error):client.request('/api/guard',dict(principal='other',channels={'logs':'Actual input'}))
