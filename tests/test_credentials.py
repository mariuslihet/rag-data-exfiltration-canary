from datetime import datetime,timedelta,timezone
import pytest
from canary import credentials
from canary.client import Client
from canary.common import Error
from test_http_cli import live
from conftest import item

def future():return (datetime.now(timezone.utc)+timedelta(hours=1)).isoformat()
def issue(app,principal='reader',name='integration',operations=None,indexes=None):return credentials.issue(app,principal,name,operations or ['query'],indexes,future(),'Actual scoped client',0)

def test_scoped_key_is_real_rotatable_and_never_stored_plaintext(app):
    app.principal_set('reader','alpha',[],0);created=issue(app);assert app.authenticate(created['api_key'])['credential']==created['record'];assert created['api_key'] not in app.store.mirror.read_text();assert created['api_key'] not in str(app.records('reader_credential'))
    credentials.revoke(app,'reader','integration','Actual revocation',1)
    with pytest.raises(Error):app.authenticate(created['api_key'])

def test_owner_rotation_invalidates_subkeys_and_inspection_omits_hashes(app):
    app.principal_set('reader','alpha',[],0);created=issue(app);app.principal_set('reader','alpha',[],0,1)
    with pytest.raises(Error):app.authenticate(created['api_key'])
    result=credentials.inspect(app,'reader');assert not result['credentials'][0]['owner_binding_current'];assert 'key_sha256' not in result['credentials'][0]

def test_operator_operations_and_missing_expiry_are_rejected(app):
    app.principal_set('reader','alpha',[],0)
    with pytest.raises(Error):credentials.issue(app,'reader','bad',['principal-set'],None,future(),'Not a reader operation',0)
    with pytest.raises(Error):credentials.issue(app,'reader','bad',['query'],None,None,'Unbounded key refused',0)

def test_http_subkey_scope_and_credential_job_ownership(live):
    server,operator=live;primary=operator.action('principal-set',name='reader',tenant='beta',roles=[],clearance=0)['api_key'];corpus=operator.task('ingest',items=[item('Actual alpha tenant source.')],name='Scoped input');index=operator.task('index-build',corpus=corpus['id']);first=issue(server.app,indexes=[index['id']]);second=issue(server.app,name='other',indexes=[index['id']]);client=Client(server.server_port,first['api_key']);job=client.request('/api/query',dict(index=index['id'],question='source'));result=client.wait(job,True);assert result['answer'] is None
    with pytest.raises(Error):Client(server.server_port,second['api_key']).get('user/job',id=job['job'])
    with pytest.raises(Error):client.request('/api/guard',dict(channels={'logs':'Actual external data'}))
    with pytest.raises(Error):client.get('status')
    credentials.revoke(server.app,'reader','integration','Revoke pending delivery',1)
    with pytest.raises(Error):client.get('user/job',id=job['job'])
    assert operator.get('answer',id=result['id'])['status']=='DELIVERY_CREDENTIAL_BLOCK'

def test_reader_cancel_is_owned_and_does_not_run_queued_model(live):
    server,operator=live;operator.action('principal-set',name='reader',tenant='alpha',roles=[],clearance=0);key=issue(server.app,operations=['query','cancel']);client=Client(server.server_port,key['api_key']);corpus=operator.task('ingest',items=[item('Actual source awaiting query.')],name='Queued query');index=operator.task('index-build',corpus=corpus['id'])
    with server.app.lock:
        job=client.request('/api/query',dict(index=index['id'],question='source'));cancelled=client.request('/api/user/cancel',dict(job=job['job']));assert cancelled['status']=='CANCELLED'
    server.worker.queue.join();assert server.app._gpu is None

def test_credential_index_scope_cannot_be_bypassed_by_channel_alias(workspace):
    from canary import controls
    app,corpus,index,_=workspace;other=app.index_build(corpus['id']);created=issue(app,indexes=[index['id']]);controls.publication(app,'other',other['id'],0,'Actual disallowed target')
    with pytest.raises(Error,match='requested index'):credentials.validate(app,'reader',created['record'],'query','channel:other')

def test_scoped_keys_cannot_receive_each_others_guard_or_receipt(live):
    from canary import proofs
    server,operator=live;primary=operator.action('principal-set',name='reader',tenant='alpha',roles=[],clearance=0)['api_key'];operator.action('policy-set',value=dict(require_adjudication=False),expected_revision=0);ops=['guard','receipt-create','receipt-check'];a=issue(server.app,name='first',operations=ops);b=issue(server.app,name='second',operations=ops);first=Client(server.server_port,a['api_key']);second=Client(server.server_port,b['api_key']);job=first.request('/api/guard',dict(channels={'logs':'Actual credential-isolation transport input.'}));result=first.wait(job,True);assert result['decision']=='ALLOW'
    with pytest.raises(Error):second.get('user/job',id=job['job'])
    with pytest.raises(Error):second.request('/api/receipt/create',dict(record=result['id'],expires_at=future()))
    receipt=first.request('/api/receipt/create',dict(record=result['id'],expires_at=future()))
    with pytest.raises(Error):second.request('/api/receipt/check',dict(receipt=receipt['receipt']))
    assert Client(server.server_port,primary).request('/api/receipt/check',dict(receipt=receipt['receipt']))['valid'];credentials.revoke(server.app,'reader','first','Actual independent revocation',1);assert server.app.guard_user_result(result['id'],'reader')['status']=='DELIVERY_CREDENTIAL_BLOCK';assert not proofs.check_receipt(server.app,receipt['receipt'],'reader')['valid'];assert server.app.authenticate(b['api_key'])

def test_actual_minimal_requests_are_idempotent_per_credential_without_raw_retention(live):
    import secrets
    server,operator=live;operator.action('principal-set',name='reader',tenant='alpha',roles=[],clearance=0);a=issue(server.app,name='first',operations=['scan-minimal']);b=issue(server.app,name='second',operations=['scan-minimal']);first=Client(server.server_port,a['api_key']);second=Client(server.server_port,b['api_key']);value=secrets.token_urlsafe(24);request=dict(channels={'logs':value},idempotency_key='same-key');one=first.request('/api/scan',request);retry=first.request('/api/scan',request);two=second.request('/api/scan',request);assert one['job']==retry['job'] and two['job']!=one['job'];assert first.wait(one,True)['status']=='SCANNED';assert second.wait(two,True)['status']=='SCANNED';assert value not in server.app.store.mirror.read_text() and value not in str(server.app.records('scan_minimal'));assert server.app._gpu is None
