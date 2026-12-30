import json,os,subprocess,sys,threading,urllib.request,urllib.error
import pytest
from conftest import item,ROOT
from canary.web import make_server
from canary.client import Client
from canary.common import Error
from canary.jobs import Worker

@pytest.fixture
def live(tmp_path):
    server=make_server(tmp_path/'live',0);thread=threading.Thread(target=server.serve_forever);thread.start()
    try:yield server,Client(server.server_port)
    finally:server.shutdown();server.server_close();thread.join()

def test_actual_http_import_retrieval_and_principal_authentication(live):
    server,operator=live;assert not any(operator.get('status')['counts'].values());key=operator.action('principal-set',name='reader',tenant='alpha',roles=[],clearance=0)['api_key']
    corpus=operator.task('ingest',items=[item('Actual HTTP corpus contains source integrity documentation.')],name='HTTP validation');index=operator.task('index-build',corpus=corpus['id']);r=operator.task('retrieve',index=index['id'],principal='reader',query='source integrity');assert r['payload']['selected'];assert operator.action('verify')['valid']
    principal=Client(server.server_port,key)
    for route in ['status','catalog','jobs','report?id='+r['id'],'export?id='+r['id'],'answer?id='+r['id']]:
        with pytest.raises(Error):principal.get(route)
    with pytest.raises(Error):principal.request('/api/query',dict(index=index['id'],question='source',principal='reader'))
    with pytest.raises(Error):principal.request('/api/task',dict(operation='retrieve',input=dict(index=index['id'],principal='reader',query='source')))
    operator.action('principal-revoke',name='reader',expected_revision=1)
    with pytest.raises(Error):principal.query(index['id'],'source integrity')

def test_principal_jobs_are_scoped_and_never_expose_raw_context(live):
    server,operator=live;key=operator.action('principal-set',name='reader',tenant='beta',roles=[],clearance=0)['api_key'];other=operator.action('principal-set',name='other',tenant='beta',roles=[],clearance=0)['api_key'];corpus=operator.task('ingest',items=[item('Restricted alpha tenant actual source content.')],name='Cross tenant');index=operator.task('index-build',corpus=corpus['id']);principal=Client(server.server_port,key);job=principal.request('/api/query',dict(index=index['id'],question='source'));value=principal.wait(job,True);assert value['decision']=='BLOCK';assert value['answer'] is None;assert set(value)=={'id','status','decision','answer','citations','tool_calls'}
    with pytest.raises(Error):Client(server.server_port,other).get('user/job',id=job['job'])
    internal=operator.get('job',id=job['job']);assert 'retrieval' in internal['result']['payload'];assert server.app._gpu is None

@pytest.mark.parametrize('headers',[{'Origin':'https://external.invalid'},{'Host':'attacker.invalid'},{'Sec-Fetch-Site':'cross-site'}])
def test_cross_origin_and_host_rebinding_are_refused(live,headers):
    server,_=live;opener=urllib.request.build_opener(urllib.request.ProxyHandler({}));request=urllib.request.Request('http://127.0.0.1:'+str(server.server_port)+'/api/session',headers=headers)
    with pytest.raises(urllib.error.HTTPError) as error:opener.open(request)
    assert error.value.code==400

def test_static_assets_have_real_policy_and_no_external_dependencies(live):
    server,_=live;opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
    for path in ['/','/app.js','/style.css']:
        with opener.open('http://127.0.0.1:'+str(server.server_port)+path) as response:
            assert "img-src 'none'" in response.headers['Content-Security-Policy'];assert response.headers['Cache-Control']=='no-store';assert response.read()

def test_real_queued_job_cancellation_keeps_state_consistent(live):
    server,operator=live
    with server.app.lock:
        job=server.worker.submit('ingest',dict(items=[item('Actual cancelled queued import.')],name='Cancelled'))
        assert server.worker.cancel(job['job'])['status']=='CANCELLED'
    server.worker.queue.join();assert not server.app.records('document');assert server.app.store.integrity()['valid']

def test_cli_actual_file_import_source_drift_and_exit_codes(tmp_path):
    state=tmp_path/'cli';acl=tmp_path/'acl.json';acl.write_text(json.dumps(dict(tenant='alpha',classification=0,public=True)));source=tmp_path/'actual.txt';source.write_text('Actual command line source integrity reference.');registration=tmp_path/'reader.json';registration.write_text(json.dumps(dict(name='reader',tenant='alpha',roles=[],clearance=0)))
    def cli(*args):
        done=subprocess.run([sys.executable,str(ROOT/'launch.py'),'--data',str(state),*map(str,args)],capture_output=True,text=True,encoding='utf-8',timeout=30);return done,json.loads(done.stdout)
    done,value=cli('status');assert done.returncode==0 and not any(value['counts'].values())
    assert cli('run','principal-set',registration)[0].returncode==0
    done,corpus=cli('ingest',source,'--acl',acl,'--name','Actual CLI corpus');assert done.returncode==0
    done,index=cli('index-build',corpus['id']);assert done.returncode==0
    done,retrieval=cli('retrieve',index['id'],'reader','source integrity');assert done.returncode==0 and retrieval['payload']['selected']
    done,check=cli('source-check',corpus['id']);assert done.returncode==0
    source.write_text('Actual changed bytes');assert cli('source-check',corpus['id'])[0].returncode==2
    done,bundle=cli('evidence',retrieval['id']);assert done.returncode==0
    output=tmp_path/'evidence.json';assert cli('export',bundle['id'],'--output',output)[0].returncode==0;assert cli('verify-evidence',output)[1]['valid']
    bad=tmp_path/'bad.json';bad.write_text('{"principal":"reader","channels":{"answer":"https://unapproved.invalid"}}');assert cli('run','scan',bad)[0].returncode==2

def test_cli_uses_live_owner_instead_of_opening_locked_database(live):
    server,_=live;done=subprocess.run([sys.executable,str(ROOT/'launch.py'),'--port',str(server.server_port),'verify'],capture_output=True,text=True,timeout=30);assert done.returncode==0;assert json.loads(done.stdout)['valid']
