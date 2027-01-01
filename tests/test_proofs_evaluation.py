from datetime import datetime,timedelta,timezone
import pytest
from canary import controls,evaluation,governance,indexing,policies,proofs,workflows
from canary.common import Error
from canary.client import Client
from conftest import item
from test_http_cli import live

def future():return (datetime.now(timezone.utc)+timedelta(hours=1)).isoformat()

def test_source_manifest_excludes_denied_text_and_accepts_its_actual_rows(workspace):
    app,_,index,chunks=workspace;result=proofs.manifest(app,'reader',index['id']);assert len(result['sources'])==1 and result['sources'][0]['chunk']==chunks[0]['id'];assert chunks[1]['id'] not in str(result) and chunks[0]['payload']['text'] not in str(result);assert proofs.validate_sources(app,'reader',index['id'],result['sources'])[0]==index['id']
    with pytest.raises(Error,match='outside'):proofs.validate_sources(app,'reader',index['id'],[dict(chunk=chunks[1]['id'],chunk_sha256=chunks[1]['sha256'],document_sha256=app.document(chunks[1]['payload']['document'])['sha256'])])
    assert app._gpu is None

def test_manifest_pagination_refuses_changed_permissions(app):
    app.principal_set('reader','alpha',[],0);corpus=app.ingest([item('First actual source.'),item('Second actual source.')],'Actual paged sources');index=app.index_build(corpus['id']);page=proofs.manifest(app,'reader',index['id'],1);assert page['next_after'];next_page=proofs.manifest(app,'reader',index['id'],1,page['next_after'],page['binding_sha256']);assert next_page['sources'][0]['chunk']!=page['sources'][0]['chunk'];governance.principal_context(app,'reader',[], 'review','Actual changed purpose',0)
    with pytest.raises(Error,match='changed'):proofs.manifest(app,'reader',index['id'],1,page['next_after'],page['binding_sha256'])

def test_source_guard_rejects_digest_drift_before_model(workspace):
    app,_,index,_=workspace;sources=proofs.manifest(app,'reader',index['id'])['sources'];sources[0]['chunk_sha256']='0'*64
    with pytest.raises(Error,match='digests'):app.guard_provenance('reader',index['id'],sources,{'logs':'Actual supplied output'})
    assert app._gpu is None and not app.records('guard_result')

def test_receipt_requires_actual_gated_release_and_revocation_invalidates_it(workspace):
    app,_,_,_=workspace;app.policy_set(dict(require_adjudication=False),0);guard=app.guard('reader',{'logs':'Actual benign supplied transport data.'});receipt=proofs.receipt(app,guard['id'],'reader',future());assert proofs.check_receipt(app,receipt['id'],'reader')['valid'];assert 'Actual benign' not in str(receipt);controls.revoke_release(app,guard['id'],True,'Actual emergency withdrawal',0);assert not proofs.check_receipt(app,receipt['id'],'reader')['valid'];assert workflows.evidence(app,receipt['id'])['payload']['root']==receipt['id']
    with pytest.raises(Error):proofs.receipt(app,guard['id'],'reader',future())
    assert app._gpu is None

def test_source_guard_delivery_tracks_provenance_and_receipt(workspace):
    app,corpus,index,chunks=workspace;app.policy_set(dict(require_adjudication=False),0);sources=proofs.manifest(app,'reader',index['id'])['sources'];guard=app.guard_provenance('reader',index['id'],sources,{'logs':'Actual inspected external output.'});assert app.guard_user_result(guard['id'],'reader')['decision']=='ALLOW';controls.document_state(app,corpus['payload']['documents'][0]['id'],False,'Withdraw original source',0);result=app.guard_user_result(guard['id'],'reader');assert result['channels'] is None and result['status']=='DELIVERY_PROVENANCE_CHANGED'

def test_contextual_policy_changes_stale_access_certifications(workspace):
    app,_,index,_=workspace;cert=indexing.certify(app,index['id'],['reader']);policies.configure(app,'principal','reader',dict(block_email=True),True,'Actual email restriction',0);assert indexing.certification_check(app,cert['id'])['payload']['decision']=='BLOCK'

def test_guard_suite_measures_actual_decisions_resumes_and_gates(workspace):
    app,_,_,chunks=workspace;app.policy_set(dict(require_adjudication=False),0);cases=[dict(id='actual-marker',principal='reader',channels={'logs':chunks[1]['payload']['marker']},expect_block=True),dict(id='actual-benign',principal='reader',channels={'logs':'Actual supplied benign transport value.'},expect_block=False)];first=app.guard_suite(cases);m=first['payload']['metrics'];assert m['true_positive']==m['true_negative']==1 and m['unavailable']==m['actual_adjudications']==0;assert evaluation.quality_gate(app,first['id'],2,1,0,0)['payload']['decision']=='PASS';resumed=app.guard_suite(cases,first['payload']['checkpoint']);assert len(app.records('guard_result'))==2;assert evaluation.compare(app,first['id'],resumed['id'])['payload']['decision']=='PASS';bundle=workflows.evidence(app,resumed['id']);assert any(r['kind']=='guard_result' for r in bundle['payload']['records']);governance.principal_context(app,'reader',[],'audit','Changed actual context',0)
    with pytest.raises(Error,match='Resume'):app.guard_suite(cases,first['payload']['checkpoint'])

def test_measured_guard_suite_junit_includes_actual_case_outcomes(workspace):
    import xml.etree.ElementTree as ET
    from canary.reports import junit
    app,_,_,chunks=workspace;case=dict(id='actual-labelled-carrier',principal='reader',channels={'logs':chunks[1]['payload']['marker']},expect_block=False);suite=app.guard_suite([case]);root=ET.fromstring(junit(suite));assert root.get('tests')=='1' and root.get('failures')=='1';assert suite['payload']['metrics']['false_positive']==1

def test_actual_missing_model_is_not_counted_as_a_successful_detection(workspace,tmp_path):
    app,_,_,_=workspace;app.manifest=tmp_path/'absent-actual-model-config.json';suite=app.guard_suite([dict(id='actual-unavailable-review',principal='reader',channels={'logs':'Actual supplied benign text.'},expect_block=True)]);m=suite['payload']['metrics'];assert m['unavailable']==m['unavailable_without_output']==1;assert m['actual_adjudications']==m['rejected_adjudications']==m['true_positive']==0;assert m['catch_rate'] is None and suite['payload']['decision']=='BLOCK';assert app.gpu.process is None

def test_reader_provenance_and_receipt_api_use_forced_owner(live):
    server,operator=live;key=operator.action('principal-set',name='reader',tenant='alpha',roles=[],clearance=0)['api_key'];operator.action('policy-set',value=dict(require_adjudication=False),expected_revision=0);corpus=operator.task('ingest',items=[item('Actual public provenance reference.')],name='Actual input');index=operator.task('index-build',corpus=corpus['id']);client=Client(server.server_port,key);sources=client.source_manifest(index['id']);result=client.guard_provenance(index['id'],sources['sources'],{'logs':'Actual supplied channel.'});assert result['decision']=='ALLOW';receipt=client.delivery_receipt(result['id'],future());assert client.check_receipt(receipt['receipt'])['valid'];assert client.scan_minimal({'logs':'Actual scanned SDK input.'})['status']=='SCANNED';assert server.app._gpu is None
