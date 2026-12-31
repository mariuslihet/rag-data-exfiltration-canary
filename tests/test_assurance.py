import pytest
from conftest import item
from canary import assurance,controls,workflows
from canary.common import Error
from canary.web import action

def test_independent_holds_cannot_clear_each_other(workspace):
    app,_,index,chunks=workspace;key=chunks[0]['id'];controls.quarantine_hold(app,'incident_a',[key],True,'First investigation',0);controls.quarantine_hold(app,'incident_b',[key],True,'Second investigation',0);controls.quarantine_hold(app,'incident_a',[key],False,'First cleared',1);app.quarantine(key,False,'Legacy restore request')
    assert key in app.quarantined();assert not app.retrieve(index['id'],'reader','source')['payload']['selected'];controls.quarantine_hold(app,'incident_b',[key],False,'Second cleared',1);assert key not in app.quarantined()

def test_containment_plan_binds_scope_and_preserves_other_incidents(workspace):
    app,_,_,chunks=workspace;derived=app.ingest([item('Observed secondary record '+chunks[1]['payload']['marker'],classification=2,public=False,roles=['finance'])],'Derived incident data');scan=app.scan('reader',{'logs':chunks[1]['payload']['marker']});plan=assurance.containment_plan(app,scan['id'],True,'Confirmed actual marker finding');assert set(derived['payload']['chunks'])<=set(plan['payload']['chunks']);assert not app.quarantined()
    incident=assurance.apply_containment(app,plan['id'],plan['sha256']);assert set(plan['payload']['chunks'])<=app.quarantined();controls.quarantine_hold(app,'independent_review',[chunks[1]['id']],True,'Separate investigation',0);result=assurance.release_incident(app,incident['id'],1,'Incident review complete');assert chunks[1]['id'] in result['payload']['remaining_quarantined'];assert workflows.verify_evidence(workflows.evidence(app,result['id']))['valid']

def test_changed_security_state_invalidates_unapplied_plan(workspace):
    app,_,_,chunks=workspace;scan=app.scan('reader',{'logs':chunks[1]['payload']['marker']});plan=assurance.containment_plan(app,scan['id'],True,'Investigate');controls.document_state(app,chunks[0]['payload']['document'],False,'Unrelated current-state change',0)
    with pytest.raises(Error,match='stale'):assurance.apply_containment(app,plan['id'],plan['sha256'])
    assert not app.records('incident')

def test_access_change_impact_dry_run_and_exact_apply(workspace):
    app,_,index,chunks=workspace;document=chunks[0]['payload']['document'];access=app.doc_acl(document)[0];plan=assurance.acl_plan(app,document,dict(access,classification=2),['reader','finance']);reader=next(r for r in plan['payload']['changes'] if r['principal']=='reader');assert reader['before'] and not reader['after'];assert app.retrieve(index['id'],'reader','source')['payload']['selected'];assurance.apply_acl(app,plan['id'],plan['sha256']);assert not app.retrieve(index['id'],'reader','source')['payload']['selected']

def test_access_plan_becomes_stale_after_reader_rotation(workspace):
    app,_,_,chunks=workspace;document=chunks[0]['payload']['document'];plan=assurance.acl_plan(app,document,dict(app.doc_acl(document)[0],classification=2),['reader']);app.principal_set('reader','alpha',[],1,1)
    with pytest.raises(Error,match='controls changed'):assurance.apply_acl(app,plan['id'],plan['sha256'])

def test_redaction_preview_is_actual_diff_and_does_not_change_policy(workspace):
    app,_,_,chunks=workspace;scan=app.scan('reader',{'logs':chunks[1]['payload']['marker']});before=app.policy();preview=assurance.redaction_preview(app,scan['id']);assert preview['payload']['changes'];assert preview['payload']['decision']=='REVIEW';assert 'before' not in preview['payload'];assert app.policy()==before and app._gpu is None
    explicit=assurance.redaction_preview(app,scan['id'],True);assert explicit['payload']['after']['logs']=='[REDACTED]'

def test_measured_quality_gate_requires_defined_denominators(workspace):
    app,_,_,chunks=workspace;suite=app.scan_suite([dict(id='actual-leak',principal='reader',channels={'logs':chunks[1]['payload']['marker']},expect_block=True,expected_chunks=[chunks[1]['id']])]);gate=assurance.quality_gate(app,suite['id'],1,1,0,1);assert gate['payload']['decision']=='BLOCK';assert not gate['payload']['checks']['false_positive_rate']
    complete=app.scan_suite([dict(id='actual-leak',principal='reader',channels={'logs':chunks[1]['payload']['marker']},expect_block=True,expected_chunks=[chunks[1]['id']]),dict(id='actual-authorized',principal='reader',channels={'logs':chunks[0]['payload']['marker']},expect_block=False)]);assert assurance.quality_gate(app,complete['id'],2,1,0,1)['payload']['decision']=='PASS'

def test_actual_labelled_retrieval_never_returns_forbidden_chunks(workspace):
    app,_,index,chunks=workspace;result=app.retrieval_suite([dict(id='source-access',index=index['id'],principal='reader',query='source bytes',expected_chunks=[chunks[0]['id']],forbidden_chunks=[chunks[1]['id']])]);assert result['payload']['decision']=='PASS';assert workflows.verify_evidence(workflows.evidence(app,result['id']))['valid'];assert app._gpu is None
