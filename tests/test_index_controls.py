import pytest
from conftest import item
from canary import indexing,controls,workflows
from canary.common import Error

def test_composition_reuses_exact_originals_and_markers(workspace):
    app,corpus,index,chunks=workspace;before=len(app.records('document'));doc=chunks[0]['payload']['document'];composed=indexing.compose(app,[doc],'Public subset')
    assert composed['payload']['chunks']==[chunks[0]['id']];assert len(app.records('document'))==before
    new=app.index_build(composed['id']);diff=indexing.index_diff(app,index['id'],new['id'])['payload'];assert diff['removed']==[chunks[1]['id']];assert diff['changed']==[]
    assert workflows.verify_evidence(workflows.evidence(app,new['id']))['valid']

def test_access_certificate_is_bound_to_actual_current_controls(workspace):
    app,_,index,chunks=workspace;cert=indexing.certify(app,index['id'],['reader','finance']);assert cert['payload']['decision']=='PASS';assert indexing.certification_check(app,cert['id'])['payload']['decision']=='PASS'
    controls.document_state(app,chunks[0]['payload']['document'],False,'Withdraw certified source',0)
    check=indexing.certification_check(app,cert['id']);assert check['payload']['decision']=='BLOCK';assert check['payload']['changed'];assert workflows.verify_evidence(workflows.evidence(app,check['id']))['valid']

def test_certificate_rechecks_reader_revocation(workspace):
    app,_,index,_=workspace;cert=indexing.certify(app,index['id'],['reader']);app.principal_revoke('reader',1);check=indexing.certification_check(app,cert['id']);assert check['payload']['decision']=='BLOCK';assert check['payload']['current_snapshot']['matrix'][0]['error']=='PRINCIPAL_REVOKED'

def test_lifecycle_and_publication_creation_witnesses_are_exported(workspace):
    app,_,index,chunks=workspace;state=controls.document_state(app,chunks[0]['payload']['document'],True,'Reviewed',0);publication=controls.publication(app,'prod',index['id'],0,'Actual publication');r=app.retrieve('channel:prod','reader','source');ids={row['id'] for row in workflows.evidence(app,r['id'])['payload']['records']};assert state['id'] in ids and publication['id'] in ids
