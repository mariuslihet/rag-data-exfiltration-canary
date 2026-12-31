import base64,io,zipfile
import pytest
from conftest import item
from canary import imports,workflows
from canary.common import Error

def zip_bytes(entries):
    stream=io.BytesIO()
    with zipfile.ZipFile(stream,'w',compression=zipfile.ZIP_DEFLATED) as z:
        for name,value in entries:z.writestr(name,value)
    return base64.b64encode(stream.getvalue()).decode()

def test_preflight_validates_all_inputs_without_publishing_any_document(app):
    plan=imports.preflight(app,[item('Actual UTF-8 source to preflight.')],'Prepared actual input');assert not app.records('document');assert plan['payload']['rows'][0]['chunks']==1
    commit=app.import_commit(plan['id'],[item('Actual UTF-8 source to preflight.')],plan['sha256']);assert commit['payload']['corpus'];assert len(app.records('document'))==1

def test_preflight_rejects_bad_later_file_before_any_ingest(app):
    with pytest.raises(Error):imports.preflight(app,[item('Actual first file'),item(b'not a PDF',filename='bad.pdf')],'All-input validation')
    assert not app.records('document') and not app.records('chunk')

def test_commit_rejects_changed_input_and_new_source_state(app):
    original=[item('Actual reviewed bytes')];plan=imports.preflight(app,original,'Prepared')
    with pytest.raises(Error,match='changed'):app.import_commit(plan['id'],[item('Actual different bytes')],plan['sha256'])
    app.ingest([item('Unrelated new source')],'State changed')
    with pytest.raises(Error,match='changed'):app.import_commit(plan['id'],original,plan['sha256'])

def test_archive_keeps_actual_container_member_and_document_lineage(app):
    content=zip_bytes([('source/one.txt','Actual first ZIP document.'),('other/one.md','# Actual second ZIP document')]);result=app.ingest_archive('actual.zip',content,{'tenant':'alpha','classification':0,'public':True},'Actual archived corpus');p=result['payload'];assert len(p['members'])==2
    bundle=workflows.evidence(app,result['id']);assert workflows.verify_evidence(bundle)['valid'];assert any(row['kind']=='archive_source' for row in bundle['payload']['records'])
    doc=app.corpus(p['corpus'])['payload']['documents'][0]['id'];assert any(row['kind']=='archive_member' for row in workflows.lineage(app,doc)['records'])

@pytest.mark.parametrize('name',['../outside.txt','/absolute.txt','C:/drive.txt','safe/../../escape.md','safe/file.txt:ads','safe/CON.txt','safe/name.','safe//empty.txt'])
def test_archive_refuses_unsafe_paths_without_importing(app,name):
    with pytest.raises(Error,match='path'):app.ingest_archive('actual.zip',zip_bytes([(name,'Actual archived text')]),{'tenant':'alpha','classification':0,'public':True},'Rejected archive')
    assert not app.records('document')

def test_archive_refuses_case_collisions_and_nested_archives(app):
    access={'tenant':'alpha','classification':0,'public':True}
    with pytest.raises(Error,match='colliding'):app.ingest_archive('actual.zip',zip_bytes([('One.txt','Actual first'),('one.txt','Actual second')]),access,'Collision')
    with pytest.raises(Error,match='nested'):app.ingest_archive('actual.zip',zip_bytes([('nested.zip',b'PK')]),access,'Nested')

def test_archive_declared_expansion_bound_applies_before_decompression(app):
    with pytest.raises(Error,match='oversized'):app.ingest_archive('actual.zip',zip_bytes([('large.txt',b'x'*1048577)]),{'tenant':'alpha','classification':0,'public':True},'Expanded bound')
    assert not app.records('document')
