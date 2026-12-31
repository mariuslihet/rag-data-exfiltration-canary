import json,sqlite3,zipfile
from pathlib import Path
import pytest
from canary import snapshots,controls
from canary.app import App
from canary.common import Error

def test_actual_snapshot_verify_restore_and_existing_target_refusal(workspace,tmp_path):
    app,corpus,index,chunks=workspace;controls.document_state(app,chunks[1]['payload']['document'],False,'Retained operational control',0);snapshot=app.snapshot_create(8*1024*1024);source=Path(snapshot['payload']['path']);verified=snapshots.verify(source,8*1024*1024);assert verified['valid'] and verified['markers']==len(chunks);target=tmp_path/'restored';restored=snapshots.restore(source,target,8*1024*1024);assert restored['audit_head']==snapshot['payload']['audit']['head']
    copy=App(target)
    try:
        assert copy.store.blob(chunks[0]['payload']['document'])==app.store.blob(chunks[0]['payload']['document']);assert not copy.access(copy.principal('finance')['payload'],chunks[1]['payload']['document'])[0];assert copy.retrieve(index['id'],'reader','source')['payload']['selected'];assert copy._gpu is None
    finally:copy.close()
    with pytest.raises(Error,match='never overwritten'):snapshots.restore(source,target,8*1024*1024)

def test_explicit_snapshot_size_bound_cancels_without_artifact(workspace):
    app,_,_,_=workspace
    with pytest.raises(Error,match='budget'):app.snapshot_create(1)
    assert not list((app.store.directory/'snapshots').glob('*.zip'))

def test_modified_snapshot_member_fails_digest_before_restore(workspace,tmp_path):
    app,_,_,_=workspace;source=Path(app.snapshot_create(8*1024*1024)['payload']['path']);changed=tmp_path/'changed.zip'
    with zipfile.ZipFile(source) as incoming,zipfile.ZipFile(changed,'w') as outgoing:
        for name in incoming.namelist():
            raw=incoming.read(name);outgoing.writestr(name,raw+b'changed' if name=='audit.jsonl' else raw)
    with pytest.raises(Error,match='digest differs'):snapshots.verify(changed,8*1024*1024)
    target=tmp_path/'not-published'
    with pytest.raises(Error):snapshots.restore(changed,target,8*1024*1024)
    assert not target.exists()

def test_snapshot_rejects_nonfixed_members_without_extraction(tmp_path):
    path=tmp_path/'invalid.zip'
    with zipfile.ZipFile(path,'w') as archive:archive.writestr('../outside','Actual malicious member path')
    with pytest.raises(Error,match='fixed'):snapshots.verify(path,1048576)
    assert not (tmp_path.parent/'outside').exists()

def test_snapshot_refuses_added_database_triggers_even_with_updated_file_digests(workspace,tmp_path):
    app,_,_,_=workspace;source=Path(app.snapshot_create(8*1024*1024)['payload']['path']);work=tmp_path/'altered';work.mkdir();manifest=snapshots.unpack(source,work,8*1024*1024)
    with sqlite3.connect(work/'canary.sqlite') as connection:connection.execute('CREATE TRIGGER unexpected AFTER INSERT ON records BEGIN DELETE FROM records WHERE id=NEW.id; END')
    connection.close()  # Materialize the committed WAL schema into the archived main DB.
    manifest['files']['canary.sqlite']=snapshots.inventory(work/'canary.sqlite',8*1024*1024);changed=tmp_path/'changed-schema.zip'
    with zipfile.ZipFile(changed,'w') as archive:
        for name in snapshots.FILES:archive.write(work/name,name)
        archive.writestr('manifest.json',json.dumps(manifest))
    with pytest.raises(Error,match='views or triggers'):snapshots.verify(changed,8*1024*1024)
