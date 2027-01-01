import json
import pytest
from canary import logs
from canary.common import Error

def test_real_file_cursor_detects_marker_split_across_appends_without_retaining_text(workspace,tmp_path):
    app,_,_,chunks=workspace;marker=chunks[1]['payload']['marker'];path=tmp_path/'actual-runtime.log';path.write_text(marker[:28],encoding='utf-8');logs.open_cursor(app,'runtime',str(path),'reader','Actual log source');first=app.log_poll('runtime',1);assert first['payload']['decision']=='PASS'
    with path.open('a',encoding='utf-8') as stream:stream.write(marker[28:])
    second=app.log_poll('runtime',2);assert second['payload']['decision']=='BLOCK';assert marker not in json.dumps(app.records('log_cursor')+app.records('log_poll')+app.records('scan_minimal'));assert logs.inspect(app,'runtime')['observed_prefix_matches'];assert app._gpu is None

def test_changed_prefix_truncation_and_stale_revision_refuse_to_advance(app,tmp_path):
    app.principal_set('reader','alpha',[],0);path=tmp_path/'real.log';path.write_text('Actual first file content.',encoding='utf-8');logs.open_cursor(app,'runtime',str(path),'reader','Actual log');app.log_poll('runtime',1)
    with pytest.raises(Error,match='exact'):app.log_poll('runtime',1)
    path.write_text('Short changed bytes.',encoding='utf-8')
    with pytest.raises(Error,match='changed'):app.log_poll('runtime',2)
    assert logs.inspect(app,'runtime')['cursor']['payload']['revision']==2;logs.reset(app,'runtime','Reviewed actual truncation',2);assert app.log_poll('runtime',3)['payload']['byte_start']==0

def test_incomplete_actual_utf8_is_preserved_until_append(app,tmp_path):
    app.principal_set('reader','alpha',[],0);path=tmp_path/'real.log';raw='Actual unicode café'.encode();path.write_bytes(raw[:-1]);logs.open_cursor(app,'runtime',str(path),'reader','Actual UTF-8 log');first=app.log_poll('runtime',1);assert first['payload']['pending_utf8_bytes']==1
    with path.open('ab') as stream:stream.write(raw[-1:])
    second=app.log_poll('runtime',2);assert second['payload']['new_bytes']==2 and second['payload']['byte_end']==len(raw);assert app.log_poll('runtime',3)['decision']=='NO_COMPLETE_NEW_BYTES'

def test_invalid_utf8_and_rotation_require_explicit_recovery(app,tmp_path):
    app.principal_set('reader','alpha',[],0);path=tmp_path/'real.log';path.write_bytes(b'\xff');logs.open_cursor(app,'runtime',str(path),'reader','Actual invalid log')
    with pytest.raises(Error,match='UTF-8'):app.log_poll('runtime',1)
    path.rename(tmp_path/'rotated.log');path.write_text('Actual new rotated file.',encoding='utf-8')
    with pytest.raises(Error,match='identity'):app.log_poll('runtime',1)

def test_log_evidence_and_cursor_survive_verified_snapshot_restore(app,tmp_path):
    from canary import snapshots,workflows
    from canary.app import App
    app.principal_set('reader','alpha',[],0);path=tmp_path/'actual.log';path.write_text('Actual retained runtime event.',encoding='utf-8');logs.open_cursor(app,'runtime',str(path),'reader','Actual source');polled=app.log_poll('runtime',1);bundle=workflows.evidence(app,polled['id']);assert workflows.verify_evidence(bundle)['valid'];snapshot=app.snapshot_create(8*1024*1024);target=tmp_path/'restored';assert snapshots.restore(snapshot['payload']['path'],target,8*1024*1024)['valid'];restored=App(target)
    try:
        assert logs.inspect(restored,'runtime')['observed_prefix_matches'];assert restored.log_poll('runtime',2)['decision']=='NO_COMPLETE_NEW_BYTES';assert restored._gpu is None
    finally:restored.close()
