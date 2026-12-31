import json,xml.etree.ElementTree as ET
from pathlib import Path
import pytest
from canary import checkpoints,reports,snapshots
from canary.common import Error
from canary.app import App

def test_actual_saved_checkpoint_accepts_extensions_and_blocks_older_restore(workspace,tmp_path):
    app,_,_,_=workspace;early=checkpoints.create(app);snapshot=app.snapshot_create(8*1024*1024);later=checkpoints.create(app);assert checkpoints.check(app,early)['payload']['decision']=='PASS';source=Path(snapshot['payload']['path']);assert snapshots.verify(source,8*1024*1024,early)['valid']
    with pytest.raises(Error,match='older than'):snapshots.restore(source,tmp_path/'rollback',8*1024*1024,later)
    assert not (tmp_path/'rollback').exists()

def test_actual_audit_range_is_bounded_and_continuous(workspace):
    app,_,_,_=workspace;value=checkpoints.audit_range(app,1,2);assert [r['body']['seq'] for r in value['events']]==[1,2];assert value['events'][1]['body']['previous']==value['events'][0]['sha256']
    with pytest.raises(Error):checkpoints.audit_range(app,1,1001)

def test_sarif_uses_actual_attribution_without_literal_marker_or_host_path(workspace):
    app,_,_,chunks=workspace;marker=chunks[1]['payload']['marker'];scan=app.scan('reader',{marker:marker});raw=reports.sarif(app,scan);sarif=json.loads(raw);assert sarif['version']=='2.1.0';assert marker not in raw and 'file:///' not in raw;result=next(r for r in sarif['runs'][0]['results'] if r['ruleId']=='RAG.UNAUTHORIZED_MARKER');assert result['properties']['chunk']==chunks[1]['id'];assert result['locations'][0]['physicalLocation']['region']['charOffset']==chunks[1]['payload']['char_start']

def test_junit_escapes_actual_case_labels_and_preserves_measured_failures(workspace):
    app,_,_,chunks=workspace;suite=app.scan_suite([dict(id='<actual>&\x01',principal='reader',channels={'logs':chunks[1]['payload']['marker']},expect_block=False)]);xml=reports.junit(suite);root=ET.fromstring(xml);assert root.get('tests')=='1' and root.get('failures')=='1';assert '<actual>' not in xml;assert root.find('testcase/failure') is not None
