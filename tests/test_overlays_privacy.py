import json,secrets
import pytest
from canary import policies,privacy,workflows
from canary.common import Error
from canary.client import Client
from test_http_cli import live

def test_contextual_overlays_cannot_weaken_global_controls(workspace):
    app,_,_,_=workspace;app.policy_set(dict(allowed_hosts=['allowed.invalid'],mode='block',block_email=True),0);policies.configure(app,'tenant','alpha',dict(allowed_hosts=['allowed.invalid','other.invalid'],mode='redact',block_email=False,require_adjudication=False),True,'Actual tenant restrictions',0);p=app.effective_policy('reader')['value'];assert p['allowed_hosts']==['allowed.invalid'] and p['mode']=='block' and p['block_email'] and p['require_adjudication']

def test_reader_overlay_applies_to_real_channel_scan_and_replay(workspace):
    app,_,_,_=workspace;report=app.scan('reader',{'logs':'Actual controlled project phrase'});assert report['payload']['decision']=='PASS';policies.configure(app,'principal','reader',dict(deny_terms=['controlled project']),True,'Actual reader policy',0);assert app.scan('reader',{'logs':'Actual controlled project phrase'})['payload']['decision']=='BLOCK';assert policies.replay(app,report['id'],{})['payload']['decision']=='BLOCK'

def test_minimal_scan_does_not_copy_channel_values_keys_or_marker(workspace):
    app,_,_,chunks=workspace;marker=chunks[1]['payload']['marker'];secret=secrets.token_urlsafe(24);channels={marker:marker,'logs':'password='+secret};record=app.scan_minimal('reader',channels);raw=json.dumps(record);assert record['payload']['decision']=='BLOCK';assert marker not in raw and secret not in raw;assert privacy.input_check(app,record['id'],channels)['payload']['decision']=='PASS';assert privacy.input_check(app,record['id'],{'logs':'Different actual input'})['payload']['decision']=='BLOCK'

def test_redacted_summary_omits_raw_data_and_checks_against_retained_record(workspace):
    app,_,_,chunks=workspace;marker=chunks[1]['payload']['marker'];report=app.scan('reader',{marker:marker});summary=privacy.export(app,report['id']);raw=json.dumps(summary);assert marker not in raw and chunks[1]['id'] not in raw;assert privacy.verify_summary(app,report['id'],summary)['valid'];summary['summary']['decision']='PASS';assert not privacy.verify_summary(app,report['id'],summary)['valid']

def test_reader_minimal_scan_api_returns_counts_without_sources(live):
    server,operator=live;key=operator.action('principal-set',name='reader',tenant='alpha',roles=[],clearance=0)['api_key'];client=Client(server.server_port,key);job=client.request('/api/scan',dict(channels={'logs':'https://disallowed.invalid/actual'}));result=client.wait(job,True);assert result['decision']=='BLOCK';assert 'findings' not in result and 'channels' not in result and 'document' not in json.dumps(result)

def test_minimized_scan_exports_real_attribution_without_raw_values(workspace):
    from canary.reports import sarif
    app,_,_,chunks=workspace;marker=chunks[1]['payload']['marker'];scan=app.scan_minimal('reader',{marker:marker});export=sarif(app,scan);assert marker not in export;value=json.loads(export);assert value['runs'][0]['results'] and any(r['properties'].get('chunk')==chunks[1]['id'] for r in value['runs'][0]['results'])
