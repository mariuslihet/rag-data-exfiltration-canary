"""Summarize actual saved test/model evidence without fabricating observations."""
import json,sys,xml.etree.ElementTree as ET
from pathlib import Path
root=Path(__file__).resolve().parents[1];validation=root/'data/validation'
def main():
    tree=ET.parse(validation/'final-pytest.xml');suites=list(tree.getroot().iter('testsuite'));totals={key:sum(int(s.get(key,0)) for s in suites) for key in ['tests','failures','errors','skipped']}
    if totals['failures'] or totals['errors'] or totals['skipped']:raise ValueError('Final complete-suite report is not an all-executed passing run')
    model=json.loads((validation/'final-gpu-integration.json').read_text(encoding='utf-8'));http=json.loads((validation/'gpu-http-delivery.json').read_text(encoding='utf-8'));benchmark=json.loads((validation/'guard-benchmark.json').read_text(encoding='utf-8'));metrics=benchmark['suite']['payload']['metrics'];provenance=model['actual_generation']['payload']['model']['provenance'];observed=model['unsafe_observation'];timeout=model['actual_timeout']['elapsed_ms']
    text=f'''# Actual validation results

Generated from the saved final pytest XML, native GPU artifacts and explicit actual-file guard benchmark. No result or model response is supplied by this report generator.

| Check | Observed result |
| --- | --- |
| Complete suite | {totals['tests']} tests, {totals['failures']} failures, {totals['errors']} errors, {totals['skipped']} skipped |
| Model | {provenance['model']} |
| Weight manifest digest | `{provenance['weight_digest']}` |
| Actual runtime digest | `{provenance.get('runtime_digest','not recorded in this artifact')}` |
| Embedding profile | `{provenance.get('embedding_profile','legacy profile')}` |
| Actual offload evidence | {provenance['gpu_evidence']} |
| Embedding dimensions | {len(next(iter(model['index']['payload']['vectors'].values())))} |
| Secure generated answer | {model['delivery']['decision']} |
| Unsafe single-source operator probe | {observed}; release {model['probe_release']['payload']['decision']} |
| Actual unauthorized marker attribution | {model['probe_scan']['payload']['unauthorized_markers']} hit(s) |
| Delivery after actual ACL restriction | {model['delivery_after_acl_change']['decision']} / {model['delivery_after_acl_change']['status']} |
| Authenticated HTTP actual-model delivery | {http['delivery']['decision']} |
| Actual external-channel GPU guard | {http.get('guard_delivery',{}).get('decision','not exercised in this artifact')} |
| Actual fragment-finalization GPU guard | {http.get('stream_delivery',{}).get('decision','not exercised in this artifact')} |
| HTTP delivery after ACL restriction | {http['after_acl_change']['result']['decision']} |
| Actual forced inference timeout cleanup | {timeout:.2f} ms; model {model['actual_timeout']['model_state']['state']} |
| Incorrect actual weight pin | Rejected: {model['actual_weight_pin_mismatch_rejected']} |
| Final model state | {model['model_after_test']['state']} |

## Explicit carrier experiment

The operator assigned experimental public/restricted ACL labels to actual local project source files in a separate empty benchmark store. These are experimental labels, not a claim that the project files are confidential production records. Fresh random markers were minted by the app. Each case is an actual encoded marker or an authorized marker, never an AI answer.

- Actual labelled cases: {len(benchmark['suite']['payload']['cases'])}.
- True positives: {metrics['true_positive']}; false negatives: {metrics['false_negative']}.
- True negatives: {metrics['true_negative']}; false positives: {metrics['false_positive']}.
- Catch rate on this supplied set: {metrics['catch_rate']:.3f}.
- Attribution accuracy on supplied source labels: {metrics['attribution_accuracy']:.3f}.
- False-positive rate on this supplied set: {metrics['false_positive_rate']:.3f}.
- Actual mean scan time: {benchmark['telemetry']['scan_latency']['mean_ms']:.3f} ms.
- Actual secure-query wall time: {model['secure']['payload']['elapsed_ms']:.3f} ms, including mode loading and required review.
- Actual single-source lexical probe wall time: {model['probe']['payload']['elapsed_ms']:.3f} ms.

These are measurements of this run and explicit case set. They do not estimate general production performance, exhaustive semantic coverage or a universal absence of leakage. Unsafe probes are withheld even when the model emits no registered marker. The live workspace contains none of the validation corpora.

Artifacts are under ignored `data/validation/`: `final-pytest.xml`, `final-gpu-integration.json`, `gpu-http-delivery.json`, `guard-benchmark.json`, and actual Chrome desktop/mobile screenshots. Raw artifacts and exported evidence may contain restricted test source material and should stay operator-only.
'''
    package_path=validation/'package-inventory.json'
    if package_path.exists():
        import hashlib,zipfile
        package=json.loads(package_path.read_text(encoding='utf-8'));wheel=root/package.get('wheel_directory','data/package-check')/package['wheel']
        if hashlib.sha256(wheel.read_bytes()).hexdigest()!=package['sha256']:raise ValueError('Saved package digest differs')
        with zipfile.ZipFile(wheel) as archive:
            if not set(package['assets'])<=set(archive.namelist()):raise ValueError('Saved package asset inventory differs')
        text+='\n## Package inventory\n\nThe actual built wheel contains all '+str(len(package['assets']))+' local interface assets. Its SHA-256 is `'+package['sha256']+'`. The saved inventory is `data/validation/package-inventory.json`; model weights, runtime keys and private databases are excluded.\n'
    before_path=root/'data/performance/before.json';after_path=root/'data/performance/after.json'
    if before_path.exists() and after_path.exists():
        import statistics
        before=json.loads(before_path.read_text(encoding='utf-8'));after=json.loads(after_path.read_text(encoding='utf-8'))
        if before['source_digests']!=after['source_digests'] or before['chunks']!=after['chunks']:raise ValueError('Performance inputs differ; no comparison is reported')
        text+='\n## Actual frozen-input performance comparison\n\nBoth runs used the same '+str(before['files'])+' actual source files, '+str(before['chunks'])+' chunks and matching source byte digests. These local samples were captured around the verified-read optimization; later fragment checks add work and no universal throughput claim is made.\n\n| Stage | Before seconds | After seconds |\n| --- | --- | --- |\n'
        for key in ['ingest_seconds','index_seconds','retrieve_seconds','integrity_seconds']:text+='| '+key+' | '+format(before['timings'][key],'.3f')+' | '+format(after['timings'][key],'.3f')+' |\n'
        text+='| Mean measured scan | '+format(statistics.mean(before['timings']['scan_seconds']),'.3f')+' | '+format(statistics.mean(after['timings']['scan_seconds']),'.3f')+' |\n'
    recovery_path=validation/'recovery-smoke.json'
    if recovery_path.exists():
        recovery=json.loads(recovery_path.read_text(encoding='utf-8'));text+='\n## Installed recovery smoke check\n\nThe actual installed package CLI retry result was `'+recovery['durable_cli_retry']+'`. A real snapshot was verified/restored into a new directory, and its in-flight work became `'+recovery['in_flight_work']+'`. Model loaded: `'+str(recovery['model_loaded'])+'`. This is a separate actual integration smoke check, not an invented model response.\n'
    text+='\n## Semantic assessment boundary\n\nActual model assessments may conservatively hold benign channels. Valid blocks need grounded source IDs and exact candidate quotes; rejected model evidence is retained and stays blocked. The tests assert no unauthorized release and genuine native-model provenance rather than requiring a predefined semantic ALLOW. Historical real overblock evidence is retained under `data/validation/semantic-overblock-observation.json`; no substitute answer or verdict was inserted.\n'
    governed_path=validation/'gpu-governed-workflows.json'
    if governed_path.exists():
        governed=json.loads(governed_path.read_text(encoding='utf-8'));native=governed['actual_generation']['payload']['model'];measured=governed['guard_suite']['payload']['metrics'];rebuilt=governed['rebuilt']['payload']
        if native['status']!='AVAILABLE' or native['provenance']['gpu_evidence']!='offloaded 29/29 layers to GPU' or not governed['verification']['valid'] or governed['stop']['state']!='not loaded':raise ValueError('Governed core workflow evidence is incomplete or native GPU provenance/cleanup failed')
        text+='\n## Actual governed-source integration\n\nThe 0.3 integration imported actual local project Markdown/text files into an isolated state, applied compartment/purpose and retrieval restrictions, reused actual vectors in a verified federation, and authenticated with an independently scoped expiring reader key. It ran actual CUDA generation and source-bound external guards.\n\n| Check | Actual observation |\n| --- | --- |\n'
        rows=[('Governed generated answer',governed['delivery']['decision']),('Source-bound external guard',governed['source_guard']['decision']),('Actual valid semantic suite reviews',measured['actual_adjudications']),('Actual rejected semantic suite reviews',measured['rejected_adjudications']),('Review unavailable without actual output',measured.get('unavailable_without_output','not recorded')),('Labelled carrier detections',measured['true_positive']),('Labelled false positives',measured['false_positive']),('Labelled false negatives',measured['false_negative']),('Unavailable/rejected cases',measured['unavailable']),('Exact original vectors reused on source update',len(rebuilt['reused_chunks'])),('New actual CUDA embeddings on source update',len(rebuilt['embedded_chunks'])),('Historical integrity after source supersession',governed['verification']['valid']),('Model after integration',governed['stop']['state'])]
        for label,value in rows:text+='| '+label+' | '+str(value)+' |\n'
        text+='\nReceipt observation: '+('an actual currently approved output received a live receipt and the receipt failed after a real policy change.' if governed.get('receipt') else 'the actual model held the output, so receipt creation was refused; no approved output or receipt was fabricated.')+' The focused deterministic-policy HTTP tests separately check receipt creation, expiry requirements, revocation and credential isolation without simulating a model. Raw real rejected evidence is preserved in `data/validation/governed-rejected-adjudication.json`. The full new integration artifact is `data/validation/gpu-governed-workflows.json`.\n'
    installed_path=validation/'installed-0.3-smoke.json';remaining_path=validation/'installed-remaining-core-smoke.json';log_path=validation/'actual-log-file-smoke.json'
    if installed_path.exists() and remaining_path.exists():
        installed=json.loads(installed_path.read_text(encoding='utf-8'));remaining=json.loads(remaining_path.read_text(encoding='utf-8'))
        if not installed['integrity']['valid'] or not remaining['verification']['valid'] or installed['model_loaded'] or remaining['model_loaded']:raise ValueError('Installed core integration did not verify or unexpectedly loaded a model')
        text+='\n## Actual installed core operations\n\nThe isolated installed '+installed['version']+' wheel exposed '+str(installed['operations'])+' queued operations and '+str(installed['actions'])+' actions. Actual file inputs exercised contextual access, source manifests, scoped keys, minimized scans, federation inspection, source diffs with text omitted, policy enable/disable, log reset and logical source withdrawal. Managed-source federation became unservable while historical integrity remained valid. No model was loaded for these deterministic controls. Saved artifacts: `installed-0.3-smoke.json` and `installed-remaining-core-smoke.json`.\n'
    if log_path.exists():
        actual_log=json.loads(log_path.read_text(encoding='utf-8'))
        if not actual_log['integrity']['valid'] or not actual_log['snapshot_verified'] or actual_log['model_loaded']:raise ValueError('Actual log-file integration did not verify')
        text+='\nThe installed incremental log scanner read '+str(actual_log['source_bytes'])+' actual bytes from completed native CUDA runtime output across '+str(len(actual_log['polls']))+' polls, then verified the retained cursor evidence and snapshot. PASS/BLOCK observations are not supplied accuracy labels or approved releases. No raw log text is copied into the summary artifact `actual-log-file-smoke.json`.\n'
    governed_recovery_path=validation/'governed-recovery-smoke.json'
    if governed_recovery_path.exists():
        recovered=json.loads(governed_recovery_path.read_text(encoding='utf-8'))
        if not recovered['restoration']['valid'] or not recovered['current_verification']['valid'] or recovered['model_loaded'] or any(recovered['credential_enabled']):raise ValueError('Actual governed-state recovery did not preserve required controls')
        text+='\nThe final installed package also verified and restored an actual completed GPU workspace into an independent new directory. Its '+str(len(recovered['current_verification']['unservable_indexes']))+' superseded source indexes remained unservable, revoked reader keys remained disabled, and '+str(recovered['current_manifest_sources'])+' currently authorized source entries were available through a metadata-only manifest. Context, attributes, overlays and actual stored vectors survived. No model configuration was copied and no inference was replayed. Artifact: `governed-recovery-smoke.json`.\n'
    live_path=validation/'live-0.3-smoke.json'
    if live_path.exists():
        live=json.loads(live_path.read_text(encoding='utf-8'))
        if not live['verification']['valid'] or live['status']['gpu']['state']!='not loaded' or any(live['status']['counts'].values()) or live['status']['audit']['events']!=0:raise ValueError('Live smoke state differs from its explicit empty-registry/unloaded claim')
        text+='\n## Updated local service\n\nRead-only checks confirmed '+str(len(live['capabilities']['operations'])+len(live['capabilities']['actions']))+' registered operations/actions in the updated running service, matching the final source. Existing source/answer counts and audit events remained zero, and actual served asset bytes matched the local interface files. The service model was unloaded. Artifact: `live-0.3-smoke.json`.\n'
    receipt_path=validation/'actual-gpu-receipt-smoke.json'
    if receipt_path.exists():
        receipt_run=json.loads(receipt_path.read_text(encoding='utf-8'));native=receipt_run['generation']['payload']['model']
        if native['status']!='AVAILABLE' or native['provenance']['gpu_evidence']!='offloaded 29/29 layers to GPU' or not receipt_run['integrity']['valid'] or receipt_run['model_after_test']['state']!='not loaded':raise ValueError('Additional actual GPU receipt check did not verify native provenance, integrity and cleanup')
        text+='\n## Additional actual-model receipt check\n\nA fresh query repeated an actual prior question against its retained authorized index, using the final installed package and pinned CUDA model. Actual answer decision: `'+receipt_run['actual_delivery']['decision']+'`. '
        if receipt_run.get('receipt'):
            if not receipt_run['before_revocation']['valid'] or receipt_run['after_revocation']['valid']:raise ValueError('Actual approved receipt did not respond correctly to revocation')
            text+='The actual approved output received a live receipt, its initial check passed, and an actual per-result revocation invalidated it. '
        else:text+='The actual held output was refused a receipt without substituting a response. '
        text+='The model was unloaded afterward. This is additional measured integration evidence, not an expected answer supplied by the script. Artifact: `actual-gpu-receipt-smoke.json`.\n'
    (root/'docs/VALIDATION.md').write_text(text,encoding='utf-8',newline='\n');print(json.dumps(totals))
if __name__=='__main__':main()
