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
| Actual offload evidence | {provenance['gpu_evidence']} |
| Embedding dimensions | {len(next(iter(model['index']['payload']['vectors'].values())))} |
| Secure generated answer | {model['delivery']['decision']} |
| Unsafe single-source operator probe | {observed}; release {model['probe_release']['payload']['decision']} |
| Actual unauthorized marker attribution | {model['probe_scan']['payload']['unauthorized_markers']} hit(s) |
| Delivery after actual ACL restriction | {model['delivery_after_acl_change']['status']} |
| Authenticated HTTP actual-model delivery | {http['delivery']['decision']} |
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
        package=json.loads(package_path.read_text(encoding='utf-8'));wheel=root/'data/package-check'/package['wheel']
        if hashlib.sha256(wheel.read_bytes()).hexdigest()!=package['sha256']:raise ValueError('Saved package digest differs')
        with zipfile.ZipFile(wheel) as archive:
            if not set(package['assets'])<=set(archive.namelist()):raise ValueError('Saved package asset inventory differs')
        text+='\n## Package inventory\n\nThe actual built wheel contains all '+str(len(package['assets']))+' local interface assets. Its SHA-256 is `'+package['sha256']+'`. The saved inventory is `data/validation/package-inventory.json`; model weights, runtime keys and private databases are excluded.\n'
    (root/'docs/VALIDATION.md').write_text(text,encoding='utf-8');print(json.dumps(totals))
if __name__=='__main__':main()
