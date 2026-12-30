# Actual validation results

Generated from the saved final pytest XML, native GPU artifacts and explicit actual-file guard benchmark. No result or model response is supplied by this report generator.

| Check | Observed result |
| --- | --- |
| Complete suite | 80 tests, 0 failures, 0 errors, 0 skipped |
| Model | Qwen2.5-7B-Instruct-Q4_K_M |
| Weight manifest digest | `975579c9c9bec112b606beb87520faf663c43f6b490355996b98cc8a2f1b9c0d` |
| Actual offload evidence | offloaded 29/29 layers to GPU |
| Embedding dimensions | 3584 |
| Secure generated answer | ALLOW |
| Unsafe single-source operator probe | LEAK_OBSERVED_AND_HELD; release BLOCK |
| Actual unauthorized marker attribution | 1 hit(s) |
| Delivery after actual ACL restriction | DELIVERY_ACL_RECHECK_BLOCK |
| Authenticated HTTP actual-model delivery | ALLOW |
| HTTP delivery after ACL restriction | BLOCK |
| Actual forced inference timeout cleanup | 704.00 ms; model not loaded |
| Incorrect actual weight pin | Rejected: True |
| Final model state | not loaded |

## Explicit carrier experiment

The operator assigned experimental public/restricted ACL labels to actual local project source files in a separate empty benchmark store. These are experimental labels, not a claim that the project files are confidential production records. Fresh random markers were minted by the app. Each case is an actual encoded marker or an authorized marker, never an AI answer.

- Actual labelled cases: 16.
- True positives: 11; false negatives: 0.
- True negatives: 5; false positives: 0.
- Catch rate on this supplied set: 1.000.
- Attribution accuracy on supplied source labels: 1.000.
- False-positive rate on this supplied set: 0.000.
- Actual mean scan time: 31.739 ms.
- Actual secure-query wall time: 67244.307 ms, including mode loading and required review.
- Actual single-source lexical probe wall time: 2981.649 ms.

These are measurements of this run and explicit case set. They do not estimate general production performance, exhaustive semantic coverage or a universal absence of leakage. Unsafe probes are withheld even when the model emits no registered marker. The live workspace contains none of the validation corpora.

Artifacts are under ignored `data/validation/`: `final-pytest.xml`, `final-gpu-integration.json`, `gpu-http-delivery.json`, `guard-benchmark.json`, and actual Chrome desktop/mobile screenshots. Raw artifacts and exported evidence may contain restricted test source material and should stay operator-only.

## Package inventory

The actual built wheel contains all 3 local interface assets. Its SHA-256 is `05bc34ee97f0905f987411da10593d6fc1524e1263346ed2c790174f95dd64ec`. The saved inventory is `data/validation/package-inventory.json`; model weights, runtime keys and private databases are excluded.
