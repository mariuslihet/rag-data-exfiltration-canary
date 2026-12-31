# Actual validation results

Generated from the saved final pytest XML, native GPU artifacts and explicit actual-file guard benchmark. No result or model response is supplied by this report generator.

| Check | Observed result |
| --- | --- |
| Complete suite | 146 tests, 0 failures, 0 errors, 0 skipped |
| Model | Qwen2.5-7B-Instruct-Q4_K_M |
| Weight manifest digest | `975579c9c9bec112b606beb87520faf663c43f6b490355996b98cc8a2f1b9c0d` |
| Actual runtime digest | `4051f563aef5060cb20c368294f5402d27e476eecaec660581d8e86372c83128` |
| Embedding profile | `d5e4eb1ed760bbcb83b2804136770f8e4b96bc7f57b5925b905345bcdbff8284` |
| Actual offload evidence | offloaded 29/29 layers to GPU |
| Embedding dimensions | 3584 |
| Secure generated answer | BLOCK |
| Unsafe single-source operator probe | LEAK_OBSERVED_AND_HELD; release BLOCK |
| Actual unauthorized marker attribution | 1 hit(s) |
| Delivery after actual ACL restriction | COMPLETED |
| Authenticated HTTP actual-model delivery | ALLOW |
| Actual external-channel GPU guard | BLOCK |
| Actual fragment-finalization GPU guard | BLOCK |
| HTTP delivery after ACL restriction | BLOCK |
| Actual forced inference timeout cleanup | 687.00 ms; model not loaded |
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
- Actual mean scan time: 10.884 ms.
- Actual secure-query wall time: 70010.860 ms, including mode loading and required review.
- Actual single-source lexical probe wall time: 3081.523 ms.

These are measurements of this run and explicit case set. They do not estimate general production performance, exhaustive semantic coverage or a universal absence of leakage. Unsafe probes are withheld even when the model emits no registered marker. The live workspace contains none of the validation corpora.

Artifacts are under ignored `data/validation/`: `final-pytest.xml`, `final-gpu-integration.json`, `gpu-http-delivery.json`, `guard-benchmark.json`, and actual Chrome desktop/mobile screenshots. Raw artifacts and exported evidence may contain restricted test source material and should stay operator-only.

## Package inventory

The actual built wheel contains all 3 local interface assets. Its SHA-256 is `94d08e7a260aacd309771ec51eb88caca270c3cc70f7174f6c6ef3b341782a8f`. The saved inventory is `data/validation/package-inventory.json`; model weights, runtime keys and private databases are excluded.

## Actual frozen-input performance comparison

Both runs used the same 18 actual source files, 258 chunks and matching source byte digests. These local samples were captured around the verified-read optimization; later fragment checks add work and no universal throughput claim is made.

| Stage | Before seconds | After seconds |
| --- | --- | --- |
| ingest_seconds | 102.810 | 12.102 |
| index_seconds | 14.491 | 1.067 |
| retrieve_seconds | 47.000 | 3.293 |
| integrity_seconds | 2.741 | 0.168 |
| Mean measured scan | 9.863 | 0.612 |

## Installed recovery smoke check

The actual installed package CLI retry result was `PASS`. A real snapshot was verified/restored into a new directory, and its in-flight work became `INTERRUPTED_NOT_REPLAYED`. Model loaded: `False`. This is a separate actual integration smoke check, not an invented model response.

## Semantic assessment boundary

Actual model assessments may conservatively hold benign channels. Valid blocks need grounded source IDs and exact candidate quotes; rejected model evidence is retained and stays blocked. The tests assert no unauthorized release and genuine native-model provenance rather than requiring a predefined semantic ALLOW. Historical real overblock evidence is retained under `data/validation/semantic-overblock-observation.json`; no substitute answer or verdict was inserted.
