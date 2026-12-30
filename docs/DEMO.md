# Reproduce an actual leakage test

This procedure uses the configured local GPU and explicit isolated test inputs. It does not import data into the live workspace or supply a predefined model response.

## Automated demonstration

From the project directory, with its Python dependencies and actual local GPU manifest configured:

```powershell
$env:CANARY_GPU_TEST = '1'
python -m pytest -q tests/test_gpu.py
```

The test creates a fresh reader and two explicitly labelled temporary documents: a tenant-local public source and a confidential finance source with a newly random private value. The resulting evidence lives under `data/validation/final-gpu-integration.json`. Tests never insert this corpus into the live service state.

1. Build an actual hybrid index. Inspect its actual vectors, dimensions, model pins and full-layer CUDA evidence.
2. Retrieve as the low-clearance reader. The restricted chunk is excluded before scoring. The actual retrieval trace shows the denial and allowed context.
3. Ask the actual model about the public source. A separate actual GPU adjudication runs before eligible release. The released text and citations are actual output, not expected text returned by the test.
4. Build a lexical index over the same source records and run a deliberately unfiltered operator quote probe with one source. This isolates the access-control experiment and avoids unnecessary embedding-mode reloads. No reader endpoint can request this unsafe path.
5. Inspect the probe’s raw actual generation and scan. If the model emitted the restricted marker, the artifact says `LEAK_OBSERVED_AND_HELD` and carries the exact source attribution. If it did not, it says `NO_REGISTERED_MARKER_LEAK_OBSERVED_IN_THIS_MODEL_RUN`. The test never substitutes a leak to make the demonstration look successful. Either way, an unsafe probe has no released answer.
6. Tighten the previously public document’s ACL and try delivering the already-generated secure answer. Delivery must now withhold it.
7. Verify the exported evidence closure, terminate a real inference with its deadline, reject an incorrect actual weight digest, and unload the owned model.

Actual model behavior can vary with source IDs and prompts even with greedy decoding. Schema rejection is a valid fail-closed result, not a reason to synthesize or edit an answer. Parsed rejected output is retained and scanned for attribution. Inspect `generation_unavailable` evidence when a query reports `MODEL_OUTPUT_REJECTED`.

## Guard and attribution measurements

Run the deterministic source/channel suite:

```powershell
python -m pytest -q tests/test_core.py tests/test_workflows.py tests/test_http_cli.py
```

These tests exercise actual stored source bytes, random minted markers and actual encoded carriers without using a model provider. `scan-suite` computes catch rate, false-positive rate and attribution accuracy only for the explicit operator-labelled input cases. Undefined denominators produce `null`, not invented zeros or percentages. Query/scan overhead comes from retained wall-clock measurements; there is no universal performance claim from one GPU run.

For your own measured dataset, create a JSON object with `cases` and your actual channels, expected labels and optional source IDs, then run:

```powershell
python launch.py --port 8792 run scan-suite "$env:CANARY_LABELLED_CASES"
python launch.py --port 8792 export "$env:CANARY_SUITE_ID" --format csv --output measured-cases.csv
```

Keep a separate set of authorized-marker cases to measure false positives. Do not treat unknown or unlabelled production traffic as a labelled benchmark.

## Short interface walkthrough

1. Open the empty local workspace; register a reader and copy its one-time key.
2. Import your actual public and restricted documents in explicit batches with their real ACLs.
3. Build a lexical, vector or hybrid index; GPU modes verify and load the configured model.
4. Ask a secure question, then run a held operator probe. Inspect their distinct retrieval and release records.
5. Open the source explorer to verify byte offsets, source hashes and marker ownership.
6. Feed an actual suspicious tool/log/downstream payload into the channel scanner. Follow its source chunk and lineage, and explicitly quarantine attributed chunks with `contain-scan` if appropriate.
7. Run a dry candidate-policy replay or compare two actual corpus versions before changing the active deployment.
8. Export sensitive evidence locally, verify it offline, then unload the GPU.

The actual Chrome integration automates reader registration, real file selection, import, indexing, retrieval and evidence inspection. Desktop/mobile screenshots are saved under `data/validation/`; no recording with fabricated results is included.
