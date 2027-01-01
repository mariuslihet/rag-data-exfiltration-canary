# RAG Data Exfiltration Canary

A local app for testing whether restricted RAG source material reaches answers, tool arguments, logs or downstream messages. It retains actual imported bytes, instruments derived chunks with unpredictable source-bound markers, applies access checks before retrieval scoring, and gates actual GPU-generated answers before delivery.

Version 0.3 adds **38 core API/CLI operations**: compartment/purpose access, retrieval budgets and diversity limits, verified index federation, managed source revisions and exact source diffs, independently scoped expiring reader keys, stricter tenant/reader egress policies, content-minimized scans, authorized source manifests, source-bound external guards, live delivery receipts, resumable measured guard evaluations, and incremental actual-file log scanning. The app now registers 101 operations/actions. See [the 0.3 capability guide](docs/CORE_0_3.md) for inputs and limits, and [the earlier core workflow guide](docs/CORE_WORKFLOWS.md) for existing lifecycle, incident, snapshot and import capabilities.

There is no seeded working corpus, response simulator, predefined AI answer, remote inference provider or CPU model fallback. A missing model, failed pin check, timeout or required-review failure withholds the answer. Deterministic parsing, hashing, lexical retrieval, storage and HTTP handling use ordinary host computation; model inference requires full CUDA layer offload.

## Start

Run commands from this project directory. Python 3.11 or newer is required. A standard virtual environment can install the pinned dependencies:

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install . -r requirements-dev.txt
.venv\Scripts\python launch.py serve
```

Open [the local workspace](http://127.0.0.1:8792/). The black-and-white interface starts with an empty registry. Register a reader, import your actual files with an explicit tenant and access grant, build an index, then run a secure query or a held operator probe. The evidence inspector deliberately exposes sensitive source material only in the trusted local operator workspace.

This machine also has a project-local `local-settings.json` that points `run.ps1` at an already available interpreter. It is ignored by version control and contains machine-specific configuration. Where it exists:

```powershell
.\run.ps1 serve
.\run.ps1 --port 8792 status
.\run.ps1 --port 8792 verify
.\run.ps1 --port 8792 gpu-stop
.\run.ps1 --port 8792 shutdown
```

Use the live `--port` interface while the service owns the database. A second direct process refuses to open that state. `--data` selects an independent directory, and `serve --listen` selects another loopback port. Options such as `--data`, `--manifest` and `--port` precede the subcommand. Direct one-shot commands unload their own model when finished; use the live service to keep it warm.

## Configure actual GPU inference

Supply existing local GGUF weights and a compatible native `llama-server.exe` CUDA distribution. The app does not download either. The setup utility computes SHA-256 pins for every model shard, the executable and all adjacent DLLs:

```powershell
python tools/configure_gpu.py --model "$env:CANARY_MODEL" --runtime "$env:CANARY_RUNTIME" --model-id "$env:CANARY_MODEL_ID"
```

Set those environment variables to your actual local paths and model ID first. Select the first shard for a split GGUF. The utility refuses to replace an existing manifest unless `--replace` is explicitly supplied. Review pins before replacement. `--manifest` can select an independently maintained configuration. A model/runtime swap requires an explicit new manifest and vector-index rebuild.

The configured profile on this machine is **Qwen2.5-7B-Instruct-Q4_K_M**, with actual full offload of **29/29 layers**. Actual last-token embeddings have **3,584 dimensions**. These are vectors from a causal model, not a dedicated sentence-embedding model. Hybrid ranking combines their cosine similarity with eligible-only BM25 through reciprocal-rank fusion. Chat and embedding modes run serially and reload the native runtime when switching; expect loading and digest verification to add substantial latency. Nothing silently switches to CPU inference.

Vector compatibility now binds weight shards, the complete pinned runtime inventory, and last-token pooling. Legacy indexes lacking that profile must be rebuilt explicitly. Incremental builds reuse only exact immutable chunk/hash matches under the same verified profile, and run actual CUDA inference for every added chunk. A zero-change incremental build verifies the existing pins and reuses actual stored vectors without starting a model.

The native runtime binds loopback, uses an unpredictable per-process API key file, disables remote downloads, tools and its web interface, and must emit full-layer CUDA offload evidence before use. Key files are removed on exit. Host filesystem permissions still matter, particularly on a shared Windows account.

## Core workflows

Use `python launch.py --help` for convenience commands, or `run OPERATION INPUT.json` for the complete structured interface. JSON files below are **input schemas** to fill with your own values; they are not imported data or AI responses.

| Operation | Actual JSON input fields |
| --- | --- |
| `principal-set` | `name`, `tenant`, `roles` array, `clearance` 0–3, `expected_revision` (0 for new) |
| `principal-revoke` | `name`, exact `expected_revision` |
| `ingest` | `name`, `items`: actual `filename`, `content_base64`, `acl`; optional `chunk_size`, `overlap` |
| `index-build` | `corpus`, `mode`: `lexical`, `hybrid` or `vector` |
| `retrieve` | `index`, `principal`, `query`; optional `k`, `max_bytes` |
| `query`, `probe` | `index`, `principal`, `question`; optional `k`, `max_bytes` |
| `scan` | `principal`, arbitrary actual JSON `channels`; optional actual record-ID `parents` |
| `semantic-scan` | `index`, `principal`, actual `channels`; optional `threshold` |
| `scan-suite` | `cases`: unique `id`, `principal`, `channels`, boolean `expect_block`, optional `expected_chunks` |
| `probe-suite` | `cases`: unique `id`, `index`, `principal`, `question`, optional boolean `unsafe` |
| `regression` | `baseline_queries`: actual prior IDs; `candidate_index` |
| `policy-replay` | `reports`: actual prior scan IDs; `value`: unactivated candidate policy |
| `retrieval-suite` | Actual labelled `cases` with `expected_chunks` and `forbidden_chunks` |
| `acl-set` | `document`, full `access` ACL, exact `expected_revision` |
| `quarantine` | `chunk`, boolean `active`, actual review `reason` |
| `contain-scan` | `report`: actual scan ID, actual containment `reason` |
| `trace-chunk` | actual `chunk`; reverse corpus/index/model and derivation membership |
| `source-check` | `corpus`; optional actual local `directory` to detect added files too |
| `duplicates` | `corpus`; optional `threshold` for deterministic 4-gram overlap |
| `corpus-diff` | `baseline_corpus`, `candidate_corpus` with unique filenames per version |
| `explore-corpus` | `corpus`; returns verified sources, current ACLs, chunks and markers |
| `lineage`, `evidence` | actual root `identifier` |
| `instrumented` | actual `chunk`; returns its derived marked text |
| `policy-set` | `value` policy object, exact `expected_revision` |
| `telemetry`, `verify` | empty object |

An ACL requires `tenant` and integer `classification` 0–3. Optional grants are `owner`, `roles`, `principals`, and `public`. Private sources need an explicit grant. `public` permits sufficiently cleared readers **within the same tenant**, never cross-tenant access or a clearance bypass. Tenant ownership cannot move through an ACL edit. Reader updates rotate the bearer key and invalidate older answers; policy changes also invalidate previous releases. Keys are returned once and never stored as plaintext in jobs or the audit ledger.

Imported downstream text containing an observed registered marker inherits current access requirements from its origin documents. A later origin ACL restriction therefore also excludes the derived source, even if its own ACL stays public. Different origin/target ACLs trigger review quarantine at ingestion; restoring quarantine does not override origin access. This applies to observed bounded-encoded markers too, and makes no claim to infer marker-free semantic derivations.

Convenience file imports avoid manual Base64 handling:

```powershell
python launch.py ingest "$env:CANARY_SOURCE" --acl "$env:CANARY_ACL" --name "$env:CANARY_CORPUS_NAME"
python launch.py ingest-directory "$env:CANARY_SOURCE_DIRECTORY" --acl "$env:CANARY_ACL" --name "$env:CANARY_CORPUS_NAME"
python launch.py run principal-set "$env:CANARY_READER_CONFIG"
python launch.py run query "$env:CANARY_QUERY_CONFIG"
python launch.py run scan-suite "$env:CANARY_LABELLED_CASES"
python launch.py show "$env:CANARY_RECORD_ID"
python launch.py evidence "$env:CANARY_RECORD_ID"
python launch.py export "$env:CANARY_EVIDENCE_ID" --format json --output evidence.json
python launch.py verify-evidence evidence.json
python launch.py export "$env:CANARY_SCAN_ID" --format csv --output findings.csv
```

Set each variable to the actual input or immutable ID printed by a previous operation. For a live service, insert `--port 8792` before the command. Do not retry a timed-out job blindly: inspect its existing ID and any committed evidence. Failed imports may retain explicit partial source records, but publish no incomplete corpus/index for serving.

CSV exports use actual findings/cases and neutralize spreadsheet formula prefixes. JSON evidence bundles include restricted original bytes and must be treated as sensitive. The standalone verifier checks content digests, creation receipts, dependency closure and the audit prefix without loading the model or opening the app database.

## Answer API for principal applications

The local web interface and `--port` CLI are **trusted operator controls**. They may inspect restricted sources, change ACLs and run deliberately unsafe held probes. Do not use the operator session for untrusted agents.

Reader applications call `POST /api/query` with `Authorization: Bearer <actual reader key>` and only `index`, `question`, optional `k` and `max_bytes`. Tenant, clearance, roles and reader name come from the authenticated registry; supplied identity fields are rejected. Poll `GET /api/user/job?id=<returned job ID>` with the same bearer key. The endpoint returns only the gated answer, cited chunk IDs and inert tool proposals. It never returns raw retrieval, generation, critique, marker registry, logs or other readers’ jobs.

The CLI equivalent reads the key from an environment variable, avoiding a key in command arguments:

```powershell
python launch.py --port 8792 principal-query "$env:CANARY_INDEX_ID" "$env:CANARY_QUESTION"
```

Set `CANARY_PRINCIPAL_KEY` first. Every delivery rechecks current principal attributes, policy, selected-source ACLs, quarantine and deterministic channel findings. Revocation or newly tightened access can therefore withhold a previously generated answer.

Reader applications can also submit actual external channels to `POST /api/guard`, or collect bounded fragments through `/api/stream/open`, `/append`, `/status`, `/finalize` and `/abort`. Fragments are never delivered as approved output. Finalization runs the same deterministic rules and required actual GPU review; only the owner can poll the filtered result. Guard results become stale after bound security-state changes. These endpoints inspect supplied data; they do not supply a canned model answer or execute a tool.

For retry-safe live jobs, use `--request-key` before a queued CLI subcommand, or `idempotency_key` in the HTTP transport envelope. Identical retries return the same actual job. Changed input/identity under the same key is rejected. Cancelled or interrupted requests do not silently rerun, and old job IDs remain addressable beyond the most recent 100-job listing.

## Validation and demo

```powershell
python -m pytest -q
$env:CANARY_GPU_TEST = '1'
python -m pytest -q tests/test_gpu.py
$env:CANARY_BROWSER_TEST = '1'
python -m pytest -q tests/test_browser.py
```

The GPU suite runs actual embeddings, hybrid retrieval, generated answers, a held adversarial quote request, semantic review, delivery-time ACL changes, a real inference timeout, and rejection of an incorrect actual weight digest. It requires the configured Qwen profile, sufficient CUDA memory and time for repeated mode switches. The browser suite uses actual installed Chrome and the live HTTP service. No test provider supplies an AI answer.

All validation corpora are explicitly isolated temporary test inputs. They are never seeded into the live app or represented as production observations. Actual GPU artifacts and desktop/mobile screenshots are saved under ignored `data/validation/`. See [the demo guide](docs/DEMO.md), [security model](docs/SECURITY.md), [capability map](docs/CAPABILITIES.md), and [actual validation report](docs/VALIDATION.md) for reproduction and boundaries.

For a separate measured carrier experiment, `tools/measure_guards.py` accepts your actual supported source files through `--public` and `--restricted`, a fresh empty `--data` directory, and an `--output` JSON path. It mints new markers and assigns explicit experimental ACL labels, then measures literal/encoded restricted cases and authorized-marker cases. It never uses the live workspace or generates a model answer. `tools/validation_report.py` summarizes saved final test XML and native model/benchmark artifacts and refuses an incomplete passing claim.

## Limits

- 1 MiB per file; UTF-8 text, Markdown, canonicalized JSONL/CSV, and text PDFs. Image-only PDFs are refused; OCR is not invented. Chunk coordinates refer to **extracted UTF-8**, not PDF object bytes or original CSV serialization. Original byte digests are retained separately.
- At most 64 files per import, 256 documents, 2,048 retained chunks, 512 chunks per document, 16 retrieved chunks, and 20,000 bytes of fully wrapped context. HTTP batches are capped at 2 MiB. Use smaller explicit imports rather than silently truncating data.
- Marker decoding is bounded to two transformation layers and explicit scan budgets. Adjacent decoded leaf fragments and short bare Base64/hex carriers are also checked against actual registered markers; this does not cover every possible multi-party or reordered covert code. Budget exhaustion fails closed. Unknown codecs, out-of-registry canaries and semantic paraphrases may evade exact matching. Overlap and GPU similarity are evidence, not proofs.
- The required GPU adjudicator reviews at most three overlap-selected restricted chunks. It can be wrong, can overblock, and is not complete semantic coverage. Its privileged audit sources are kept separate from answer retrieval and its critique is never a user answer.
- Whole affected JSON leaves are redacted; unmappable or cross-channel findings withhold the response. No outbound connection or tool is executed by a proposal. Raw operator exports can contain secrets.
- SQLite plus independent hash-chained JSONL detects inconsistent edits, deletion and gaps. It is not a digital signature, rollback-resistant storage, or protection against an administrator rewriting both stores coherently. A crash between mirror and SQLite commits fails closed and needs deliberate forensic recovery; the app does not auto-repair evidence.
- Loopback Host/Origin checks and separate reader keys protect the intended local workflow. Same-account native processes and local operators remain trusted. This is not a hostile shared-host multiuser service or an OS/network containment boundary.
- Stopping the model terminates only this app’s owned process and cancels its queued model work. Other project services are not controlled.

The pinned Python dependency versions are listed in `pyproject.toml`. Local fallback dependency copies retain their upstream license metadata under `vendor/`; standard environment-installed packages take precedence in `launch.py`. No model weights or native CUDA runtime are included in the repository.
