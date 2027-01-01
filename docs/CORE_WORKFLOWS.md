# Core workflows added in 0.2

For the newer contextual access, source revisions, federation, scoped keys, privacy inspection, provenance, receipts, evaluation and log-tail operations, see [the 0.3 core workflow guide](CORE_0_3.md). The operations on this page remain available.

All operations below use actual retained records or explicit source bytes. None supply an AI answer, simulate a provider or execute a proposed tool. Model calls, including final semantic review of external channels, use the actual pinned CUDA runtime. The existing black-and-white interface is unchanged; these are core API/CLI additions.

Semantic blocks now require source IDs and exact quoted evidence from the actual candidate channels. The app validates that every quote is present and that the decision/source/evidence sets agree. An invalid or invented quote is retained unchanged as rejected model evidence and fails closed; it is never converted into a fabricated ALLOW. A historical real overblock is preserved under ignored `data/validation/semantic-overblock-observation.json`. Conservative model disagreement remains possible and is reported as actual behavior, not hidden by a predefined test answer.

Use `python launch.py --port 8792 run OPERATION INPUT.json` for queued operations or operator actions. Inputs are strict JSON objects; fill identifiers with actual IDs returned by previous work. Without `--port`, direct operations use the selected independent `--data` directory and close their own model afterward. Do not mix validation corpora with live state.

## Operational controls

| Operation | Input fields | Enforced behavior |
| --- | --- | --- |
| `document-state` | `document`, boolean `active`, `reason`, `expected_revision`; optional `not_before`, `expires_at` | Withdraw, embargo, expire or restore an actual document. Current restrictions also propagate through observed source derivations. |
| `principal-scope` | `principal`, `indexes`, `reason`, `expected_revision`; optional `expires_at` | `null` allows ordinary ACL-controlled index use; `[]` denies all; an explicit list grants only those actual index IDs. Expired scopes deny retrieval and delivery. |
| `index-publish` | `name`, `index`, `expected_revision`, `reason` | Publish an immutable index as `channel:name`; `null` unpublishes. A later publication revision invalidates delivery from an older binding, even when it points to the same index. |
| `release-revoke` | `query`, boolean `revoked`, `reason`, `expected_revision` | Revoke/restore one actual query or external guard-result ID. The legacy field name `query` accepts either gated record kind. No text is changed. |
| `release-window` | `query`, `expires_at`, `reason`, `expected_revision`; optional `not_before` | Add or clear an actual gated record’s availability window. Explicit `null` clears the corresponding time bound. |
| `tool-contract` | `name`, boolean `enabled`, `properties` type map, `required` names, `expected_revision`, `reason` | Proposed calls require an enabled named contract, allowed keys, required keys and actual JSON types. Unknown, disabled or malformed proposals block. Calls stay inert even when valid. |
| `quarantine-hold` | `name`, actual `chunks`, boolean `active`, `reason`, `expected_revision` | Independent additive holds. Clearing hold A cannot clear hold B or an active legacy quarantine. Up to the actual 2,048 retained-chunk limit. |
| `control-inspect` | `control`, `target` | Current verified head and actual history for document, principal-scope, index-channel, tool-contract, quarantine-hold, release-revoke or release-window controls. Missing controls are reported as absent. |

Times must be timezone-aware ISO timestamps. Revision 0 creates a control. Every later mutation must use its exact current revision. Tenant ownership remains immutable. Current origin-chunk quarantine now propagates to observed derived documents as well as direct chunks.

## Corpus and index operations

| Operation | Input fields | Result |
| --- | --- | --- |
| `corpus-compose` | `documents`, `name` | Immutable corpus membership over existing complete original/chunk inventories; no duplicate source import or marker minting. At most 64 documents. |
| `index-incremental` | `corpus`, `base_index` | Reuse exact unchanged GPU vectors, embed new chunks on actual CUDA, omit removed chunks, retain actual base-index lineage. Legacy or different runtime/model/pooling profiles are rejected. |
| `index-diff` | `baseline_index`, `candidate_index` | Actual added/removed/changed chunks and stored-vector differences. No estimated answer comparison. |
| `index-certify` | `index`, `principals` | Current authorization matrix and content/policy/control binding for 1–16 distinct registered readers. This is a local point-in-time certification, not a publisher signature or semantic proof. |
| `certification-check` | `certification` | Recompute actual grants and current temporal controls; changed bindings make the certification stale. |
| `retrieval-suite` | `cases`: unique `id`, `index`, `principal`, `query`, `expected_chunks`, `forbidden_chunks`; optional `k`, `max_bytes` | Execute 1–16 actual labelled retrievals. Vector cases use actual CUDA query embeddings; no answer strings or rank scores are predefined. |

Raw source hashes, vector numbers, marker ownership and index membership remain checked against creation witnesses. Actual vector shape, finiteness and nonzero values are verified before serving an index.

## Reviewable changes and incident response

| Operation | Input fields | Result |
| --- | --- | --- |
| `import-plan` | Actual `items`, `name`; optional `chunk_size`, `overlap` | Validate every file’s parsing, bytes, ACL, chunk count and capacity before publishing any document. A plan stores digests/metadata, not a canned corpus. |
| `import-commit` | `plan`, exact actual `items`, `expected_sha256` | Import only the reviewed input binding while security state is unchanged. Changed files, input, capacity or relevant controls require a new plan. |
| `acl-plan` | `document`, proposed full `access` ACL, explicit `principals` | Dry-run before/after grants for selected readers and observed descendants. No ACL changes yet. |
| `acl-plan-apply` | `plan`, `expected_sha256` | Apply that exact reviewed ACL at its bound revision and security state. |
| `containment-plan` | Actual scan `report`, boolean `propagate`, `reason` | Scope whole attributed source documents, optional observed descendants, affected indexes and prior selected-source queries. No quarantine yet. |
| `containment-apply` | `plan`, `expected_sha256` | Apply an independent named incident hold only while the reviewed plan binding is fresh. |
| `incident-release` | `incident`, `expected_revision`, `reason` | Release that incident hold only; return any chunks still held by other causes. |
| `redaction-preview` | Actual scan `report`; optional boolean `include_content` | Actual path-level digest differences and a fresh deterministic rescan. Content is omitted by default. `REVIEW` is not a release approval or substituted AI verdict. |
| `quality-gate` | Scan-suite `report`, `minimum_cases`, `min_catch_rate`, `max_false_positive_rate`, `min_attribution` | Gate actual labelled measurements. Missing denominators fail rather than being presented as perfect or zero performance. |

Plans and control mutations are trusted operator operations. A plan’s `expected_sha256` is the actual returned record digest. Reader requests cannot supply plans, identity overrides or hypothetical ACLs. Multi-file imports and incident operations preserve explicit partial evidence if interrupted; they do not claim an OS-wide atomic transaction.

## Safe archived-source ingestion

`ingest-archive` accepts a real local ZIP through the CLI:

```powershell
python launch.py ingest-archive "$env:CANARY_ARCHIVE" --acl "$env:CANARY_ACL" --name "$env:CANARY_CORPUS_NAME"
```

The structured job takes `filename`, actual `content_base64`, full `access` ACL and `name`. It parses at most 64 actual document members, each at most 1 MiB, from a compressed input capped at 1 MiB. Directories count toward the 128-entry bound. Unsupported/nested/encrypted members, links, absolute/traversing/Windows-unsafe paths and case-colliding names are refused. Nothing is extracted to a filesystem path. Original archive bytes, expanded source digests, logical member paths and ordinary document/corpus lineage are retained as sensitive operator evidence.

## Guard actual external channels and fragments

`guard` takes `principal` and actual `channels` as an operator job. Reader callers instead use `POST /api/guard` with `Authorization: Bearer <actual key>` and only `channels`, plus optional `idempotency_key`. Poll `/api/user/job?id=...` with the same credential. The response exposes only the gated channels; raw scans and privileged adjudication remain operator-only.

Readers can collect actual fragments through these JSON endpoints:

| Endpoint suffix under `/api/stream/` | Fields |
| --- | --- |
| `open` | `name`, explicit `max_bytes` 1–65,536, `max_events` 1–64; optional `expires_at` |
| `append` | Actual `session`, portable `channel`, actual `fragment`, exact `expected_sequence` |
| `status` | `session`; returns metadata only, never raw fragments or reports |
| `finalize` | `session`; optional `idempotency_key`; returns an owned asynchronous guard job |
| `abort` | `session`, `reason` |

Each append scans accumulated channels and actual transport order, so sorting channel names cannot hide an observed split marker. Partial fragments are never released. Finalization runs the required actual GPU adjudicator when enabled. Changed identity/policy invalidates an open session; expiry blocks further collection/finalization and later delivery of its result. External guard results also become stale after bound source, ACL, principal, quarantine, contract or publication changes. Explicit per-result revocation and release windows apply too.

The scanner now checks adjacent decoded leaf fragments, including short bare Base64/hex carriers, against actual registered markers. Tests cover every boundary of a minted marker with several mixed-codec pairs. Comparisons consume the same bounded decoding budget. Arbitrary reordered or multi-party covert coding is not claimed to be solved.

## Snapshot, restore and rollback checks

`snapshot-create` is a queued operator operation with required positive `max_bytes`. It produces a private artifact under the state directory containing a consistent SQLite backup, the independent JSONL prefix and their actual SHA-256/BLAKE3 inventory. The receipt is appended after the captured prefix. Runtime keys, model weights and GPU configuration are not copied.

```powershell
python launch.py verify-snapshot "$env:CANARY_SNAPSHOT" --max-bytes 8388608
python launch.py restore-snapshot "$env:CANARY_SNAPSHOT" --target "$env:CANARY_NEW_STATE" --max-bytes 8388608
```

Choose a byte budget appropriate to the actual artifact; 8 MiB above is an explicit example budget, not an estimated database size. Both compressed and expanded bytes must fit. Verification checks the exact fixed member inventory, file hashes, known registry table definitions, absence of views/triggers, originals, marker/index bindings and independent audit continuity. Restore refuses an existing target and publishes only a verified new state directory. In-flight work is marked interrupted when a worker starts; no inference is replayed.

Use `audit-checkpoint` with an empty input object and export its actual returned record independently. `checkpoint-check` takes that saved object as `checkpoint`. Add `--checkpoint` with the actual checkpoint JSON file to snapshot verification/restoration to reject a history older than or different from the trusted saved prefix. `audit-range` takes `start` and `stop` and returns up to 1,000 actual verified events. A checkpoint is not a digital signature; coordinated replacement of both state and the independently trusted checkpoint remains outside the claim.

## Local CI reports and retry-safe clients

```powershell
python launch.py --port 8792 export "$env:CANARY_SCAN_ID" --format sarif --output findings.sarif
python launch.py --port 8792 export "$env:CANARY_SUITE_ID" --format junit --output measured-cases.xml
python launch.py --port 8792 --request-key "$env:CANARY_REQUEST_KEY" run query "$env:CANARY_QUERY_CONFIG"
```

SARIF 2.1.0 exports actual scan findings and extracted-text locations, omitting literal marker values, host paths and arbitrary channel names. The artifact URI identifies retained extracted text; it is not falsely mapped onto PDF object bytes or original CSV serialization. JUnit exports actual case labels and measured failures from scan/retrieval suites or regressions, with XML escaping and control-character handling. No result or score is invented. The optional development validator `tools/validate_sarif.py` requires an actual local schema file and `jsonschema`; the app never fetches a schema at runtime. The format is checked against the [official OASIS SARIF 2.1.0 schema](https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json).

For HTTP tasks, place `idempotency_key` alongside `operation` and `input`, not inside the operation input. Reader query/guard requests accept it alongside their actual fields. Queued input is frozen before hashing and processing. Same-key retries return the existing job; conflicts fail, including changed identity bindings. Failed/cancelled/interrupted jobs do not silently rerun. Keep the actual job ID when a client times out.

## Performance and integrity

Repeated reads reuse parsed creation witnesses only while SQLite’s change generation, this connection’s mutation count and a fresh hash of the complete independent JSONL bytes agree. Timestamp-only caching is not used. Original bytes still bind to their immutable source record. Tests edit JSONL at the same size while restoring timestamps, alter SQLite from another connection, and rewrite mutable blob digests; these changes still fail verification.

`tools/benchmark_registry.py` measures actual source inputs in a fresh isolated state. It does not generate an answer or invent throughput. The before/after evidence under ignored `data/performance/` uses matching original byte digests. These are local measured samples, not a general performance guarantee.
