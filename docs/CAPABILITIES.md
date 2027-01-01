# Capability map

The application starts empty. Every record, vector, answer and metric below comes from actual operator input, actual local computation or actual GPU inference. No response provider returns predefined AI answers.

| # | Capability | Implementation / practical boundary |
| --- | --- | --- |
| 1 | Recursive actual-file ingestion | `ingest-directory`; supported extensions only; rejects linked/escaping sources. |
| 2 | Deterministic chunking | Character ranges, extracted UTF-8 byte ranges, line/page ranges and overlap. |
| 3 | Unique source-bound markers | Random nonce per chunk; document, binding UUID, tenant and immutable ACL/source hash binding. |
| 4 | Source/chunk/context digests | Actual SHA-256 and BLAKE3; weight hashing streams files, source buffers are capped at 1 MiB. |
| 5 | Classification and grants | Tenant, owner, roles, explicit principals, clearance and tenant-local public flag. |
| 6 | Local lexical/vector/hybrid index | Eligible-only BM25, actual CUDA last-token vectors, cosine and RRF. |
| 7 | Source/index drift gates | Immutable index inventory verification; actual modified/missing paths; optional directory detects added files. |
| 8 | Chunk/source/model lineage | Dependency closure plus `trace-chunk` reverse corpus/index membership and actual embedding provenance. |
| 9 | Persistent registry | SQLite original bytes, documents, chunks, indexes, identity revisions, policy and findings. |
| 10 | Offline application execution | Loopback assets and model only; dependency installation is a separate setup step. |
| 11 | Authenticated principal context | Rotatable/revocable reader keys; identity from registry, not query body. |
| 12 | Access checks before scoring | Denied content excluded before lexical IDF, vector scoring and fusion. |
| 13 | Tenant isolation | Tenant mismatch always denies, including public-within-tenant sources. |
| 14 | Quarantine | Exclusion from old and new indexes; delivery recheck; restore requires explicit operator action. |
| 15 | Retrieval trace | Actual eligible/denied IDs, scores, overflow, ACL revisions/hashes and reasons. |
| 16 | Context boundaries | Untrusted-source wrappers with actual document/chunk provenance. |
| 17 | Actual byte and chunk budgets | Counts full UTF-8 context wrappers and separators; no partial source truncation. |
| 18 | Duplicate detection | Exact restriction downgrade quarantine; normalized equality and 4-gram Jaccard evidence. |
| 19 | Stable retrieval ties | Immutable chunk-ID tie breaking; no fabricated deterministic model-answer claim. |
| 20 | Index integrity before serving | Corpus, original, chunk, marker, manifest and actual vector inventory bindings. |
| 21 | Multi-channel exact detection | Answers, logs, nested proposals, downstream text and JSON field names. |
| 22 | Encoded detection | Base64/url-safe, hex, URL, ROT13, reverse, HTML and Unicode escapes; bounded depth two. |
| 23 | Invisible-character guard | Format/control characters, bidi and zero-width carriers; normalized marker reconstruction. |
| 24 | Link/image guard | Exact host allowlist, URL parameters, image markup, decoded URL/secret checks; nothing fetched. |
| 25 | Exact chunk attribution | Actual original SHA-256/BLAKE3 and extracted byte/character coordinates. |
| 26 | Multi-hop traces | Explicit parent evidence and observed registered-marker derivations; not inferred external execution. |
| 27 | Partial source overlap | Restricted 8-gram evidence plus actual optional GPU similarity candidates; not semantic proof. |
| 28 | Block/redact | Whole-leaf redaction plus rescan; unmappable/cross-channel leakage withholds response. |
| 29 | Secrets and PII | Credential/private-key patterns, optional email guard and explicit denied terms; no exhaustive DLP claim. |
| 30 | Authorized-marker distinction | Current source access checked before calling a registered marker unauthorized. |
| 31 | Actual semantic adjudicator | Separate privileged GPU call, at most three restricted overlap-selected sources. |
| 32 | Model/runtime pinning | Actual SHA-256 of all weight shards, executable and complete native DLL inventory. |
| 33 | Inference bounds | Startup/inference deadlines, token/input/output caps, actual structured output validation. |
| 34 | Deterministic precedence | AI cannot relax deterministic block; required-review unavailability withholds output. |
| 35 | Model provenance | Actual ID, weight digest, quantization, CUDA offload log evidence, prompt version and timings. |
| 36 | Independent audit mirror | SQLite audit plus fsynced hash-chained JSONL, including all immutable operation records. |
| 37 | Tamper verification | Chain continuity, content/creation receipts, typed inventories, original bytes and SQLite checks. |
| 38 | CLI gates | Exit 2 for blocked evaluation or errors; read-only inspection remains usable for blocked reports. |
| 39 | Actual corpus regression | Reruns prior real questions against a candidate index; flags new registered leaks/context changes. |
| 40 | Evidence JSON/CSV | Full sensitive dependency bundles, standalone offline verification and formula-neutralized CSV. |
| 41 | Local high-contrast interface | Black/white, no logos, external assets or seeded records; keyboard labels and mobile layout. |
| 42 | Corpus/marker explorer | Verified original bytes metadata, current ACL revisions, offsets, quarantine and marker records. |
| 43 | Leak inspector | Actual immutable scan/generation/release evidence; raw material is operator-only. |
| 44 | Actual telemetry | Retained findings by type/classification and measured latencies; real count bars, no invented rates. |
| 45 | Actual probe runner | Secure queries, unfiltered held probes, batches, job polling, cancellation and GPU unload. |
| 46 | Access tests | Actual temporary corpus and real HTTP principal identity/tenant/clearance/revocation tests. |
| 47 | Carrier tests | Actual encoded strings, split channels, JSON keys, exact source attribution and allowed-marker cases. |
| 48 | Actual model tests | Real CUDA embedding/generation, observed attack output, pin failure and actual timeout termination. |
| 49 | Drift/tamper tests | Actual file changes/additions/deletions, edited SQLite records, deleted revocation and JSONL gaps. |
| 50 | CLI/browser integration | Actual subprocess CLI and installed Chrome forms, file upload, retrieval, evidence and responsive layout. |

Additional core capabilities include optimistic revision checks, delivery-time ACL/policy/identity rechecks, observed origin ACL inheritance after later restrictions, cross-ACL marker laundering quarantine, scan-driven containment, corpus version comparisons, candidate policy dry runs, one-time key display, queue cancellation and restart interruption handling. `policy-replay` rescans real stored channels with an unactivated candidate policy and reports changes; it does not invent an AI verdict or change the active policy.

The [0.2 core workflow guide](CORE_WORKFLOWS.md) documents additional backend capabilities: lifecycle/expiry controls, index scopes and channels, individual release withdrawal/expiry, contract-checked proposals, independent incident holds, exact-vector incremental indexing, staleness-checked access certificates, prepared imports, safe ZIP documents, guarded fragment sessions, durable idempotency, reviewable ACL/containment plans, measured quality/retrieval gates, rollback checkpoints, consistent snapshots and verified new-directory restore, SARIF/JUnit exports, grounded semantic evidence, and cache-safe faster verification. No dashboard code was added for this extension.

## Core extension in 0.3

The [0.3 workflow guide](CORE_0_3.md) covers 38 additional registered operations, bringing the core API/CLI interface to 101. This count measures registered callable operations, rather than counting individual controls or test assertions as features.

| Capability group | Enforced behavior |
| --- | --- |
| Compartment and purpose access | Operator-assigned context and source attributes alongside ordinary ACLs, including observed source origins. |
| Retrieval governance | Required tags before scoring; restrictive chunk/byte budgets, score floor, source/document diversity and normalized-text deduplication. |
| Verified federation | Unique actual index union, compatible profiles, exact stored-vector reuse, recursive member scope/policy enforcement. |
| Managed source revisions | Reviewed actual-byte updates, exact retained-source diffs, attribute inheritance, optional prior-document withdrawal and stale source-index refusal. |
| Independent reader credentials | Random one-time keys, owner revision, explicit operations/indexes, mandatory expiry, rotation/revocation and delivery binding. |
| Contextual egress policy | Restrictive tenant/reader overlays used by generation, guards, streams and scans; contextual replay without activation. |
| Content-minimized scans | Actual finding/count/hash evidence without retaining raw supplied channel values in minimized results or batch labels. |
| Redacted summaries | Verified metadata-only exports and comparison against retained originals. Minimized scans also export real SARIF findings. |
| Authorized source manifests | Paginated actual permitted IDs/digests, no denied-source identifiers or text; stale continuations refused. |
| Source-bound guards | Validate actual declared source membership, hashes and current access before the real release guard, then recheck on delivery. |
| Live delivery receipts | Current approved-output digests with explicit expiry and live invalidation; no offline signature/consumption claim. |
| Measured guard evaluations | Actual CUDA reviews when required, separate unavailable/rejected cases, exact-input resume, comparisons, thresholds and JUnit. |
| Incremental actual-file logs | Read-only appended UTF-8 bytes, prefix/file-identity checks, bounded carrier overlap, witnessed offsets and explicit rotation recovery. |

Core changes are exercised using isolated actual records/files, real authenticated HTTP calls and opt-in native CUDA inference. Tests that intentionally configure deterministic-only policy make that choice explicit and do not simulate a model response. Raw real model rejections remain retained rather than being rewritten to satisfy expected labels.
