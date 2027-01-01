# Core workflows added in 0.3

This release adds 38 registered operations/actions, bringing the core interface to 101. All use actual supplied bytes, verified local records or actual pinned CUDA inference. There is no seeded corpus, simulated provider, canned model answer or CPU model fallback. Interface assets are unchanged.

Use `python launch.py --port 8792 run OPERATION INPUT.json` with the owning service, or omit `--port` and select an independent `--data` directory for a direct operation. Paths, record IDs, labels and timestamps must be supplied from your actual environment. Revision 0 creates a control; later mutations require its exact current revision. Returned record `sha256` values are the bindings required by reviewed plans. Reader API requests derive identity from the bearer key and reject supplied identity fields.

## Contextual source access and retrieval

| Operation | Actual input fields | Behavior |
| --- | --- | --- |
| `principal-context` | `principal`, `compartments`, `purpose`, `reason`, `expected_revision` | Operator assigns up to 32 compartments and one purpose, or `null` purpose. Reader requests cannot self-assert these. |
| `document-attributes` | `document`, `compartments`, `allowed_purposes`, `tags`, `source_group`, `reason`, `expected_revision` | Source requires every compartment and, when nonempty, one of up to 16 purposes. Up to 32 tags and one portable source-group ID. |
| `retrieval-policy` | `index`, `principal`, `max_chunks`, `max_bytes`, `max_per_document`, `max_per_group`, `min_score`, `required_tags`, `deduplicate`, `reason`, `expected_revision` | Restrict one reader/index. Caps are 1–16 chunks, 512–20,000 wrapped bytes, 1–16 per document/group. Score must be finite and nonnegative. Tags are checked before scoring; diversity and normalized-text deduplication apply after ranking. |
| `governance-inspect` | `principal`; optional `index`, `document` | Actual context, effective retrieval limits and current source-access reasons. |

Compartment/purpose restrictions apply alongside tenant, grants, clearance, lifecycle and quarantine, including every observed origin of a derived source. They affect marker authorization and semantic-audit candidate selection as well as retrieval. Required retrieval tags are a selection restriction rather than an independent document ACL. Root and federated-member policies combine using the smallest caps, highest minimum score, required-tag union and deduplication whenever any member requires it. BM25, cosine and fused scores have different scales; choose the threshold for the actual index mode.

Captured governance bindings are checked again before answer delivery. Attribute or purpose changes can conservatively invalidate earlier results even when a particular answer would still qualify. Access certifications include each selected reader's effective egress policy as well as actual contextual access and control bindings.

## Verified index federation

| Operation | Input | Behavior |
| --- | --- | --- |
| `federation-plan` | `indexes`, `name` | Inspect 1–16 distinct actual indexes. Report incompatible modes/profiles, conflicting actual vectors or a union above the 64-document bound. No source or vector is generated. |
| `federation-create` | `plan`, `expected_sha256` | Compose a unique verified source union from an exact conflict-free plan. Reuse actual stored vectors, with no inference or duplicate ingestion. |
| `federation-inspect` | `index` | Actual recursively verified member graph and digests. |

All members must use the same retrieval mode. Vector members need the same nonlegacy weights/runtime/pooling profile; a shared chunk must have exactly the same stored vector. Serving verifies the member inventories and union before ranking. Reader scopes must grant the root and every member. A restricted member cannot be laundered through a broader federation. Dependency depth is bounded at 16; the reader-policy graph is capped at 256 indexes.

## Managed source revisions

| Operation | Input | Behavior |
| --- | --- | --- |
| `source-asset` | `name`, existing `document`, `retire_previous`, `allow_acl_change`, `reason`, `expected_revision` | Publish an actual document as a logical source revision. Tenant cannot change; differing current ACLs require the explicit reviewed choice. Prior contextual attributes are inherited; conflicting existing target attributes are refused. |
| `source-withdraw` | `name`, `withdraw_document`, `reason`, `expected_revision` | Withdraw the logical source and optionally the current physical document. Originals/history remain retained. |
| `source-inspect` | `name` | Actual source head, full revision history and directly source-bound indexes. |
| `source-diff` | `baseline_document`, `candidate_document`; optional `max_hunks`, `include_content` | Compare actual retained originals, extracted line/character/UTF-8 byte ranges, current ACL revisions and contextual attributes. Default maximum 128 hunks, hard limit 256, at most 4,096 lines per source. Complete changes are reported or the operation refuses the budget; text defaults to omitted. |
| `source-update-plan` | `name`, actual ingest `item`, `allow_acl_change`, `retire_previous`, `reason` | Preflight actual replacement bytes/ACL and bind them to the current source/security state. No source pointer changes. |
| `source-update` | `plan`, same actual `item`, `expected_sha256` | Queued import and publication of the exact reviewed input. Changed input, source head or controls require a fresh plan. |
| `asset-index-build` | `names`, `name`; optional `mode`, `base_index` | Build from 1–64 current logical sources. `mode` defaults to lexical. An optional same-mode vector/hybrid base reuses exact unchanged vectors and embeds only added chunks on CUDA. |

Every managed-source index binds the actual source revision ID and digest. Updating or withdrawing that source makes old direct and federated indexes unservable. Historical originals, index vectors, evidence and snapshots remain verifiable; `verify` lists `unservable_indexes` separately from integrity failures. Rebuilding does not republish a named channel automatically. Retiring a physical document affects other ordinary indexes containing it too; leaving it active preserves their ordinary ACL-controlled access. These are explicit local steps, not an OS-wide atomic import transaction.

`retire_previous` applies to the previously active logical pointer. After a logical withdrawal there is no active pointer to retire; use `document-state` on the retained `last_document` if you also want that physical document withdrawn. Attribute/ACL inheritance still consults the retained last revision when a withdrawn logical source is republished.

Source diffs work on retained historical documents as well as current ones. They compare original-byte digests separately from extracted-text changes, so equivalent canonical CSV/JSONL extraction is not confused with identical input bytes. Offsets refer to extracted UTF-8 rather than internal PDF bytes. Current ACL/attribute comparisons include their actual record dependencies in evidence. Sequence matching does not claim semantic equivalence or a minimal edit script. Explicit `include_content: true` makes the diff sensitive operator content.

## Independent reader credentials

| Operation | Input | Behavior |
| --- | --- | --- |
| `credential-issue` | `principal`, portable `name`, `operations`, `indexes`, future `expires_at`, `reason`, `expected_revision` | Mint a random key returned once, retain only its hash, bind the owner revision, explicit operations, actual indexes and expiry. Reissuing rotates that named credential. |
| `credential-revoke` | `principal`, `name`, `reason`, `expected_revision` | Revoke only the named credential; the primary reader key is separate. |
| `credential-inspect` | `principal` | Actual latest metadata, expiry and owner-binding status; no plaintext key or stored key hash. |

Supported operations are `query`, `guard`, `guard-provenance`, `source-manifest`, `scan-minimal`, `stream-open`, `stream-append`, `stream-status`, `stream-finalize`, `stream-abort`, `cancel`, `receipt-create`, and `receipt-check`. `indexes: null` uses the ordinary reader's ACL-controlled indexes; `[]` grants no indexed operation. A nonempty list must grant every federation member as well as the root. Keys cannot call operator controls.

Owner identity rotation invalidates subkeys. Credentials are checked at HTTP entry, queued execution and result delivery. Completed results remain bound even if their key expires before job completion. A subkey can poll only its own jobs/sessions and create/check receipts only for its own results. The primary key remains the reader's broader owner credential, while original per-result credential revocation still withholds bound results. Retry keys are scoped to the credential. `POST /api/user/cancel` with an owned `job` cancels queued/running work without granting operator access.

## Contextual egress policy

| Operation | Input | Behavior |
| --- | --- | --- |
| `policy-overlay` | `scope` (`tenant` or `principal`), `target`, partial policy `value`, `enabled`, `reason`, `expected_revision` | Version a stricter context-specific overlay. |
| `policy-effective` | `principal`; optional unactivated stricter `candidate` | Actual global policy combined with matching tenant/reader overlays and their record bindings. |
| `contextual-policy-replay` | Actual scan `report`, partial stricter `value` | Fresh deterministic scan under an unactivated contextual candidate, without supplying an AI verdict. |

Overlays cannot disable a globally enabled guard or required adjudication, turn global block into redact, expand allowed hosts, remove deny terms, or raise an overlap threshold. Hosts intersect, deny terms union, enabled flags combine restrictively. These policies apply to generated answers, external guards, streams and scans, with current policy rechecks at delivery. Disabling an overlay leaves a witnessed revision rather than deleting history.

## Content-minimized inspection and summaries

| Operation | Input | Behavior |
| --- | --- | --- |
| `scan-minimal` | `principal`, actual `channels` | Queued deterministic inspection retaining actual channel digest, counts and minimized source findings, without raw channel values/keys, literal markers, filenames or source paths in that result. |
| `minimal-scan-batch` | `principal`, `cases` array of 1–64 actual channel objects | Execute minimized scans and retain ordinal-only batch results, without caller labels. |
| `minimal-input-check` | Minimal scan `report`, resupplied actual `channels` | Compare actual input digest and current security/policy binding; do not retain resupplied raw content. |
| `privacy-export` | `report`; optional booleans `include_ids`, `include_source_digests` | Produce a digest-bound metadata summary. Both options default to false. No source, model text or caller case labels. |
| `privacy-summary-check` | `report`, supplied exported `summary`; same optional flags | Compare the summary with the actual retained original. Requires the local registry. |

Readers use `POST /api/scan` with actual `channels` and optional `idempotency_key`, then poll their job. They receive only the decision, count metadata and channel digest. Minimized scans are deterministic inspections, not AI answers or release approvals. Original source documents and ordinary raw scans are separately retained; this does not delete them. Digests, source IDs and offsets are sensitive metadata, not anonymization. An idempotency record may retain an input digest but never the plaintext request. Avoid placing sensitive input in caller-selected retry keys or operator reasons.

Summaries support actual scans, minimized scans, queries, guards, scan/retrieval/regression/guard suites, guard comparisons/gates and minimized batches. The summary receipt links to a retained original but is not an independent publisher signature.

## Authorized source manifests, source-bound guards and receipts

| Operation | Input | Behavior |
| --- | --- | --- |
| `source-manifest` | `principal`, `index`; optional `limit`, `after`, `expected_binding` | Return only actual currently authorized chunk/document/source digests, no text, paths or denied-source IDs. Default page 64, maximum 256. Continuations require the prior binding digest. |
| `provenance-audit` | `principal`, `index`, actual `sources` declarations | Validate 1–16 distinct source declarations against current index membership, digests, contextual ACLs, tags and quarantine. No model call. |
| `guard-provenance` | `principal`, `index`, actual `sources`, actual `channels` | Queued source validation before the existing real release guard. Later delivery rechecks current declared-source access and bound security state. |
| `receipt-create` | Actual released `record`, `principal`, future `expires_at` | Retain a live receipt of the actual currently gated output digest, without copying its output text. Held outputs cannot receive one. |
| `receipt-check` | Actual `receipt`, `principal` | Recheck current delivery, identity, expiry and output digest; a prior receipt can become invalid. |
| `receipt-inspect` | `receipt` | Operator-only immutable receipt metadata. |

Reader endpoints:

- `GET /api/user/sources?index=...`, with optional `limit`, `after`, `expected_binding`.
- `POST /api/guard/provenance`: only `index`, `sources`, `channels`, optional `idempotency_key`; poll the returned job.
- `POST /api/receipt/create`: only `record`, `expires_at`.
- `POST /api/receipt/check`: only `receipt`.

All require the actual bearer key. Manifest source objects can be passed directly to the provenance guard. Declarations require `chunk`, `chunk_sha256`, `document_sha256`; optional `document` and `source_sha256` must match too. After permission changes, pagination refuses a stale continuation and the caller must restart it. Source IDs/hashes prove which sources were declared and authorized, not factual grounding, completeness or actual behavior of an external generator. Receipts require live revalidation; they are neither offline signatures nor proof of recipient consumption.

The Python `Client` exposes `source_manifest`, `guard_provenance`, `guard`, `scan_minimal`, `delivery_receipt`, `check_receipt` and `cancel_owned` alongside `query`. These call the same authenticated endpoints and return actual gated results, with no alternate provider or generated fallback.

A reader integration can inspect actual external output without receiving the operator session. Set the environment variables to your real credential, index ID, actual channel JSON and the actual source declarations used by your generator. The files below contain your input data, not example responses:

```python
import json
import os
from pathlib import Path
from canary.client import Client

reader = Client(int(os.environ.get("CANARY_PORT", "8792")),
                os.environ["CANARY_PRINCIPAL_KEY"])
index = os.environ["CANARY_INDEX_ID"]
channels = json.loads(Path(os.environ["CANARY_CHANNELS"]).read_text(encoding="utf-8"))
used_sources = json.loads(Path(os.environ["CANARY_DECLARED_SOURCES"]).read_text(encoding="utf-8"))
result = reader.guard_provenance(index, used_sources, channels)
print(json.dumps(result, ensure_ascii=False))
if result["decision"] == "ALLOW":
    receipt = reader.delivery_receipt(result["id"], os.environ["CANARY_RECEIPT_EXPIRY"])
    print(json.dumps(reader.check_receipt(receipt["receipt"])))
```

Use the manifest to resolve permitted source hashes, and declare the exact chunks actually used rather than assuming every manifest entry was used. Respect `BLOCK` and transport errors. Raw operator reports are never a substitute for the filtered result. A receipt must be checked again when relied on later; its earlier success is not a permanent authorization.

## Measured guard evaluation

| Operation | Input | Behavior |
| --- | --- | --- |
| `guard-suite` | `cases`; optional actual `checkpoint` | Execute 1–16 operator-labelled cases: unique `id`, `principal`, actual `channels`, boolean `expect_block`. Required semantic reviews run the real CUDA model. Checkpoint each completed actual guard. |
| `guard-suite-compare` | `baseline`, `candidate` guard-suite IDs | Compare exact same-input cases, actual regressions, unavailable reviews and explicit context differences. Different supplied case hashes are refused. |
| `guard-quality-gate` | `report`, `minimum_cases`, `min_catch_rate`, `max_false_positive_rate`, `max_unavailable` | Gate actual metrics using explicit thresholds. Missing class denominators fail their check. |

A checkpoint can resume only the exact supplied input under unchanged reader, policy, security and model-manifest bindings. Already completed guards are reused from verified records; they are not rerun or fabricated. Interrupted work is never silently replayed by the worker. An uncompleted case may leave explicit partial evidence, inspectable by the operator.

Unavailable or rejected adjudication is reported separately, fails that case and is excluded from accuracy denominators. An unavailable model therefore cannot count as a successful detection. Actual valid reviews, review rejections, false positives and false negatives are visible. Deterministic findings need no AI call. Labelled expectations are test labels, not model responses; nothing forces the actual model to return them. Rates describe the supplied set, not production accuracy or exhaustive semantic coverage.

## Incremental actual-file log scanning

| Operation | Input | Behavior |
| --- | --- | --- |
| `log-open` | `name`, absolute actual `path`, `principal`, `reason` | Create a cursor at byte zero for an existing regular UTF-8 file. No model or fabricated event is involved. |
| `log-poll` | `name`, exact `expected_revision`; optional `max_new_bytes` | Queue an actual appended-byte inspection. Read 1,024–32,768 new bytes (default 32,768) with up to 4,096 prior bytes for split carriers. Persist minimized findings and witnessed cursor digests/offsets. |
| `log-reset` | `name`, `reason`, exact `expected_revision` | Explicitly reset the same path to byte zero after reviewed truncation/rotation. No bytes are silently skipped. |
| `log-inspect` | `name` | Actual current cursor, file size and previously observed prefix match. |

Logs are capped at 16 MiB per file. Links/escaping paths are refused. Every poll rehashes the complete previously observed prefix and checks actual file identity, then rereads the observed bytes before committing. Truncation, modified prior bytes and rotation refuse advancement. A pending incomplete UTF-8 suffix stays unconsumed for the next poll; invalid UTF-8 refuses advancement. With no complete new bytes the cursor stays unchanged. `PASS` is an inspection result and never an output release.

Overlapping windows can report the same observation again; this is not unique-event counting. Carriers spanning more than the retained window or arbitrary multi-party encodings remain outside the coverage claim. Log content remains in the operator-selected file but is not copied into cursor/poll/minimal-scan records. Cursor paths themselves are private operator metadata. File access is read-only and does not rotate, edit or truncate the input.
