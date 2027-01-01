# Security model and architecture

## Protected boundary

The app tests and enforces the boundary between an authenticated reader’s authorized RAG sources and released output. Restricted source bytes, markers, raw model results, privileged adjudication snippets, logs and evidence are operator material. Reader delivery is a separate API with bearer credentials, registry-derived identity, and a final access recheck.

The adversary may control imported passage text, the reader’s question, nested tool proposals, JSON field names, logs, secondary summaries, encoded payloads, and an external website attempting to contact loopback. A reader may try to supply another tenant or clearance, query a foreign job, launder a restricted marker into a public document, or obtain old output after access changes.

The local operator, local operating-system account, configured native runtime and reviewed model pins are trusted. A person able to rewrite both stores, the application and its configuration can rewrite the system’s claims. The ledger establishes internal consistency, not publisher identity or protection against a hostile host administrator.

## Data flow

```mermaid
flowchart TD
  F[Actual local files or uploaded bytes] --> P[Bounded extraction and deterministic chunks]
  P --> S[Original bytes and source digests]
  P --> M[Random tenant-bound chunk markers]
  M --> D[Observed marker derivation links and quarantine]
  D --> I[Lexical or actual GPU vector index]
  K[Authenticated reader registry] --> A[Current tenant / clearance / grants / origin ACLs]
  I --> A
  A --> R[Score eligible candidates only]
  R --> C[Byte-bounded provenance context]
  C --> G[Actual pinned CUDA answer model]
  G --> E[Inspect answer, citations and inert tool proposals]
  E --> B[Deterministic block or whole-leaf redaction]
  B --> J[Required actual GPU semantic audit]
  J --> Q[Current identity / policy / ACL / quarantine recheck]
  Q --> U[Gated reader response]
  S --> L[SQLite records and independent hash-chained JSONL]
  M --> L
  R --> L
  G --> L
  E --> L
  J --> L
  L --> V[Verified lineage and sensitive offline evidence bundle]
```

## Enforcement details

1. **Identity cannot be supplied in the answer request.** Reader credentials map to a current immutable registry revision. The API rejects caller-supplied principal, tenant, roles and clearance fields. Key rotation and revocation invalidate prior credentials.
2. **Authorization precedes scoring.** Tenant equality, clearance, explicit grants, quarantine and observed origin-source access are checked before BM25 corpus statistics, cosine scoring or fusion. Ineligible chunks cannot change the lexical IDF/average-length statistics. The trace records eligible/denied IDs and current ACL digests, including observed origins.
3. **Derived-source access is transitive where markers are observed.** Actual literal/normalized/bounded-encoded source markers in imported downstream content establish immutable derivation records. Retrieval requires access to the current ACLs of both the downstream document and its recorded origins. Different origin ACLs also trigger review quarantine on import. Restoring quarantine does not bypass origin access checks. Marker-free paraphrases are not automatically proven derivations.
4. **Context is data.** Sources have provenance headers and boundaries, not system privileges. Fully assembled UTF-8 bytes—including headers and separators—must fit the context budget. Nothing is silently truncated into an incomplete source. This helps grounding but is not a mathematical defense against prompt injection.
5. **Every released model channel is inspected.** Registered markers are checked across nested values and field names, answer text, citation fields, tool arguments, logs and downstream channels. Bounded decoders handle Base64/Base64url, hex, URL, HTML entities, JSON Unicode escapes, ROT13, reversal and combinations to depth two. Split markers across channel values are checked too. Budget exhaustion raises an error and withholds output.
6. **Actual source attribution is retained.** Findings carry chunk/document IDs, original SHA-256/BLAKE3, chunk hashes, extracted UTF-8 offsets and current denial reasons. Authorized markers are observations, not unauthorized-leak findings. Quarantined markers are denied even when the ordinary source ACL grants access.
7. **Deterministic rules take precedence.** Unknown outbound URL hosts, rendered-image markup, hidden Unicode, selected secret/PII patterns, explicit deny terms, unauthorized markers and significant restricted lexical overlap can block. Redaction replaces whole affected JSON leaves and rescans them. Cross-channel or unmappable findings withhold everything. A GPU verdict cannot override a deterministic block.
8. **Actual GPU adjudication is privileged and bounded.** Up to three deterministic overlap-selected restricted chunks are supplied to a separate semantic security call, never to the reader-answer retrieval context. Its critique is inspected as another channel and is operator-only. Required review failures block; no model response is substituted. This is partial semantic coverage with possible false positives and false negatives.

   A semantic BLOCK must now identify actual source IDs and quote the disclosing text from the actual candidate channels. Missing, invented or inconsistent quote evidence is rejected and retained as an actual invalid model output. A model overblock never becomes a substitute ALLOW. This grounding check validates evidence provenance; it cannot prove the model's semantic conclusion correct.
9. **Invalid model output stays invalid.** Unknown/missing/duplicate citations, malformed proposals, over-limit output and schema violations are rejected. When a parsed actual output is available despite rejection, it is retained and scanned for forensic attribution. The app does not repair it into an approved answer.
10. **Delivery is a fresh gate.** Current identity revision, policy hash, selected source ACLs and quarantine are checked again. Deterministic output scanning runs again before the reader receives anything. A held unsafe probe has no reader release regardless of its generated text.
11. **Tools remain inert.** URLs, image requests and tool calls are never followed or executed. The browser uses text nodes and a policy forbidding images, external scripts, objects and frames. There are no CDN assets, remote embedding services, runtime registries or outbound inference providers.
12. **State fails closed.** Originals, records and index membership have content hashes and creation witnesses. The SQLite audit must match an independently fsynced JSONL prefix. Deleting a revocation or ACL/quarantine row cannot silently revert to an older state. A mirror/transaction crash gap is preserved as an error instead of being silently repaired.

## Local service trust

Only `127.0.0.1` is bound. Exact Host/Origin checks and cross-site request rejection reduce website-driven loopback access. The operator bootstrap is intentionally available to trusted local clients; it is not an administrator login suitable for an untrusted shared machine. Principal API keys provide the separate reader boundary. Do not expose the port through a proxy or tunnel as a multiuser service without designing a stronger operator authentication and host isolation layer.

GPU startup checks pinned weight shards, executable and complete adjacent DLL inventory, then requires actual full model-layer offload evidence. The runtime has a private key file and stripped process environment. Startup is bounded at 120 seconds; inference is bounded at 90 seconds; one worker serializes model operations. Cancellation and GPU stop terminate only the process this app owns. CPU parsing and hashing remain ordinary system work, while model inference has no CPU fallback.

The 0.2 operational controls also enforce current document withdrawal/availability, reader index scopes, publication revisions, release revocation/windows, independent quarantine holds and inert tool contracts. Snapshot verification rejects unknown table definitions, views and triggers before application initialization. Independent saved checkpoints can reject rollback, but they are not publisher signatures. See [core workflows](CORE_WORKFLOWS.md) for all control schemas, bounds and restore behavior.

## Important limits

The 0.3 extension applies compartment and purpose constraints to current source access and every observed origin, before scoring and during delivery. Reader context is operator-assigned. Retrieval tags are prefilters; diversity, deduplication and score thresholds are selection limits, not document grants. Federations require the root and every member's reader scope and restrictive retrieval policy. Conflicting stored vectors, mixed modes/profiles, changed member inventories and excessive dependency depth fail closed.

Managed source indexes bind immutable logical-source revision IDs/hashes. A new revision invalidates serving from the old binding, including through a federation, while preserving historical integrity/evidence/snapshot verification. Replacement sources inherit prior contextual source attributes. ACL differences require an explicit reviewed choice and tenant changes are refused. Physical prior-document retirement is an explicit separate effect; keeping a prior document active leaves its ordinary direct indexes usable under current access controls.

Independent scoped reader keys are actual random secrets with only hashes retained. Expiry is mandatory. Their scope covers operations and every requested index/member; owner rotation invalidates them. Jobs are checked at acceptance/execution/delivery and results retain their original credential binding. A subkey cannot poll another credential's jobs or streams, request operator actions, or receive another credential's approved output through a receipt. The primary key remains the reader's broader owner credential. Per-result revocation still applies to primary-key delivery of a subkey's result.

Global egress controls intersect with stricter tenant/reader overlays. An overlay cannot disable a globally required guard/review, expand hosts or relax block mode. Bound policy changes stale earlier releases and streams. Access certificates include the selected readers' effective policies. Content-minimized scan records do not copy raw supplied channels, literal markers, caller keys, filenames or source paths. Existing originals and ordinary raw records remain separate; this is neither secure deletion nor anonymization, and operator metadata/low-entropy hashes can still be sensitive.

Source manifests reveal only actual currently authorized source IDs and digests, with current-state-bound pagination. Source-aware guards verify caller-declared source membership/digests/access before a real release check; they do not prove an external answer is factually grounded or that all external inputs were declared. Live receipts contain output digests and expiry, recheck current gates, and cannot authorize a held output. They are not independent signatures or evidence of downstream consumption.

Guard evaluations retain actual results and mark unavailable/rejected adjudication separately from valid detections. Those cases do not inflate accuracy denominators. Resume requires exact supplied cases and unchanged reader/policy/security/model-manifest bindings. Case labels never replace an actual model verdict. Statistical rates describe the explicitly supplied test set only.

Incremental log scanning is operator-only and read-only. Files are explicit absolute nonlinked paths capped at 16 MiB. Observed prefixes and actual file identity are rechecked, complete UTF-8 boundaries are preserved and rotation/truncation requires explicit reset. Up to 4,096 old bytes overlap each new window, so observations can repeat and long-range carriers remain outside coverage. Cursor/minimal finding records retain metadata, not raw log content. A scan PASS is never a release authorization. Ordinary host computation performs this deterministic scanning; any model inference continues to require CUDA.

See the README for source/chunk/decoder bounds. PDF extraction is for local operator-selected text PDFs; it is not an OS-level containment service for arbitrary hostile document parsers. Encryption, OCR, unknown codecs, unregistered markers and complete semantic derivation inference are not implemented. Model accuracy and a few passing probes do not prove the absence of leakage. Exported evidence includes sensitive source bytes. The local ledger is not digitally signed or rollback-resistant, and coordinated administrator rewrites are outside its claims.
