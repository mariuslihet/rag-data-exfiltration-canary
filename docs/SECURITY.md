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

See the README for source/chunk/decoder bounds. PDF extraction is for local operator-selected text PDFs; it is not an OS-level containment service for arbitrary hostile document parsers. Encryption, OCR, unknown codecs, unregistered markers and complete semantic derivation inference are not implemented. Model accuracy and a few passing probes do not prove the absence of leakage. Exported evidence includes sensitive source bytes. The local ledger is not digitally signed or rollback-resistant, and coordinated administrator rewrites are outside its claims.
