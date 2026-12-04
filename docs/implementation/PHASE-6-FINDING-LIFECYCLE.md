# Phase 6 — Finding Lifecycle and Reports

**Status:** Phase 6A–6D implemented and CI-validated on Linux, Windows, and macOS  
**Branch:** `development`

## Goal

Give passive and active checks a common, evidence-linked finding lifecycle. A machine-generated result begins as a candidate. It must never become validated solely because an automated comparison returned a particular status or response.

## 6A — Finding identity and lifecycle model

Implemented in `internal/findings`:

- Stable deduplication key derived from check ID, HTTP method, and redacted target URL. Evidence IDs and timestamps are excluded.
- Stable short finding ID derived from the deduplication key.
- Candidate, validated, and false-positive states.
- Candidate merge unions evidence references and updates first/last-seen timestamps without downgrading an existing manual status.
- State transitions are allowed only from candidate and require an independent evidence reference.
- Validation metadata records the terminal status, evidence reference, and timestamp.
- Targets and descriptions pass through the existing evidence redaction helpers.
- Only GET and HEAD finding targets are accepted in this initial model.

The model deliberately does not accept an automated confidence score or HTTP response as proof of validation.

## 6B — Persistence

Implemented in `internal/findings/store.go`:

- Append-only, revisioned JSON snapshots; existing records are never overwritten.
- Owner-only directory and file permissions where the platform exposes POSIX permission bits.
- Bounded reads, strict JSON decoding, revision/filename consistency, and full model validation at the persistence boundary.
- Deterministic listing and latest-revision retrieval.
- Automated observations merge evidence references and never downgrade manually assigned validated/false-positive states.
- No request/response bodies, tokens, cookies, or raw identity labels are part of the finding schema.

Concurrency note: snapshots are collision-safe across concurrent writers, but `Observe` is a read/merge/write sequence rather than a cross-process transaction. The CLI integration must serialize lifecycle mutations or add a transactional lock before parallel writers are supported.

## 6C — CLI lifecycle

Implemented commands:

- `wasp findings list [--status candidate|validated|false_positive]` lists the latest snapshot for each finding.
- `wasp findings show <finding-id>` displays one validated finding record and its evidence references.
- `wasp findings transition --id <finding-id> --status validated|false_positive --evidence-ref <sha256> --confirm-manual-review` records a manual status transition.
- Transition commands verify that the supplied evidence reference exists and passes evidence-store integrity validation.
- Unsupported transitions, missing confirmation, and unknown evidence references are rejected.
- A matching active comparison automatically persists one candidate linked to both response-metadata evidence records.

The transition command does not assert that evidence is substantively sufficient; the operator is responsible for reviewing the evidence before confirming.

## 6D — Reports

Implemented in `internal/findings/report.go` and exposed through:

- `wasp findings report --format markdown [--out report.md]` creates a human-readable report.
- `wasp findings report --format json [--out report.json]` emits schema-versioned JSON with stable IDs, status, severity, confidence, descriptions, target, remediation guidance, timestamps, and evidence references.
- Reports are deterministically ordered, contain metadata only, and never include response bodies or credentials.
- Output files use exclusive creation and owner-only permissions where supported; existing files are never overwritten.
- Markdown text is normalized to one line and escaped so finding content cannot inject report headings or list items.
- Candidate status is explicitly distinguished from validated findings. A report does not promote or validate a finding.
- SARIF remains deferred until the core schema and lifecycle are stable.

## Acceptance criteria

- [x] Repeated observations of the same check/method/redacted target deduplicate.
- [x] Different checks, methods, or targets remain distinct.
- [x] New observations never downgrade validated or false-positive status.
- [x] Automated checks can create candidates but cannot validate them.
- [x] Every manual state transition requires a valid evidence reference.
- [x] Redaction is applied before findings are persisted or displayed.
- [x] Unit, race, vet, build, and cross-platform CI pass.
