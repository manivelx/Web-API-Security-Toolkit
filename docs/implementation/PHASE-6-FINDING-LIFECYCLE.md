# Phase 6 — Finding Lifecycle and Reports

**Status:** Phase 6A finding identity/lifecycle model and Phase 6B append-only local persistence implemented and CI-validated on Linux, Windows, and macOS; CLI management and report generation remain in progress  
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

Planned commands:

- List findings by status.
- Show one finding and its evidence references.
- Mark a candidate validated or false-positive only with a separately captured evidence reference and explicit operator confirmation.
- Reject unsupported transitions and missing evidence.

## 6D — Reports

Planned outputs:

- Markdown report for human review.
- JSON report with stable finding IDs, status, confidence, remediation, and evidence references.
- SARIF only after the core schema and lifecycle are stable.

## Acceptance criteria

- Repeated observations of the same check/method/redacted target deduplicate.
- Different checks, methods, or targets remain distinct.
- New observations never downgrade validated or false-positive status.
- Automated checks can create candidates but cannot validate them.
- Every manual state transition requires a valid evidence reference.
- Redaction is applied before findings are persisted or displayed.
- Unit, race, vet, build, and cross-platform CI pass.
