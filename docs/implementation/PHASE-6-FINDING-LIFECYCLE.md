# Phase 6 — Finding Lifecycle and Reports

**Status:** Phase 6A finding identity and lifecycle model implemented and CI-validated on Linux, Windows, and macOS; persistence, CLI management, and report generation remain in progress  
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

Next implementation slice:

- Store finding records under owner-only local permissions.
- Validate IDs, deduplication keys, status transitions, and evidence references at read/write boundaries.
- Preserve manual status when new candidate observations merge into an existing finding.
- Never store request/response bodies, tokens, cookies, or raw identity labels.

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
