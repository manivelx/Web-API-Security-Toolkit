# Phase 3 — Passive Web Assessment

**Status:** Initial passive response-header and cookie checks implemented; Latest expanded checks pass on Linux and Windows; Linux race tests and desktop cross-compilation are green, while the macOS job is queued.

## Implemented checks

The scoped `request` command runs these checks only when `mode.passive: true`:

- Content-Security-Policy missing or report-only.
- X-Content-Type-Options missing or not `nosniff`.
- Missing CSP `frame-ancestors` and X-Frame-Options protections.
- Missing or unsafe Referrer-Policy.
- Missing Permissions-Policy (informational).
- HSTS missing or shorter than six months on HTTPS responses only.
- Cookie Secure, HttpOnly, and SameSite attributes on HTTPS responses.
- Conservative CORS candidates for wildcard and null origins.
- Generic verbose-error signatures in the first 1 MiB of text-like response bodies, inspected in memory only.
- Presence of Server and X-Powered-By headers as information-disclosure review candidates.

## Finding contract

Every candidate contains a stable ID derived from its check ID and evidence reference, a severity, confidence, remediation-oriented description, and the evidence reference. Findings do not include raw header values, cookie names, cookie values, or response bodies.

These are passive hardening candidates, not confirmed vulnerabilities. Header absence may be intentional or inappropriate for a particular endpoint. Review application context before treating a candidate as a defect.

## Safety boundary

- Checks inspect only the response already obtained through the scope-enforcing HTTP client.
- The check engine sends no network traffic.
- Text-like response bodies are scanned in memory for generic error signatures, with a 1 MiB scan cap; matched content is never returned or persisted.
- No active probes, CORS tests, TLS handshakes beyond the existing request, or error-page crawling are performed.
- Findings are emitted only when a persisted evidence reference is available.

## Not yet implemented

CORS origin-reflection testing, deeper framework-specific error-page analysis, TLS protocol/certificate metadata, and report export remain future work.
