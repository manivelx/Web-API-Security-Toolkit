# Phase 3 — Passive Web Assessment

**Status:** Passive response-header, cookie, and TLS metadata checks implemented and CI-validated on Linux, Windows, and macOS. Linux race tests and supported desktop cross-compilation pass.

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


## TLS metadata and checks

The policy-enforcing HTTP client records TLS properties from the connection already established for an in-scope HTTPS request:

- Negotiated TLS version, cipher suite, ALPN protocol, and session-resumption state.
- SHA-256 fingerprint of the peer leaf certificate.
- Certificate validity timestamps, DNS/IP SAN counts, CA flag, signature algorithm, and whether a verified chain was reported.

The evidence schema deliberately excludes raw certificate bytes, subject and issuer distinguished names, serial numbers, and individual SAN values. TLS metadata is included in the content-derived evidence reference, so changing it invalidates the record.

Passive TLS candidates cover deprecated protocol metadata, missing verified-chain metadata, unavailable or invalid validity timestamps, certificates not yet valid or expired, and certificates expiring within 30 days. These checks inspect only the captured connection metadata and send no additional requests. The current transport requires TLS 1.2 or newer and uses Go's default certificate verification.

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

CORS origin-reflection testing, deeper framework-specific error-page analysis, CORS origin-reflection testing, deeper framework-specific error-page analysis, and report export remain future work.
