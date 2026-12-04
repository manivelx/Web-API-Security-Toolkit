# Web & API Security Toolkit — Development Roadmap

**Priority:** Active development  
**Branch:** `development` (keep `main` unchanged until reviewed PR)  
**Status:** Phases 1–5 first slice are implemented and CI-validated on Linux, Windows, and macOS; Linux race tests and supported desktop cross-compilation pass. Phase 5 currently provides a bounded, read-only paired-identity comparison; broader active checks remain future work. Keep `main` unchanged.

## Project objective

Build an authorised assessment workflow whose strongest engineering property is **enforced scope and safe defaults**. The toolkit complements established scanners rather than attempting to replace their scanning engines.

## Phase 0 — Scope and threat model

- [x] Define scope-first architecture and package boundaries.
- [x] Define allowed schemes, exact hosts, ports, methods, excluded paths, request rate, total request budget, response size, and timeouts.
- [x] Define DNS/IP policy, special-use address protections, and lab allow-list principles.
- [x] Document authorisation, passive default, lab-only active testing, and state-changing request safeguards.
- [x] Define evidence redaction and finding validation lifecycle.
- [x] Publish threat model and Phase 1 implementation blueprint.
- [ ] Review implementation against the architecture during Phase 1 adversarial testing.

Architecture: [docs/architecture/PHASE-0-ARCHITECTURE.md](docs/architecture/PHASE-0-ARCHITECTURE.md)  
Platform policy: [docs/architecture/CROSS-PLATFORM.md](docs/architecture/CROSS-PLATFORM.md)

## Phase 1 — CLI and policy-enforcing HTTP client

### Phase 1A — CLI and scope foundation

- [x] Create Go module and `wasp` CLI skeleton.
- [x] Add a bounded GET/HEAD request smoke-test command through the policy client.
- [x] Add offline `scope validate` command.
- [x] Implement strict YAML decoding and initial schema validation.
- [x] Add a localhost-only example scope.
- [x] Add CI for formatting, vet, tests, race tests, and build.
- [x] Expand validation tests for URL canonicalisation and special address policy.

### Phase 1B — URL and scope policy

- [x] Canonicalise DNS names (ASCII/punycode form), IP literals, and ports.
- [x] Reject userinfo, malformed URLs, unsupported schemes, unexpected ports, and ambiguous IP forms.
- [x] Enforce exact hostname matching, allowed methods, and excluded paths.
- [x] Deny classified special-use IP ranges unless explicitly allow-listed; deny rules always win.

### Phase 1C — Policy HTTP client

- [x] Implement one central request path that enforces scope before sending.
- [x] Revalidate redirects at every hop.
- [x] Resolve and validate destination IPs and connect to the validated address to reduce DNS-rebinding risk.
- [x] Block link-local and cloud-metadata destinations by default; permit only narrow, explicit lab exceptions.
- [x] Enforce schemes, exact hosts, ports, methods, path exclusions, rate limits, request budgets, response caps, and timeouts.

### Phase 1D — Adversarial tests

- [x] Add unit tests for out-of-scope host/port, redirect escape, excluded path, disallowed method, mixed DNS answers, request budget, and response caps.
- [x] Add concurrency tests proving the request budget cannot be exceeded.
- [x] Add DNS answer-change and IPv4-mapped IPv6 policy tests.
- [x] Add rate-limit timing, assessment-deadline, and response-body cleanup tests.
- [x] Add IPv6 transport and proxy-environment adversarial tests.
- [x] Add an architecture test that rejects HTTP client/transport construction outside `internal/netx`.

**Critical gate:** no assessment request may bypass the policy client. Phase 1 is a transport/policy foundation, not a scanner.

Blueprint: [docs/implementation/PHASE-1-BLUEPRINT.md](docs/implementation/PHASE-1-BLUEPRINT.md)  
Evidence design: [docs/implementation/PHASE-2-EVIDENCE.md](docs/implementation/PHASE-2-EVIDENCE.md)

## Phase 2 — Evidence and redaction

- [x] Store response metadata only (method, redacted URL, status, redacted response headers, byte count, timestamp); never persist bodies or request headers.
- [x] Redact Authorization, Proxy-Authorization, Cookie, Set-Cookie, bearer credentials, API keys, sensitive query/path values, and common PII before persistence.
- [x] Add canary tests for credentials, query values, cookies, PII, and response-body exclusion.
- [x] Add content-derived SHA-256 evidence references, integrity verification, idempotent writes, and restrictive local file permissions.
- [x] Add `wasp evidence show` to retrieve and revalidate a record by reference.
- [x] Verify formatting, vet, unit tests, builds, Linux race tests, and desktop cross-compilation in CI across Linux, Windows, and macOS.

## Phase 3 — Passive web assessment

- [x] Security headers: CSP, nosniff, frame embedding, Referrer-Policy, Permissions-Policy, and HTTPS HSTS.
- [x] Cookie Secure, HttpOnly, and SameSite attributes on HTTPS responses.
- [x] Conservative CORS wildcard/null-origin candidates (not origin-reflection testing).
- [x] Server and X-Powered-By header-presence review candidates (values are not disclosed).
- [x] Generic verbose-error signature candidates in bounded text-like response bodies (in-memory only).
- [x] Capture negotiated TLS version, cipher suite, ALPN, session-resumption state, and privacy-conscious peer-certificate metadata in evidence.
- [x] Add evidence-linked passive checks for deprecated protocols, certificate verification metadata, validity windows, and certificates expiring within 30 days.
- [x] Findings include stable evidence-linked IDs, severity, confidence, and remediation guidance.
- [x] Complete full validation of the TLS additions on Linux, Windows, and macOS CI, including Linux race tests and supported desktop cross-compilation.

Design: [docs/implementation/PHASE-3-PASSIVE-CHECKS.md](docs/implementation/PHASE-3-PASSIVE-CHECKS.md)

## Phase 4 — OpenAPI inventory and passive API review

Design: [docs/implementation/PHASE-4-OPENAPI-INVENTORY.md](docs/implementation/PHASE-4-OPENAPI-INVENTORY.md)

- [x] Import local OpenAPI 3.0, 3.1, and 3.2 YAML/JSON specifications without network reference resolution.
- [x] Inventory paths, operations, parameters, shallow schema references, request bodies, responses, and effective security requirements.
- [x] Identify sensitive-looking and state-changing operations without effective security as low-confidence candidates.
- [x] Attach qualified OWASP API2/API5 and CWE-306/CWE-862 review references; preserve MITRE mapping guidance.
- [x] Complete cross-platform validation of initial OpenAPI import and security-declaration candidates.
- [x] Add bounded local JSON Pointer resolution for request/response schemas with cycle, depth, and node limits.
- [x] Resolve local component references for parameters, request bodies, and response objects with cycle and reference-chain limits.
- [x] Inventory sensitive-looking request/response property paths without retaining schema examples or values.
- [x] Add conservative API3/CWE review candidates for writable and exposed sensitive properties, respecting readOnly/writeOnly semantics.
- [x] Complete adversarial and cross-platform CI validation for schema analysis.

## Phase 5 — Opt-in active lab checks

Design: [docs/implementation/PHASE-5-ACTIVE-LAB-CHECKS.md](docs/implementation/PHASE-5-ACTIVE-LAB-CHECKS.md)

- [x] Implement credential-safe Bearer requests through `internal/netx`.
- [x] Add explicit active-mode and `--confirm-authorized-lab` gates.
- [x] Add paired-identity GET-only comparison for one operator-supplied object URL.
- [x] Keep body fingerprints ephemeral; never persist bodies, hashes, or credentials.
- [x] Emit low-confidence candidates only; ambiguous results remain inconclusive.
- [x] Add fail-closed, redaction, and cross-platform adversarial tests.
- [x] Keep state-changing checks out of the first Phase 5 slice.

## Phase 6 — Finding lifecycle and reports

Design: [docs/implementation/PHASE-6-FINDING-LIFECYCLE.md](docs/implementation/PHASE-6-FINDING-LIFECYCLE.md)

### 6A — Finding identity and lifecycle model

- [x] Stable deduplication keys based on check, method, and redacted target.
- [x] Candidate / validated / false-positive states.
- [x] Merge repeat observations without downgrading manual status.
- [x] Require independent evidence references for manual transitions.
- [x] Redact target and description metadata before creating findings.

### 6B — Persistence

- [x] Add append-only owner-only finding snapshots with bounded read/write validation.
- [x] Preserve status and evidence history across repeated observations without downgrading manual states.

### 6C — CLI lifecycle

- [x] List and show findings.
- [x] Add evidence-gated manual status transitions.

### 6D — Reports

- [x] Generate deterministic Markdown and JSON reports with metadata-only content and safe file creation.
- [ ] Optionally add SARIF output.
- [ ] Import ZAP/Nuclei findings as unverified until independently validated.
- [ ] Re-run minimal reproduction through the same policy-enforcing client.

## Phase 7 — Lab integration and release

Research/preparation: [Local Juice Shop BOLA demonstration](docs/labs/JUICE-SHOP-BOLA-REPRODUCTION.md)

- [x] Add a secure, fixed-target two-account Juice Shop BOLA runner with hidden token prompts and isolated evidence/report storage.
- [ ] Add reproducible local OWASP Juice Shop and crAPI lab setup.
- [ ] Execute the two-identity Juice Shop basket BOLA comparison against the operator's local instance.
- [ ] Add integration tests for expected findings and expected absences.
- [ ] Retest after remediation and record the expected denial.
- [ ] Publish a demo proving scope rejection, redaction, validation, and remediation reporting.
- [ ] Document false positives and limitations.

## Release gate

A first release requires a reproducible, redacted finding from a local vulnerable lab, a validation result, remediation guidance, and tests proving scope enforcement (including redirect and DNS/IP cases).

## Development rules

- Keep `main` unchanged; use reviewed pull requests from `development`.
- Do not claim a scanner, checks, or report generator exists until implemented and tested.
- All network traffic must use the policy client.
- No public-target active testing, destructive testing, or denial-of-service testing.
