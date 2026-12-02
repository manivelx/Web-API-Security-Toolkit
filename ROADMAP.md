# Web & API Security Toolkit — Development Roadmap

**Priority:** Active development  
**Branch:** `development` (keep `main` unchanged until reviewed PR)  
**Status:** Phase 0 baseline documented; Phase 1A CLI and scope validation implemented; policy HTTP client next.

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

## Phase 1 — CLI and policy-enforcing HTTP client

### Phase 1A — CLI and scope foundation

- [x] Create Go module and `wasp` CLI skeleton.
- [x] Add offline `scope validate` command.
- [x] Implement strict YAML decoding and initial schema validation.
- [x] Add a localhost-only example scope.
- [x] Add CI for formatting, vet, tests, race tests, and build.
- [ ] Expand validation tests for URL canonicalisation and special address policy.

### Phase 1B — URL and scope policy

- [ ] Canonicalise DNS names and ports.
- [ ] Reject userinfo, malformed URLs, unsupported schemes, unexpected ports, and ambiguous IP forms.
- [ ] Enforce exact hostname matching, allowed methods, and excluded paths.
- [ ] Deny special-use IP ranges unless a narrowly defined lab exception exists; deny rules always win.

### Phase 1C — Policy HTTP client

- [ ] Implement one central request path that enforces scope before sending.
- [ ] Revalidate redirects at every hop.
- [ ] Resolve and validate destination IPs and connect to the validated address to reduce DNS-rebinding risk.
- [ ] Block link-local and cloud-metadata destinations by default; permit only narrow, explicit lab exceptions.
- [ ] Enforce schemes, exact hosts, ports, methods, path exclusions, rate limits, request budgets, response caps, and timeouts.

### Phase 1D — Adversarial tests

- [ ] Test out-of-scope host/port, redirect escape, excluded path, and disallowed method.
- [ ] Test request budget, rate limiting, deadlines, and response caps.
- [ ] Test mixed DNS answers, DNS changes, IPv4-mapped IPv6, and special-use ranges.
- [ ] Verify no assessment module can bypass the policy client.

**Critical gate:** no assessment request may bypass the policy client. Phase 1 is a transport/policy foundation, not a scanner.

Blueprint: [docs/implementation/PHASE-1-BLUEPRINT.md](docs/implementation/PHASE-1-BLUEPRINT.md)

## Phase 2 — Evidence and redaction

- [ ] Store request/response metadata.
- [ ] Redact Authorization, Cookie, Set-Cookie, bearer tokens, API keys, sensitive query values, and common PII before persistence.
- [ ] Test that canary secrets do not survive in evidence or reports.
- [ ] Keep evidence references stable and reproducible.

## Phase 3 — Passive web assessment

- [ ] Security headers.
- [ ] Cookie security attributes.
- [ ] CORS configuration candidates.
- [ ] Server/version banners and verbose error pages.
- [ ] TLS protocol and certificate metadata.
- [ ] Findings must include evidence and confidence.

## Phase 4 — OpenAPI inventory and passive API review

- [ ] Import OpenAPI specifications.
- [ ] Inventory endpoints, methods, parameters, schemas, and declared security requirements.
- [ ] Identify potential sensitive operations and missing security declarations as candidates.
- [ ] Map candidate checks to OWASP API Security Top 10 (2023) and CWE where appropriate.

## Phase 5 — Opt-in active lab checks

- [ ] Add a visible active-check opt-in and warning.
- [ ] Start with bounded, non-destructive checks.
- [ ] Require separate confirmation for state-changing methods.
- [ ] Validate access-control candidates using separate lab identities.
- [ ] Keep active checks inside deliberately vulnerable local applications.

## Phase 6 — Finding lifecycle and reports

- [ ] Stable finding deduplication keys.
- [ ] Candidate / validated / false-positive states.
- [ ] Re-run minimal reproduction through the same policy-enforcing client.
- [ ] Generate Markdown and JSON reports.
- [ ] Optionally add SARIF output.
- [ ] Import ZAP/Nuclei findings as unverified until independently validated.

## Phase 7 — Lab integration and release

- [ ] Add local OWASP Juice Shop and crAPI lab setup.
- [ ] Add integration tests for expected findings and expected absences.
- [ ] Publish a demo proving scope rejection, redaction, validation, and remediation reporting.
- [ ] Document false positives and limitations.

## Release gate

A first release requires a reproducible, redacted finding from a local vulnerable lab, a validation result, remediation guidance, and tests proving scope enforcement (including redirect and DNS/IP cases).

## Development rules

- Keep `main` unchanged; use reviewed pull requests from `development`.
- Do not claim a scanner, checks, or report generator exists until implemented and tested.
- All network traffic must use the policy client.
- No public-target active testing, destructive testing, or denial-of-service testing.
