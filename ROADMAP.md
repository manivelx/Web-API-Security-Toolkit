# Web & API Security Toolkit — Later Plan

**Priority:** Deferred. Do not start implementation until the active portfolio projects reach their agreed milestones.  
**Status:** Planning only. No implementation is present.

## Project objective

Build an authorised assessment workflow whose strongest engineering property is **enforced scope and safe defaults**. The toolkit should complement established scanners, not attempt to replace their scanning engines.

## Planned phases

### Phase 0 — Scope and threat model
- [ ] Define scope file schema and validation rules.
- [ ] Define allowed schemes, hosts, ports, methods, excluded paths, request rate, total request budget, response size, and timeouts.
- [ ] Define DNS/IP policy and blocked address ranges.
- [ ] Document authorisation, lab-only active testing, and state-changing request safeguards.

### Phase 1 — CLI and policy-enforcing HTTP client
- [ ] Create Go module and CLI commands.
- [ ] Implement one central request path that enforces scope before sending.
- [ ] Revalidate redirects at every hop.
- [ ] Resolve and validate destination IPs and connect to the validated address to reduce DNS-rebinding risk.
- [ ] Block link-local and cloud-metadata destinations unless explicitly allowed in a lab.
- [ ] Enforce methods, path exclusions, rate limits, request budgets, response caps, and timeouts.
- [ ] Test out-of-scope host/port, redirect escape, excluded path, disallowed method, budget, rate, and DNS/IP cases.

**Critical gate:** no assessment request may bypass the policy client.

### Phase 2 — Evidence and redaction
- [ ] Store request/response metadata.
- [ ] Redact Authorization, Cookie, Set-Cookie, bearer tokens, API keys, and common PII before persistence.
- [ ] Test that secrets do not survive in evidence or reports.
- [ ] Keep evidence references stable and reproducible.

### Phase 3 — Passive web assessment
- [ ] Security headers.
- [ ] Cookie security attributes.
- [ ] CORS configuration candidates.
- [ ] Server/version banners and verbose error pages.
- [ ] TLS protocol and certificate metadata.
- [ ] Findings must include evidence and confidence.

### Phase 4 — OpenAPI inventory and passive API review
- [ ] Import OpenAPI specifications.
- [ ] Inventory endpoints, methods, parameters, schemas, and declared security requirements.
- [ ] Identify potential sensitive operations and missing security declarations as candidates.
- [ ] Map candidate checks to OWASP API Security Top 10 (2023) and CWE where appropriate.

### Phase 5 — Opt-in active lab checks
- [ ] Add a visible active-check opt-in and warning.
- [ ] Start with bounded, non-destructive GET-based checks.
- [ ] Require separate confirmation for state-changing methods.
- [ ] Validate access-control candidates using separate lab identities.
- [ ] Keep all active checks inside deliberately vulnerable local applications.

### Phase 6 — Finding lifecycle and reports
- [ ] Stable finding deduplication keys.
- [ ] Candidate / validated / false-positive states.
- [ ] Re-run minimal reproduction through the same policy-enforcing client.
- [ ] Generate Markdown and JSON reports.
- [ ] Optionally add SARIF output.
- [ ] Import ZAP/Nuclei findings as unverified until independently validated.

### Phase 7 — Lab integration and release
- [ ] Add local OWASP Juice Shop and crAPI lab setup.
- [ ] Add integration tests for expected findings and expected absences.
- [ ] Publish a demo proving scope rejection, redaction, validation, and remediation reporting.
- [ ] Document false positives and limitations.

## Release gate

A first release requires a reproducible, redacted finding from a local vulnerable lab, a validation result, remediation guidance, and tests proving scope enforcement (including redirect and DNS/IP cases).

## Deferred status policy

Until this project is activated:
- Keep it clearly labelled as planned/deferred.
- Do not claim a scanner, checks, or report generator exists.
- Do not add it to a resume as a completed project.
