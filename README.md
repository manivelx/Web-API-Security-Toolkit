<h1 align="center">Web & API Security Toolkit</h1>
<p align="center"><strong>Scope before traffic. Evidence before conclusions.</strong></p>
<p align="center"><sub>ACTIVE DEVELOPMENT · PHASE 0 BASELINE COMPLETE</sub></p>
<p align="center">
  <img src="https://img.shields.io/badge/Go-Implementation%20starting-3B82F6?style=for-the-badge&labelColor=20232a&logo=go&logoColor=white" alt="Go implementation starting" />
  <img src="https://img.shields.io/badge/Scope%20Enforcement-First-8B78D6?style=for-the-badge&labelColor=20232a" alt="Scope enforcement first" />
  <img src="https://img.shields.io/badge/Mode-Passive%20by%20default-22A6C8?style=for-the-badge&labelColor=20232a" alt="Passive by default" />
</p>

A Go toolkit for authorised web-application and API security assessment. Its defining engineering property is centrally enforced scope: every assessment request must pass through one policy-enforcing network client. Passive assessment is the default; active testing is separately opted into and bounded.

## Current status

- Phase 0 architecture and threat model documented.
- Phase 1 implementation blueprint documented.
- Implementation has not yet started; no scanner or vulnerability checks are available.
- Active development takes place on `development`. Keep `main` unchanged until a reviewed pull request is ready.

See [Phase 0 Architecture](docs/architecture/PHASE-0-ARCHITECTURE.md), [Phase 1 Blueprint](docs/implementation/PHASE-1-BLUEPRINT.md), and [ROADMAP.md](ROADMAP.md).

## Design priority — scope before requests

Every assessment begins with an explicit scope file defining permitted schemes, exact hosts, ports, methods, exclusions, request budgets, rate limits, response caps, and timeouts.

A single policy-enforcing HTTP client owns all outbound assessment requests. Redirects are revalidated at every hop. DNS answers and destination IPs are validated before connecting; the client dials a validated address while retaining the hostname for TLS verification. Out-of-scope destinations and special-use address ranges are denied by default.

## Assessment modes

**Passive by default**
- Security headers and cookie attributes.
- CORS behaviour and TLS metadata.
- Version banners and verbose error responses.
- OpenAPI path, method, parameter, schema, and declared-security inventory.

**Active checks require explicit opt-in**
- Only authorised targets and deliberately vulnerable local labs.
- Bounded request rate, total requests, response size, and execution time.
- Separate approval for state-changing methods.
- Access-control observations remain candidates until validated.

## Evidence handling

Evidence must be redacted before persistence. Findings carry evidence references, confidence, and a lifecycle state (candidate, validated, or false positive). Imported scanner output remains unverified until independently reproduced through the policy client.

## Intended request path

```text
scope.yaml → strict scope validator → policy HTTP client
           → discovery / OpenAPI inventory
           → passive checks or opted-in active checks
           → finding normalisation → evidence redaction
           → validation → Markdown / JSON report
```

## Safety boundaries

No unrestricted internet-wide scanning, credential attacks, destructive testing, or denial-of-service testing. Authorisation and explicit scope are mandatory. The initial transport phase is not a vulnerability scanner. TLS verification remains enabled; no implicit proxy, insecure TLS, or scope-bypass option is planned.

## Local labs

OWASP Juice Shop and crAPI are candidate intentionally vulnerable local targets for later integration testing. Do not point active checks at systems without explicit authorisation.
