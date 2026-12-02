<p align="center">
  <img src="./logo.svg" width="100%" alt="Web & API Security Toolkit project banner" />
</p>
<h1 align="center">Web & API Security Toolkit</h1>
<p align="center"><strong>Scope before traffic. Evidence before conclusions.</strong></p>
<p align="center"><sub>DEFERRED · NOT IMPLEMENTED</sub></p>
<p align="center">
  <img src="https://img.shields.io/badge/Go_%C2%B7_Planned-3B82F6?style=for-the-badge&labelColor=20232a&logo=go&logoColor=white" alt="Go · Planned" />
  <img src="https://img.shields.io/badge/OpenAPI_%C2%B7_Planned-22A6C8?style=for-the-badge&labelColor=20232a" alt="OpenAPI · Planned" />
  <img src="https://img.shields.io/badge/OWASP_API_Security_%C2%B7_Planned-F59E0B?style=for-the-badge&labelColor=20232a" alt="OWASP API Security · Planned" />
  <img src="https://img.shields.io/badge/Scope_Enforcement_%C2%B7_Planned-8B78D6?style=for-the-badge&labelColor=20232a" alt="Scope Enforcement · Planned" />
</p>

A planned Go toolkit for authorised web-application and API assessment. Its defining design constraint is central scope enforcement, with passive checks by default and redacted, reviewable evidence. This project is deferred; no scanner is implemented.
## Design priority — scope before requests

Every assessment should begin with an explicit scope file defining permitted schemes, hosts, ports, methods, exclusions, request budgets, rate limits and timeouts.

A single policy-enforcing HTTP client should own all outbound assessment requests. It must revalidate redirects and resolved IP addresses, reject out-of-scope destinations, and prevent accidental access to link-local or cloud metadata services unless a dedicated lab explicitly permits them.

## Assessment modes

**Passive by default**

- Security headers and cookie attributes.
- CORS behaviour and TLS metadata.
- Version banners and verbose error responses.
- OpenAPI path, method, parameter and schema inventory.

**Active checks require explicit opt-in**

- Run against an authorised lab or approved target.
- Bound request rate, total requests, response size and execution time.
- Require separate confirmation for state-changing operations.
- Treat access-control observations as candidates until manually validated.

## Evidence handling

The planned finding pipeline will deduplicate results, redact credentials and personal data, and produce Markdown and JSON reports. Scanner imports will remain unverified until independently validated. OWASP API Security Top 10 and CWE references will be attached only when supported.

## Intended request path

```text
scope.yaml → scope validator → policy HTTP client
           → discovery / OpenAPI inventory
           → passive checks or opted-in active checks
           → finding normalisation → evidence redaction
           → validation → Markdown / JSON report
```

## Planned implementation

Go is the intended language for the CLI, HTTP client, policy enforcement and check engine. OpenAPI provides API inventory. OWASP Juice Shop and crAPI are candidate local lab targets. ZAP or Nuclei may be optional import sources, not substitutes for validation.

## Non-negotiable boundaries

No unrestricted internet-wide scanning. Authorisation and scope are mandatory. Redirects, DNS, IP ranges, ports, methods, exclusions and request budgets must be enforced centrally. Do not send state-changing requests without separate lab-only approval.

This work is deferred while AdaptShield, the AD Attack & Detection Lab and Linux Sentinel take priority. See [ROADMAP.md](ROADMAP.md).