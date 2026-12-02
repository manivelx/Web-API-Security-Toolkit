<p align="center">
  <img src="./readme-banner.svg" alt="Web &amp; API Security Toolkit — GO TOOLING · SCOPE POLICY · PASSIVE CHECKS · REDACTED EVIDENCE" width="100%" />
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Go_CLI_%C2%B7_Planned-3B82F6?style=for-the-badge&labelColor=171717" alt="Go CLI · Planned" />
  <img src="https://img.shields.io/badge/Scope_YAML_%C2%B7_Planned-22D3EE?style=for-the-badge&labelColor=171717" alt="Scope YAML · Planned" />
  <img src="https://img.shields.io/badge/OpenAPI_Inventory_%C2%B7_Planned-F59E0B?style=for-the-badge&labelColor=171717" alt="OpenAPI Inventory · Planned" />
  <img src="https://img.shields.io/badge/Passive_HTTP_Checks_%C2%B7_Planned-A78BFA?style=for-the-badge&labelColor=171717" alt="Passive HTTP Checks · Planned" />
  <img src="https://img.shields.io/badge/Evidence_Redaction_%C2%B7_Planned-34D399?style=for-the-badge&labelColor=171717" alt="Evidence Redaction · Planned" />
</p>

<p align="center">
  <a href="https://github.com/manivelx">GITHUB</a> · <a href="https://manivelx.github.io">PORTFOLIO</a>
</p>

---

A planned Go-based toolkit for authorised web application and API security assessment, with enforced scope, safe checks, redacted evidence, and validated reporting.

**Status:** Deferred — later portfolio phase.  
**Planned language:** Go.  
**Current implementation:** None.

## Purpose

Web & API Security Toolkit is intended to provide a disciplined assessment workflow for systems the operator owns or is explicitly authorised to test. Its differentiator is not replacing established scanners. It is enforcing assessment scope and safe defaults, collecting redacted evidence, distinguishing candidate findings from validated vulnerabilities, and producing clear reports.

This project is intentionally deferred while AdaptShield, the AD Attack & Detection Lab, and Linux Sentinel receive priority.

## Planned capabilities

### Scope enforcement
- Require an explicit scope configuration with allowed schemes, hosts, ports, methods, exclusions, request budgets, rate limits, and timeouts.
- Reject requests outside the approved scope.
- Revalidate every redirect.
- Resolve and validate destination IPs to reduce DNS-rebinding and internal-address bypass risks.
- Block link-local and cloud-metadata destinations unless a dedicated lab explicitly allows them.

### Passive assessment
- Inspect security headers, cookie flags, CORS behaviour, TLS metadata, version banners, and verbose error responses.
- Keep passive checks as the default.

### API inventory
- Import OpenAPI documents.
- Inventory paths, methods, parameters, schemas, and declared authentication requirements.
- Identify review candidates; do not present specification hints as confirmed vulnerabilities.

### Opt-in active checks
- Run only when explicitly enabled and against an authorised lab.
- Keep request rate, total request count, response size, and time bounded.
- Require separate confirmation for state-changing operations.
- Treat access-control results as candidates until validated.

### Evidence and reporting
- Redact credentials, cookies, tokens, API keys, and common personal-data patterns before writing evidence.
- Deduplicate findings and map them to OWASP API Security Top 10 (2023) / CWE categories where justified.
- Generate Markdown and JSON reports.
- Mark imported third-party scanner results as unverified until validated.

## Proposed architecture

    scope.yaml
      -> scope validator
      -> policy-enforcing HTTP client
      -> discovery / OpenAPI import
      -> passive checks (default) / opt-in active checks
      -> finding normalisation and deduplication
      -> evidence redaction
      -> validation workflow
      -> Markdown / JSON reports

The policy-enforcing HTTP client must be the only code path that sends assessment requests.

## Planned technology direction

- **Go:** CLI, HTTP client, scope enforcement, and check engine.
- **OpenAPI:** endpoint and schema inventory.
- **OWASP Juice Shop / crAPI:** intentionally vulnerable local lab targets.
- **OWASP ZAP / Nuclei:** optional result import or integrations, not replacements for the toolkit's own validation.
- **Go test:** unit and integration tests.

## Safety requirements

- Explicit authorisation and scope are mandatory.
- No unrestricted internet-wide scanning.
- Passive checks are the default; active checks require explicit opt-in.
- Redirects, DNS resolution, IP ranges, ports, methods, exclusions, budgets, and rate limits must be enforced centrally.
- Do not send state-changing requests without a separate explicit lab-only approval.
- Redact secrets and personal data from stored evidence.
- Scanner output is a candidate, not a confirmed vulnerability.
- Never target third-party systems without authorisation.

## Current status

This repository is a placeholder for a later project, not an implemented scanner. See ROADMAP.md for the deferred build sequence. No capability should be described as operational until implemented and tested.
