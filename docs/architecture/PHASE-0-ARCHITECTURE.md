# Phase 0 — Architecture and Threat Model

**Status:** Architecture baseline approved for implementation on `development`  
**Date:** 2026-12-02  
**Product:** Web & API Security Toolkit (`wasp` CLI)

## 1. Mission

Build a Go-based toolkit for authorised web-application and API security assessment. The first release prioritises reliable scope enforcement, safe defaults, redacted evidence, and reproducible findings over the number of checks.

The toolkit complements established scanners. It does not claim to replace a full DAST engine.

## 2. Security invariants

1. **No request without scope:** every assessment-originated HTTP request must pass through the policy-enforcing client.
2. **Default deny:** absent or invalid scope, unknown host, disallowed scheme/port/method/path, or exhausted budget means no request.
3. **Redirects are new requests:** every redirect hop is independently parsed, resolved, and authorised. Automatic redirect following is disabled in the transport.
4. **DNS answers are policy inputs:** resolve immediately before connection, validate every returned address, and dial a validated IP directly while preserving the original hostname for TLS SNI and certificate verification.
5. **No ambient proxy:** do not inherit HTTP(S)_PROXY or proxy settings implicitly. Proxy support, if ever added, must be an explicit separately reviewed mode.
6. **Bounded work:** enforce per-request timeout, total assessment deadline, response byte cap, request budget, and rate limit.
7. **Passive by default:** active checks are a separate mode and require explicit operator opt-in plus an active-enabled scope.
8. **State-changing requests are separately gated:** methods outside the passive-safe allow-list require an explicit lab-only approval mechanism.
9. **Evidence is redacted before persistence:** secrets and sensitive values must never be written first and redacted later.
10. **Findings are claims with provenance:** observations are candidates until validated; evidence, confidence, and limitations accompany each finding.

## 3. Out of scope for the initial release

- Internet-wide or CIDR-wide discovery.
- Exploitation, credential attacks, brute force, fuzzing, destructive tests, or denial-of-service testing.
- Automatic state-changing requests.
- Authentication bypass or privilege escalation attempts against third-party systems.
- A replacement for Burp Suite, ZAP, or Nuclei.
- Browser automation and JavaScript-heavy crawling.
- Cloud account enumeration.

## 4. Logical architecture

```text
                 Operator
                    |
             wasp CLI / config
                    |
          Scope loader + validator
                    |
         Immutable assessment policy
                    |
          Policy-enforcing HTTP client
             /       |        \
       DNS/IP     redirect   limits/budget
       validation  re-check  method/path
                    |
       +------------+-------------+
       |                          |
 Discovery / OpenAPI         Check engine
 inventory                   passive first
       |                          |
       +------------+-------------+
                    |
           Finding normalisation
                    |
           Evidence redaction
                    |
           Validation lifecycle
                    |
         Markdown / JSON reports
```

### Package boundaries

| Package | Responsibility | Must not do |
|---|---|---|
| `cmd/wasp` | CLI entry point and command wiring | Send network requests directly |
| `internal/config` | Parse and validate scope/config | Make network requests |
| `internal/scope` | Host, scheme, port, method, path and IP policy | Perform scanning |
| `internal/netx` | Sole HTTP request path, DNS pinning, redirects and limits | Bypass scope checks |
| `internal/discovery` | Bounded endpoint and link inventory | Create its own HTTP client |
| `internal/openapi` | Parse and inventory OpenAPI documents | Fetch remote specs outside netx |
| `internal/checks` | Passive and later opted-in checks | Open sockets or use raw HTTP clients |
| `internal/evidence` | Redaction and evidence storage | Persist unredacted secrets |
| `internal/findings` | Finding schema, deduplication and lifecycle | Assert validation without evidence |
| `internal/report` | Markdown and JSON output | Reconstruct secrets |

Only `internal/netx` may instantiate the assessment HTTP transport. Enforce this with code review and tests; later add a static architecture test that rejects direct `http.Client` construction outside the approved package and test fixtures.

## 5. Scope model

The scope file is explicit and versioned. Initial format is YAML, validated strictly (unknown fields rejected).

Required policy dimensions:

- Schema version.
- Assessment identifier and authorisation note/reference.
- Exact allowed hostnames; wildcard entries are disabled in v1.
- Allowed schemes and ports.
- Allowed HTTP methods.
- Excluded path prefixes/patterns.
- Explicit permitted IP/CIDR ranges for isolated labs.
- Explicit denied IP/CIDR ranges, with mandatory deny rules for unspecified, loopback, link-local, multicast, and cloud metadata destinations unless a lab profile explicitly permits a narrowly scoped exception.
- Maximum requests, requests per second, burst, per-request timeout, total duration, and maximum response bytes.
- Passive/active mode and separate state-changing approval.

Host matching must be canonicalised (lowercase DNS names, trailing-dot normalisation) and exact. Internationalised domain names must be supplied in ASCII punycode form in v1; Unicode host input is rejected rather than silently transformed. Reject userinfo, malformed URLs, ambiguous IP forms, unsupported schemes, and unexpected ports.

A private/lab target is not implicitly trusted: private address access requires an explicit lab allowance in scope. Metadata/link-local protections remain denied by default.

## 6. Request policy and network safety

### Request lifecycle

1. Parse URL and reject malformed or ambiguous forms.
2. Canonicalise hostname and scheme; reject userinfo and fragments where inappropriate.
3. Check exact host, scheme, port, method, and excluded path against immutable scope.
4. Reserve request budget and rate-limit capacity before network activity.
5. Resolve hostname using the configured resolver.
6. Reject the destination if any answer violates policy; do not select a permissive answer from a mixed safe/unsafe set.
7. Dial a validated IP directly; keep hostname for TLS SNI and certificate validation.
8. Disable automatic redirects. For each 3xx response, resolve Location relative to the current URL and repeat the full lifecycle. Bound redirect count.
9. Enforce request deadline and response-body byte cap while reading; close bodies on all paths.
10. Return a structured observation with policy decision metadata, not raw secrets in logs.

The implementation must account for IPv4-mapped IPv6, alternate textual IP representations, DNS changes, multiple A/AAAA answers, and redirects to different ports or schemes. The initial implementation should reject mixed public/private DNS answers rather than guessing intent.

### Transport constraints

- TLS verification remains enabled; no insecure-skip-verify option.
- No implicit proxy environment support.
- No cookies persisted or shared between targets by default.
- No automatic retries for non-idempotent methods.
- Connection pooling must not allow a connection authorised for one host to be reused in a way that bypasses destination validation. Start with conservative transport settings; optimise only after tests.
- Compression must be bounded after decompression or disabled initially to prevent decompression expansion bypassing response caps.

## 7. Assessment modes

### Passive (default)

- Security response headers.
- Cookie attribute observations (cookie values redacted).
- CORS response behaviour, reported as candidates.
- Server/version disclosure.
- Verbose error disclosure indicators.
- TLS protocol and certificate metadata.
- OpenAPI inventory and declared security requirements.

### Active (explicit opt-in)

Only bounded, non-destructive checks initially. Active mode requires both a CLI flag and scope permission. State-changing methods require a separate confirmation and lab-only policy. No destructive check is planned for v1.

## 8. Evidence and finding model

A finding contains a stable ID, check ID, target origin/path (query values redacted), title, severity, confidence, status, concise description, impact, remediation, CWE/OWASP references when justified, timestamps, and evidence references.

Lifecycle: `candidate` → `validated` or `false_positive`. A scanner import is always unverified until reproduced through the policy client.

Redact at minimum Authorization, Proxy-Authorization, Cookie, Set-Cookie, common API-key/token headers, bearer/basic credentials, sensitive query parameter values, and common PII patterns. Redaction rules are tested with canary secrets. Reports must not contain request bodies by default.

## 9. Threat model

| Threat | Mitigation |
|---|---|
| Operator enters out-of-scope URL | Exact host/scheme/port/method/path checks |
| Redirect escapes scope | Disable auto-follow; re-authorise every hop |
| DNS rebinding / mixed answers | Resolve per connection, validate all answers, dial pinned IP |
| SSRF to metadata or internal services | Deny special ranges; explicit narrow lab allow-lists |
| Resource exhaustion | Budgets, rate limit, deadlines, response cap, redirect cap |
| Secret leakage in logs/reports | Redact before persistence; canary tests |
| Untrusted OpenAPI/scanner input | Parse as data; never execute imported content |
| False positive presented as confirmed | Candidate/validated lifecycle and evidence requirement |
| Accidental destructive test | Passive default; active and state-change gates |
| Policy bypass by a module | Single network package and architecture tests |

## 10. Phase 0 acceptance criteria

- [x] Scope-first architecture documented.
- [x] Package boundaries and sole network path defined.
- [x] Threat model and security invariants documented.
- [x] Passive/active/state-changing gates defined.
- [x] Evidence redaction and validation lifecycle defined.
- [ ] Scope YAML schema and examples implemented and validated (Phase 1).
- [ ] Threat-model review against implementation and adversarial tests (Phase 1).

## 11. Decision log

- Language: Go.
- CLI name: `wasp`.
- Repository strategy: reserve `main` for reviewed integration; perform implementation on `development`. GitHub branch-protection settings were not changed.
- Scope: authorised web and API assessments; local intentionally vulnerable labs for active testing.
- Initial dependencies: prefer Go standard library; add a YAML parser and CLI library only where they materially improve strict validation and maintainability.
- No direct changes to `main`; merge only through reviewed pull requests.
