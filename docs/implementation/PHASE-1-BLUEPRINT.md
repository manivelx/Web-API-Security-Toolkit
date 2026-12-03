# Phase 1 — Deployment and Implementation Blueprint

**Branch:** `development`  
**Status:** Implementation in progress; Phase 1A–1C foundations are present on `development`  
**Target:** Go CLI and policy-enforcing HTTP client  
**Safety posture:** Passive-only first; no active checks in this phase

## 1. Deliverable

A runnable `wasp` CLI that loads a strict scope file, validates target URLs, and makes bounded HTTP requests only through a single policy-enforcing client. It will not yet perform vulnerability checks.

## 2. Proposed repository layout

```text
.
├── cmd/wasp/
│   ├── main.go
│   └── main_test.go
├── internal/
│   ├── evidence/\n│   │   ├── redact.go\n│   │   └── redact_test.go\n│   ├── config/
│   │   ├── scope.go
│   │   └── scope_test.go
│   ├── scope/
│   │   ├── policy.go
│   │   ├── url.go
│   │   └── policy_test.go
│   ├── netx/
│   │   ├── client.go
│   │   ├── resolver.go
│   │   ├── redirect.go
│   │   ├── budget.go
│   │   └── client_test.go
│   └── output/
│       └── text.go
├── configs/
│   └── scope.example.yaml
├── docs/
│   ├── architecture/
│   │   └── PHASE-0-ARCHITECTURE.md
│   └── implementation/
│       └── PHASE-1-BLUEPRINT.md
├── tests/
│   └── integration/
├── go.mod
├── Makefile
├── .gitignore
├── LICENSE
├── README.md
└── ROADMAP.md
```

Do not create placeholder packages with no useful code. Add each package when its first tested behaviour is implemented.

## 3. CLI contract

Initial commands:

- `wasp version` — print version/build metadata.
- `wasp scope validate --scope <file>` — parse and validate scope without network access.
- `wasp request --scope <file> [--method GET|HEAD] <url>` — issue one bounded request through the policy client; this is a transport/policy smoke test, not a scanner.
- `wasp --help` — usage.

Initial request mode accepts GET and HEAD only. No active-check command exists in Phase 1. Do not add a generic `--insecure`, `--proxy`, `--skip-scope`, or `--force` switch.

## 4. Scope YAML v1

Illustrative shape (final Go structs and validation tests are authoritative):

```yaml
version: 1
assessment:
  id: local-juice-shop
  authorization: "Local lab owned by the operator"
targets:
  hosts:
    - localhost
  schemes: [http]
  ports: [3000]
  methods: [GET, HEAD]
  excluded_paths:
    - /logout
network:
  allow_private_cidrs:
    - 127.0.0.0/8
  deny_cidrs:
    - 169.254.0.0/16
limits:
  max_requests: 100
  requests_per_second: 2
  burst: 2
  request_timeout: 5s
  total_timeout: 2m
  max_response_bytes: 1048576
  max_redirects: 3
mode:
  passive: true
  active: false
  allow_state_changing: false
```

The example is intentionally limited to a local lab. Production scope files must explicitly name the authorised hosts, ports, methods, and permitted address ranges. Private ranges must not be globally enabled by default. Deny rules take precedence over allow rules.

Use strict YAML decoding, reject unknown keys, validate duration and numeric bounds, reject empty host/method lists, and fail closed on missing required fields. No wildcard hosts in v1.

## 5. Implementation sequence

### 1A — Module and CLI skeleton

- [x] Initialise module path `github.com/manivelx/Web-API-Security-Toolkit`.
- [x] Add version command.
- [x] Add strict scope parser and `scope validate`.
- [x] Add example scope and documentation.
- [x] Unit tests for valid, malformed, unknown-field, and unsafe configurations.
- [x] Add a bounded GET/HEAD request smoke-test command.

### 1B — URL and scope policy

- Canonicalise DNS names and ports.
- Reject userinfo, malformed URLs, unsupported schemes, unexpected ports, and ambiguous IP forms.
- Exact hostname matching only.
- Enforce allowed methods and excluded path prefixes.
- Deny special-use IP ranges unless a narrowly defined lab exception exists; deny rules always win.
- Unit-test IPv4, IPv6, IPv4-mapped IPv6, trailing dots, case, punycode hostnames, encoded paths, dot segments, and unusual ports.

### 1C — Policy HTTP client

- Provide one public request method to internal consumers.
- Disable automatic redirect following and implement bounded manual redirects.
- Re-check scope and DNS/IP policy at each hop.
- Resolve per connection and dial a validated IP; retain original host for TLS verification.
- No ambient proxy, no insecure TLS, no cookie jar.
- GET/HEAD only in initial CLI.
- Apply request budget, token-bucket rate limiting, request/assessment deadlines, response cap, and redirect cap.
- Close response bodies on every path.
- Return typed errors for policy denial, budget exhaustion, DNS failure, timeout, and response overflow.

### 1D — Adversarial integration tests

Use local httptest servers and injected resolver/dialer interfaces. Tests must not depend on public internet access.

Required tests:
- Out-of-scope hostname, scheme, and port rejected before dial.
- Disallowed method rejected.
- Excluded path rejected.
- Redirect to an out-of-scope host/port rejected before second dial.
- Redirect loop stops at configured maximum.
- DNS answers containing denied or mixed addresses rejected.
- DNS answer changes between checks cannot cause an unvalidated IP to be dialled.
- IPv4-mapped IPv6 and special ranges handled consistently.
- Request budget and rate limits enforced under concurrency.
- Slow response hits timeout.
- Oversized and compressed response cannot exceed configured cap after decoding.
- TLS verification remains enabled.
- Proxy environment variables do not silently reroute traffic.
- All failure paths close response bodies and release budget/transport resources.

## 6. Engineering constraints

- Go standard library first; keep dependencies minimal and pinned.
- Context cancellation must propagate to DNS, dial, request, redirects, and body reads.
- Avoid global mutable policy. Construct immutable policy per assessment.
- No package outside `internal/netx` may create an assessment HTTP transport.
- Do not log full URLs with query strings, request headers, cookies, or bodies.
- Do not add active checks until Phase 1 security tests pass and Phase 2 redaction exists.
- CI: `gofmt -w`, `go vet ./...`, `go test ./...`, race tests for policy/budget components, and static checks for network-client construction.

## 7. Definition of done

- `go test ./...` and `go vet ./...` pass.
- Scope validation rejects unsafe or incomplete configurations.
- All assessment requests use the policy client.
- Redirect and DNS/IP escape tests pass.
- Request/time/response limits are proven by tests.
- CLI clearly reports policy denials without leaking secrets.
- Documentation states that Phase 1 is a transport/policy foundation, not a vulnerability scanner.

## 8. Explicit non-goals

No crawler, payload engine, vulnerability checks, authentication workflows, report generator, scanner imports, or public-target active testing in Phase 1.


## 9. Cross-platform implementation

The core is designed for Linux, Windows, and macOS from the start, with FreeBSD planned as an experimental target. Avoid shell-specific assumptions and OS-specific networking APIs in the core. See [Cross-platform support policy](../architecture/CROSS-PLATFORM.md).

CI runs unit tests on Linux, Windows, and macOS, and cross-compiles Linux/Windows/macOS amd64 and arm64 binaries. A platform is called supported only after runtime CI passes.


## 10. Phase 2 evidence integration

The request command now persists redacted response metadata to `.wasp/evidence` by default. `--evidence-dir` selects another location. The evidence record contains a content-derived reference, capture time, method, redacted input URL, status code, redacted response headers, and response byte count. It never stores request headers or response bodies.

Redaction and storage contracts, coverage, and limitations are documented in [PHASE-2-EVIDENCE.md](PHASE-2-EVIDENCE.md). The evidence package is the only approved persistence path for request observations. Any future body capture, authentication support, or scanner import requires a separate data-minimisation and redaction review.
