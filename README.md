<h1 align="center">Web & API Security Toolkit</h1>
<p align="center"><strong>Scope before traffic. Evidence before conclusions.</strong></p>
<p align="center"><sub>ACTIVE DEVELOPMENT · PHASE 6 IN PROGRESS</sub></p>

A Go toolkit for authorised web-application and API security assessment. Its defining engineering property is centrally enforced scope: every assessment request must pass through one policy-enforcing network client. Passive assessment is the default; active testing is separately opted into and bounded.

## Current status

- Phase 0 architecture and threat model documented.
- Phase 1A: Go module, `wasp version`, offline `wasp scope validate`, bounded GET/HEAD request command, strict YAML decoding, initial scope validation, example lab scope, and Go CI workflow added.
- Phase 1B: exact-host URL/method/port/path policy and special-use IP classification implemented with unit tests.
- Phase 1C/1D: bounded HTTP client and adversarial tests cover redirect revalidation, DNS/IP checks, pinned-IP dialing, request budgets, rate limiting, deadlines, response cleanup, IPv6, proxy isolation, and architecture boundaries. The expanded suite passes on Linux, Windows, and macOS; Linux race tests and amd64/arm64 cross-compilation pass.
- Phase 2: redacted response-metadata records, content-derived evidence references, owner-only local storage, and verified evidence retrieval are implemented.
- Phase 3: passive web checks and TLS metadata are implemented.
- Phase 4: offline OpenAPI 3.x inventory, bounded local component/schema resolution, and conservative security/property review candidates are implemented and CI-validated on Linux, Windows, and macOS.
- Phase 5: the first opt-in, read-only paired-identity comparison is implemented and CI-validated on Linux, Windows, and macOS with Linux race tests and supported desktop cross-compilation. It compares one operator-supplied object URL using two Bearer tokens from environment variables. It is not a general-purpose scanner and emits only low-confidence candidates.
- Phase 6A–6C: stable evidence-independent finding IDs, candidate/validated/false-positive lifecycle states, evidence-gated manual transitions, redaction, append-only owner-only local snapshots, and `findings list/show/transition` commands are implemented and CI-validated. Markdown/JSON report generation is next.
- Active development takes place on `development`. Keep `main` unchanged until a reviewed pull request is ready.

Cross-platform policy: [Linux, Windows, macOS and FreeBSD](docs/architecture/CROSS-PLATFORM.md). CI is configured to test Linux, Windows and macOS and cross-compile desktop targets.

See [Phase 0 Architecture](docs/architecture/PHASE-0-ARCHITECTURE.md), [Phase 4 OpenAPI Inventory](docs/implementation/PHASE-4-OPENAPI-INVENTORY.md), [Phase 5 Active Lab Checks](docs/implementation/PHASE-5-ACTIVE-LAB-CHECKS.md), [Phase 6 Finding Lifecycle](docs/implementation/PHASE-6-FINDING-LIFECYCLE.md), and [ROADMAP.md](ROADMAP.md).

## Quick start

```sh
go mod download
go test ./...
go run ./cmd/wasp version
go run ./cmd/wasp scope validate --scope configs/scope.example.yaml
# Only after the authorised local lab is running:
go run ./cmd/wasp request --scope configs/scope.example.yaml http://localhost:3000/
# Redacted metadata is saved under .wasp/evidence by default.
# Inspect a verified record by its printed evidence reference:
wasp evidence show <reference>
```

Scope validation is offline and sends no network traffic. The passive sample scope is restricted to a local lab on `localhost:3000`; it does not authorise any other target. `configs/active-lab.example.yaml` is a separate loopback-only scope for the opt-in read-only lab comparison. Do not use it for any service other than your own local Juice Shop instance.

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

## Opt-in paired-identity lab comparison

The first active workflow compares one exact, operator-supplied object URL using an owner identity and a second identity. It requires an active-enabled scope, an explicit `--confirm-authorized-lab` flag, and two distinct Bearer-token environment variables. It sends at most two sequential GET requests, does not follow redirects when credentials are attached, and never persists credentials, response bodies, or body fingerprints. A matching successful representation is only a low-confidence candidate; confirm object ownership, sensitivity, and intended sharing manually.

Example command shape (set both token environment variables through a secure local mechanism; never put token values in command-line arguments or config files):

```sh
go run ./cmd/wasp active compare-object \
  --scope configs/active-lab.example.yaml \
  --url http://localhost:3000/api/resource/EXPLICIT_OBJECT_ID \
  --owner-token-env WASP_OWNER_TOKEN \
  --other-token-env WASP_OTHER_TOKEN \
  --confirm-authorized-lab
```

The active lab scope permits only GET on localhost port 3000, limits the assessment to two requests, and keeps state-changing methods disabled. The operator must ensure the tokens belong to two different principals and that the exact object URL is authorised for testing.

## Evidence handling

The initial evidence store persists redacted response metadata only; response bodies and request headers are not stored. Evidence references are content-derived and verifiable. See [Phase 2 Evidence](docs/implementation/PHASE-2-EVIDENCE.md) and [Phase 3 Passive Checks](docs/implementation/PHASE-3-PASSIVE-CHECKS.md). Findings will carry evidence references, confidence, and a lifecycle state (candidate, validated, or false positive). Imported scanner output remains unverified until independently reproduced through the policy client.

## Safety boundaries

No unrestricted internet-wide scanning, credential attacks, destructive testing, or denial-of-service testing. Authorisation and explicit scope are mandatory. The CLI validates scope offline or issues one bounded GET/HEAD transport smoke test through the policy client. It is not a vulnerability scanner. TLS verification remains enabled; no implicit proxy, insecure TLS, or scope-bypass option is planned.

## Local labs

OWASP Juice Shop and crAPI are candidate intentionally vulnerable local targets for later integration testing. Do not point active checks at systems without explicit authorisation.
