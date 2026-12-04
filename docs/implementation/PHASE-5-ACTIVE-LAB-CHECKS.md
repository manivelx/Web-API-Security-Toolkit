# Phase 5 — Opt-in Active Lab Checks

**Status:** Design baseline with the first paired-identity implementation in progress; CI validation pending  
**Branch:** `development`  
**Scope:** Bounded, non-destructive runtime authorization comparisons against explicitly authorised lab endpoints

## 1. Goal

Add a small active-check workflow that can validate selected access-control candidates from the offline OpenAPI inventory. The first vertical slice is a paired-identity read-only comparison for one operator-supplied object URL. It is not a general-purpose scanner, crawler, fuzzer, or identifier enumerator.

Every request must use `internal/netx`. No package may construct a second HTTP client or bypass the immutable scope policy.

## 2. Required opt-ins

An active comparison must require all of the following:

1. The scope file is valid and explicitly sets `mode.active: true`.
2. The CLI command is an explicit active-check command; passive commands never invoke it.
3. The operator supplies an explicit `--confirm-authorized-lab` acknowledgement.
4. The exact URL is inside the scope's host, scheme, port, path, and method policy.
5. The selected method is GET only in the first implementation.
6. Both identity credentials are read from named environment variables. Credential values must never be accepted as command-line arguments, printed, persisted, or included in errors.
7. The operator supplies the exact object URL. The toolkit must not enumerate, mutate, infer, or increment object identifiers.

The initial implementation must reject POST, PUT, PATCH, and DELETE even if the scope allows state-changing requests. A later state-changing workflow requires a separate design, explicit per-operation allow-list, disposable test data, and a second confirmation gate. It is not part of this phase's first slice.

## 3. First workflow: paired identity comparison

Proposed CLI shape:

```text
wasp active compare-object \
  --scope ./configs/lab-scope.yaml \
  --url http://localhost:3000/api/resource/EXPLICIT_OBJECT_ID \
  --owner-token-env WASP_OWNER_TOKEN \
  --other-token-env WASP_OTHER_TOKEN \
  --confirm-authorized-lab
```

The command performs at most two requests to the same exact URL:

- Owner identity: establishes the expected representation for the supplied object.
- Other identity: checks whether a distinct, explicitly supplied identity can retrieve that same object.

The initial credential adapter supports only an HTTP Bearer token in the Authorization header. It does not support cookies, arbitrary headers, OAuth refresh, login automation, or credential acquisition. The two environment-variable names must be distinct, valid identifiers, and both values must be non-empty. Environment values are read at execution time, removed from the process environment immediately after retrieval, and are never copied into config files. The operator is responsible for ensuring the tokens represent two different principals; distinct token strings alone cannot establish distinct account identities.

The command does not follow redirects outside the existing netx redirect policy. Redirects remain subject to full scope and DNS/IP revalidation. For the first slice, redirect responses should be reported as inconclusive rather than silently treated as successful object retrieval.

## 4. Response handling and evidence minimisation

- Response bodies may be read in memory only, under the existing response byte cap.
- Never print or persist response bodies, request headers, Authorization values, cookies, or raw error details.
- Do not persist body hashes. A short-lived in-memory digest may be used only for the paired comparison and must be discarded after the command.
- Persist only redacted response metadata through the existing evidence constructor and store, if evidence persistence is enabled for the command.
- Record the request method, redacted URL, status, response byte count, and evidence reference. Never record which environment variable contained a credential.
- If the response exceeds the configured cap, either request fails, the identities are identical, a credential is missing, or a redirect occurs, the comparison is inconclusive and must not produce a validated finding.

## 5. Interpretation rules

The first implementation may emit only a **candidate**, never a confirmed vulnerability.

| Owner result | Other-identity result | Interpretation |
|---|---|---|
| Successful 2xx | Successful 2xx with matching representation fingerprint | Potential cross-identity object exposure; candidate only |
| Successful 2xx | 401 or 403 | Access denied for the other identity; no BOLA candidate from this comparison |
| Successful 2xx | 404 | Object concealment/denial observed; no BOLA candidate from this comparison |
| Non-2xx | Any | Inconclusive: owner baseline was not established |
| Successful 2xx | 2xx with different representation | Inconclusive: response variation needs manual review |
| Any transport, policy, size, timeout, or redirect failure | Any | Inconclusive |

A matching fingerprint is not proof that sensitive data was disclosed: public/shared representations, static responses, and application-level response shaping can produce identical bodies. The candidate must explain this limitation and require manual confirmation of ownership and data sensitivity.

The comparison must not infer that different status codes alone prove authorization correctness. Applications may intentionally conceal objects with 404, and authorization can be enforced at property or business-rule level.

## 6. Safety and correctness invariants

- Exact scope enforcement remains authoritative for every request and redirect.
- The active command must refuse when `mode.active` is false.
- The active command must refuse when the acknowledgement flag is absent.
- Only GET and HEAD are supported in this slice.
- No identifier discovery, brute force, parameter mutation, payload injection, concurrency, retries, or state-changing request is allowed.
- The request count is bounded to two primary requests plus any redirects already permitted by the scope; the total request budget and rate limiter remain authoritative.
- Credentials must not appear in terminal output, evidence, logs, panic messages, or test failure output.
- Distinct identities must be required; the same token value must be rejected before network activity.
- The command must fail closed if either environment variable is unset or empty.
- Tests use local in-process HTTP/TLS test servers and synthetic credentials only.

## 7. Implementation slices and acceptance tests

### 5A — Credential-safe request support

- Add a narrowly typed request option for a Bearer credential; do not expose arbitrary headers.
- Validate the token against a conservative printable-token grammar and reject CR/LF or control characters.
- Keep the credential in request memory only.
- Verify that errors and logs never include the credential.
- Preserve all existing DNS pinning, TLS verification, redirects, limits, and method enforcement.

### 5B — Active command and opt-in gates

- Add `wasp active compare-object`.
- Require active scope mode, explicit acknowledgement, exact URL, GET only, two distinct environment variable names, and two distinct non-empty token values.
- Reject missing/invalid configuration before any network activity.
- Keep the CLI output concise and redact all identity details.

### 5C — Comparison and candidate semantics

- Make the owner request first; do not send the second request if the baseline fails.
- Make the other-identity request second, to the same exact URL and method.
- Compare status and an ephemeral response fingerprint without retaining body bytes.
- Emit only a low-confidence candidate for a matching successful representation.
- Treat all ambiguous outcomes as inconclusive.

### 5D — Adversarial tests and docs

- Scope disabled, missing acknowledgement, wrong host/port/path, disallowed method, and missing credentials produce zero requests.
- Same identity values are rejected before network activity.
- Two different identities cause exactly two requests in the normal no-redirect case.
- A 2xx owner baseline followed by 403/404 does not produce a candidate.
- Matching 2xx representations produce a candidate, never a validated finding.
- Different representations, failed baseline, redirects, oversized bodies, timeouts, and transport failures are inconclusive.
- Canary tokens do not appear in stdout, stderr, evidence files, or returned errors.
- Unit, race, vet, build, and Linux/Windows/macOS CI pass.

## 8. Explicit non-goals

No login automation, cookie/session management, arbitrary request headers, GraphQL introspection, state-changing tests, ID enumeration, brute force, fuzzing, exploit payloads, public-target active testing, or automatic validation of every OpenAPI endpoint.

## 9. Definition of done

Phase 5's first slice is complete only when the operator can compare two explicitly supplied lab identities against one exact object URL, every request is demonstrably scope-enforced, credentials and bodies are not persisted, all ambiguous results remain candidates or inconclusive, and adversarial tests prove that opt-in gates fail closed.
