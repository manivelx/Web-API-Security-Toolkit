# Phase 2 — Evidence and Redaction

**Branch:** `development`  
**Status:** Initial metadata capture and redacted file storage implemented; local and CI verification pending.

## 1. Data minimisation

The initial evidence format stores response metadata only:

- Content-derived SHA-256 evidence reference.
- UTC capture timestamp.
- HTTP method and redacted request URL.
- Response status code.
- Redacted response headers.
- Response body byte count.

Response bodies and request headers are never accepted by the evidence record constructor and are never written by this storage layer. The body byte count is metadata, not a body digest.

## 2. Redaction before persistence

The redaction pipeline removes or masks:

- Authorization and Proxy-Authorization values.
- Cookie and Set-Cookie values.
- Header names containing auth, token, secret, API/access key, password, credential, session, signature, authorization, or cookie markers.
- Sensitive query parameters such as token, access_token, refresh_token, api_key, client_secret, password, session, code, and signature.
- URL userinfo and fragments, plus sensitive redirect Location/Content-Location values and Link/Refresh metadata.
- Values following sensitive path segments such as token, secret, password, reset-password, and session.
- Email addresses, common North American phone-number forms, and US SSN-shaped values in retained text/header values.

Redaction is conservative. New integrations must use `evidence.NewRecord` and `evidence.Store`; they must not persist raw request/response objects, bodies, or unredacted headers. The current patterns are not a guarantee that every possible secret or jurisdiction-specific identifier is recognised. Review and extend them for the target environment before storing additional data types.

## 3. Storage and references

The CLI request command writes one JSON record per request to `.wasp/evidence` by default. Use `--evidence-dir <dir>` to choose another directory.

- Directories are created with owner-only permissions where supported.
- Evidence files are created with mode `0600`.
- Existing records are not overwritten.
- The storage boundary independently re-runs redaction validation on both writes and reads, rejecting forged or modified records even when their reference is recomputed.
- The SHA-256 reference is derived from the canonical metadata payload and can be used to read and verify a record.
- A repeated identical record write is idempotent.
- Local evidence output is ignored by Git.

Example:

```sh
wasp request --scope configs/scope.example.yaml \
  --evidence-dir .wasp/evidence \
  http://localhost:3000/
```

Use `wasp evidence show <reference>` to read and verify a stored metadata record. The command rejects altered records. Only run the request after the authorised local lab is running and the URL matches the scope. The command remains a single bounded GET/HEAD request; when passive mode is enabled, it also runs the initial local response-header checks. It performs no active probes.

## 4. Verification gate

The tests must prove that canary credentials, query secrets, cookie values, email addresses, phone numbers, and response-body canaries do not survive in persisted evidence. They also verify content-derived references, tamper detection, idempotent writes, and file permissions.

Do not add body capture, raw request capture, scanner imports, or report generation until their data models have separately reviewed redaction and retention rules.
