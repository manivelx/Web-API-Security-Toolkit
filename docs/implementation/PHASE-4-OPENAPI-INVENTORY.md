# Phase 4 — OpenAPI Inventory

**Status:** Offline OpenAPI 3.x inventory, security-declaration candidates, and bounded local component-reference and request/response schema analysis implemented and CI-validated on Linux, Windows, and macOS; Linux race tests and supported desktop cross-compilation pass.

## Supported input

- OpenAPI 3.0, 3.1, and 3.2 documents in YAML or JSON.
- Local files only. The importer never fetches remote specifications or external references. Bounded local JSON Pointer references are resolved in request/response schemas only.
- Maximum input size: 5 MiB.
- Maximum inventoried operations: 5,000.

## Inventory

The importer records:

- OpenAPI version, document title, and SHA-256 digest of the source specification.
- Paths and supported HTTP operations.
- Operation IDs and tags.
- Path-level and operation-level parameters, including location, required flag, schema type, and local schema reference.
- Request-body required state, media types, and shallow schema summaries. Request/response schema analysis follows local JSON Pointer references with cycle, depth (24), and node (10,000 per operation) bounds.
- Declared response status codes.
- Global and operation-level security inheritance, effective security scheme names, and security-scheme metadata.

The importer does not retain descriptions, examples, example values, request bodies, or full schemas. Schema findings retain only the request/response location, media type/status, and sensitive-looking property path/name. Directional semantics are respected: read-only request properties and write-only response properties are excluded from their respective review candidates. Local JSON Pointer references are resolved in memory only for schemas, parameters, request bodies, and response objects, with a 16-hop reference-chain limit and cycle detection; external references are omitted and never fetched.

## Candidate checks

The initial candidate rules flag:

- Sensitive-looking operations with no effective security requirement.
- Sensitive-looking operations that explicitly clear inherited security.
- State-changing operations without an effective security requirement.\n- Sensitive-looking properties in request schemas (review writable-property authorization and mass-assignment controls).\n- Sensitive-looking properties in response schemas (review property-level authorization and response filtering).

Candidates are low-confidence review prompts, not confirmed authorization vulnerabilities. Qualified review references are attached for OWASP API2:2023 (Broken Authentication), OWASP API5:2023 (Broken Function Level Authorization), CWE-306 (Missing Authentication for Critical Functionality), and CWE-862 (Missing Authorization). CWE-862 is explicitly marked as allowed-with-review in MITRE's mapping guidance. Schema candidates include OWASP API3:2023 and context-specific CWE-915 (request properties) or CWE-200 (response properties), marked as related review references. These mappings are not proof of a weakness. These references identify relevant review areas; they do not establish that the API is vulnerable. A public login, registration, health, or other intentionally anonymous operation can be legitimate. Review the application design and runtime authorization before changing policy.

## CLI

```text
wasp openapi inventory --file ./configs/openapi.example.yaml
wasp openapi inventory --file ./openapi.yaml --out ./.wasp/openapi/inventory.json
```

Without `--out`, JSON is written to standard output. When `--out` is supplied, the file is created with owner-only permissions and existing files are not overwritten.

## Safety boundary and limitations

- This command is offline and sends no HTTP requests.
- It resolves bounded local JSON Pointer references in request/response schemas only; it never follows remote URLs or executes examples. Path-item `$ref` expansion, reference siblings/overlays, and exhaustive OpenAPI reference semantics remain unsupported.
- It inventories declared security metadata; it does not prove that authentication or authorization is enforced by the running API.
- The initial authorization mappings are deliberately broad; endpoint-level object authorization and runtime policy cannot be inferred from an OpenAPI document.
- Swagger/OpenAPI 2.0, callbacks, webhooks, full schema validation, exhaustive schema keyword semantics, and runtime endpoint discovery remain future work.
