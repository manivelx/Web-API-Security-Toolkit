# Phase 4 — OpenAPI Inventory

**Status:** Initial offline OpenAPI 3.x inventory, security-declaration candidates, and OWASP/CWE mappings implemented on `development`; cross-platform validation of the mapping update is pending.

## Supported input

- OpenAPI 3.0, 3.1, and 3.2 documents in YAML or JSON.
- Local files only. The importer does not fetch remote specifications or resolve external references.
- Maximum input size: 5 MiB.
- Maximum inventoried operations: 5,000.

## Inventory

The importer records:

- OpenAPI version, document title, and SHA-256 digest of the source specification.
- Paths and supported HTTP operations.
- Operation IDs and tags.
- Path-level and operation-level parameters, including location, required flag, schema type, and local schema reference.
- Request-body required state, media types, and shallow schema summaries.
- Declared response status codes.
- Global and operation-level security inheritance, effective security scheme names, and security-scheme metadata.

The importer does not retain descriptions, examples, example values, request bodies, or full schemas. Local references are recorded as identifiers only; they are not expanded. External references are omitted and never fetched.

## Candidate checks

The initial candidate rules flag:

- Sensitive-looking operations with no effective security requirement.
- Sensitive-looking operations that explicitly clear inherited security.
- State-changing operations without an effective security requirement.

Candidates are low-confidence review prompts, not confirmed authorization vulnerabilities. Qualified review references are attached for OWASP API2:2023 (Broken Authentication), OWASP API5:2023 (Broken Function Level Authorization), CWE-306 (Missing Authentication for Critical Functionality), and CWE-862 (Missing Authorization). CWE-862 is explicitly marked as allowed-with-review in MITRE's mapping guidance. These references identify relevant review areas; they do not establish that the API is vulnerable. A public login, registration, health, or other intentionally anonymous operation can be legitimate. Review the application design and runtime authorization before changing policy.

## CLI

```text
wasp openapi inventory --file ./configs/openapi.example.yaml
wasp openapi inventory --file ./openapi.yaml --out ./.wasp/openapi/inventory.json
```

Without `--out`, JSON is written to standard output. When `--out` is supplied, the file is created with owner-only permissions and existing files are not overwritten.

## Safety boundary and limitations

- This command is offline and sends no HTTP requests.
- It does not resolve `$ref` values, follow remote URLs, or execute examples.
- It inventories declared security metadata; it does not prove that authentication or authorization is enforced by the running API.
- The initial authorization mappings are deliberately broad; endpoint-level object authorization and runtime policy cannot be inferred from an OpenAPI document.
- Swagger/OpenAPI 2.0, callbacks, webhooks, deep schema expansion, and runtime endpoint discovery remain future work.
