package openapi

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseInventoriesOperationsParametersAndSecurity(t *testing.T) {
	spec := []byte(`openapi: 3.1.0
info:
  title: Example API
security:
  - bearerAuth: []
components:
  securitySchemes:
    bearerAuth:
      type: http
      scheme: bearer
    apiKey:
      type: apiKey
      in: header
      name: X-API-Key
paths:
  /users:
    parameters:
      - name: api-version
        in: header
        required: false
        schema:
          type: string
    get:
      operationId: listUsers
      responses:
        "200":
          description: OK
    post:
      operationId: createUser
      security: []
      requestBody:
        required: true
        content:
          application/json:
            schema:
              $ref: '#/components/schemas/User'
      responses:
        "201":
          description: Created
  /admin/reset-password:
    post:
      operationId: resetPassword
      security: []
      responses:
        "204":
          description: Reset
`)

	inventory, err := Parse(spec)
	if err != nil {
		t.Fatal(err)
	}
	if inventory.OpenAPIVersion != "3.1.0" || inventory.Title != "Example API" {
		t.Fatalf("unexpected document metadata: %#v", inventory)
	}
	if inventory.EndpointCount != 3 || len(inventory.Endpoints) != 3 {
		t.Fatalf("expected three operations, got %d", inventory.EndpointCount)
	}
	if len(inventory.SecuritySchemes) != 2 {
		t.Fatalf("expected two security schemes, got %#v", inventory.SecuritySchemes)
	}

	get := findEndpoint(t, inventory, "/users", "GET")
	if !get.SecurityDeclared || !get.AuthRequired || len(get.SecuritySchemes) != 1 || get.SecuritySchemes[0] != "bearerAuth" {
		t.Fatalf("global security was not inherited: %#v", get)
	}
	if len(get.Parameters) != 1 || get.Parameters[0].Name != "api-version" {
		t.Fatalf("path-level parameter was not inherited: %#v", get.Parameters)
	}

	post := findEndpoint(t, inventory, "/users", "POST")
	if !post.SecurityDeclared || post.AuthRequired {
		t.Fatalf("operation-level empty security did not override global security: %#v", post)
	}
	if post.RequestBody == nil || !post.RequestBody.Required || len(post.RequestBody.Content) != 1 {
		t.Fatalf("request body inventory missing: %#v", post.RequestBody)
	}
	if post.RequestBody.Content[0].SchemaRef != "#/components/schemas/User" {
		t.Fatalf("local schema reference was not retained: %#v", post.RequestBody.Content)
	}
	if !hasCandidate(inventory.Findings, "api.sensitive_operation.anonymous") {
		t.Fatalf("expected anonymous sensitive-operation candidate: %#v", inventory.Findings)
	}
	if strings.Contains(string(spec), inventory.SpecSHA256) {
		t.Fatal("unexpected spec hash collision")
	}
}

func TestParseFindsSensitiveOperationWithoutDeclaredSecurity(t *testing.T) {
	spec := []byte(`openapi: 3.0.3
info:
  title: Payments
paths:
  /payments/transfer:
    post:
      operationId: transferFunds
      responses:
        "202":
          description: Accepted
`)
	inventory, err := Parse(spec)
	if err != nil {
		t.Fatal(err)
	}
	if len(inventory.Findings) != 1 || inventory.Findings[0].CheckID != "api.sensitive_operation.security_missing" {
		t.Fatalf("expected missing-security candidate, got %#v", inventory.Findings)
	}
	mappings := inventory.Findings[0].Mappings
	if len(mappings) != 4 ||
		mappings[0].ID != "API2:2023" ||
		mappings[1].ID != "API5:2023" ||
		mappings[2].ID != "CWE-306" ||
		mappings[3].ID != "CWE-862" ||
		mappings[3].Guidance != "allowed-with-review" {
		t.Fatalf("expected qualified OWASP/CWE review mappings, got %#v", mappings)
	}
	firstID := inventory.Findings[0].ID
	again, err := Parse(spec)
	if err != nil {
		t.Fatal(err)
	}
	if again.Findings[0].ID != firstID {
		t.Fatal("candidate identifier is not stable")
	}
}

func TestParseDoesNotResolveExternalReferences(t *testing.T) {
	spec := []byte(`openapi: 3.2.0
info:
  title: External references
paths:
  /items:
    post:
      requestBody:
        content:
          application/json:
            schema:
              $ref: https://example.invalid/schema.json
      responses:
        "200":
          description: OK
`)
	inventory, err := Parse(spec)
	if err != nil {
		t.Fatal(err)
	}
	body := inventory.Endpoints[0].RequestBody
	if body == nil || len(body.Content) != 1 || body.Content[0].SchemaRef != "" {
		t.Fatalf("external reference should not be retained or resolved: %#v", body)
	}
}

func TestParseRejectsUnsupportedAndOversizedSpecifications(t *testing.T) {
	if _, err := Parse([]byte("openapi: 2.0.0\npaths: {}\n")); err != ErrUnsupportedVersion {
		t.Fatalf("expected unsupported-version error, got %v", err)
	}
	if _, err := Parse([]byte(strings.Repeat("x", MaxSpecBytes+1))); err == nil {
		t.Fatal("expected oversized specification to be rejected")
	}
	if _, err := Parse([]byte("openapi: 3.1.0\npaths: []\n")); err == nil {
		t.Fatal("expected invalid paths object to be rejected")
	}
}

func TestParseAcceptsJSONAndSortsEndpoints(t *testing.T) {
	spec := []byte(`{"openapi":"3.0.0","info":{"title":"JSON API"},"paths":{"/z":{"get":{"responses":{"200":{"description":"ok"}}}},"/a":{"post":{"responses":{"201":{"description":"created"}}}}}}`)
	inventory, err := Parse(spec)
	if err != nil {
		t.Fatal(err)
	}
	if inventory.EndpointCount != 2 || inventory.Endpoints[0].Path != "/a" || inventory.Endpoints[1].Path != "/z" {
		t.Fatalf("endpoints are not deterministically ordered: %#v", inventory.Endpoints)
	}
}

func findEndpoint(t *testing.T, inventory *Inventory, path, method string) Endpoint {
	t.Helper()
	for _, endpoint := range inventory.Endpoints {
		if endpoint.Path == path && endpoint.Method == method {
			return endpoint
		}
	}
	t.Fatalf("endpoint %s %s not found", method, path)
	return Endpoint{}
}

func hasCandidate(findings []Candidate, checkID string) bool {
	for _, finding := range findings {
		if finding.CheckID == checkID {
			return true
		}
	}
	return false
}

func TestParseTreatsEmptySecurityRequirementAsAnonymousAlternative(t *testing.T) {
	spec := []byte(`openapi: 3.1.0
info:
  title: Optional authentication
security:
  - {}
  - bearerAuth: []
components:
  securitySchemes:
    bearerAuth:
      type: http
      scheme: bearer
paths:
  /admin/secrets:
    get:
      responses:
        "200":
          description: OK
`)
	inventory, err := Parse(spec)
	if err != nil {
		t.Fatal(err)
	}
	endpoint := findEndpoint(t, inventory, "/admin/secrets", "GET")
	if !endpoint.SecurityDeclared || endpoint.AuthRequired {
		t.Fatalf("empty security alternative must permit anonymous access: %#v", endpoint)
	}
	if !hasCandidate(inventory.Findings, "api.sensitive_operation.anonymous") {
		t.Fatalf("expected anonymous-access candidate, got %#v", inventory.Findings)
	}
}

func TestRepositoryOpenAPIExampleParses(t *testing.T) {
	specPath := filepath.Join("..", "..", "configs", "openapi.example.yaml")
	data, err := os.ReadFile(specPath)
	if err != nil {
		t.Fatal(err)
	}
	inventory, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if inventory.EndpointCount != 4 {
		t.Fatalf("expected four example operations, got %d", inventory.EndpointCount)
	}
	if len(inventory.Findings) != 1 || inventory.Findings[0].CheckID != "api.sensitive_operation.anonymous" {
		t.Fatalf("unexpected example candidates: %#v", inventory.Findings)
	}
}

// TestSchemaAnalysisResolvesBoundedLocalReferencesAndFlagsSensitiveProperties checks
// metadata-only request and response candidates through local JSON Pointer references.
func TestSchemaAnalysisResolvesBoundedLocalReferencesAndFlagsSensitiveProperties(t *testing.T) {
	spec := []byte(`openapi: 3.1.0
info:
  title: Schema review
security:
  - bearerAuth: []
components:
  securitySchemes:
    bearerAuth:
      type: http
      scheme: bearer
  schemas:
    Envelope:
      type: object
      properties:
        profile:
          $ref: '#/components/schemas/Profile'
    Profile:
      type: object
      properties:
        access_token:
          type: string
          example: NEVER_STORE_THIS_EXAMPLE
        nested:
          $ref: '#/components/schemas/Nested'
    Nested:
      type: object
      properties:
        password:
          type: string
    Result:
      type: object
      properties:
        refresh_token:
          type: string
paths:
  /profile:
    post:
      requestBody:
        content:
          application/json:
            schema:
              $ref: '#/components/schemas/Envelope'
      responses:
        "200":
          description: OK
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Result'
`)
	inventory, err := Parse(spec)
	if err != nil {
		t.Fatal(err)
	}
	endpoint := findEndpoint(t, inventory, "/profile", "POST")
	if len(endpoint.SchemaFindings) != 3 {
		t.Fatalf("expected nested request and response sensitive fields, got %#v", endpoint.SchemaFindings)
	}
	if !hasCandidate(inventory.Findings, "api.schema.sensitive_request_property") ||
		!hasCandidate(inventory.Findings, "api.schema.sensitive_response_property") {
		t.Fatalf("expected request and response schema candidates, got %#v", inventory.Findings)
	}
	encoded := fmt.Sprintf("%#v", inventory)
	if strings.Contains(encoded, "NEVER_STORE_THIS_EXAMPLE") {
		t.Fatal("schema example leaked into inventory")
	}
}

func TestSchemaAnalysisBoundsRecursiveReferencesAndIgnoresRemoteReferences(t *testing.T) {
	spec := []byte(`openapi: 3.1.0
info:
  title: Recursive schemas
paths:
  /recursive:
    get:
      responses:
        "200":
          description: OK
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Node'
components:
  schemas:
    Node:
      type: object
      properties:
        password:
          type: string
        child:
          $ref: '#/components/schemas/Node'
        remote:
          $ref: https://example.invalid/schema.json
`)
	inventory, err := Parse(spec)
	if err != nil {
		t.Fatal(err)
	}
	endpoint := findEndpoint(t, inventory, "/recursive", "GET")
	if len(endpoint.SchemaFindings) != 1 || endpoint.SchemaFindings[0].PropertyPath != "password" {
		t.Fatalf("recursive schema was not safely bounded or remote ref was followed: %#v", endpoint.SchemaFindings)
	}
}

func TestResolveLocalRefRejectsExternalAndInvalidPointers(t *testing.T) {
	w := &schemaWalker{document: map[string]any{"components": map[string]any{"schemas": map[string]any{"A/B": map[string]any{"type": "string"}}}}}
	if _, _, ok := w.resolveLocalRef("https://example.invalid/schema.json"); ok {
		t.Fatal("external reference unexpectedly resolved")
	}
	if _, _, ok := w.resolveLocalRef("#/components/schemas/missing"); ok {
		t.Fatal("missing local pointer unexpectedly resolved")
	}
	if _, _, ok := w.resolveLocalRef("#/components/schemas/A~1B"); !ok {
		t.Fatal("escaped JSON Pointer segment did not resolve")
	}
}

func TestSchemaAnalysisRespectsReadOnlyAndWriteOnlyFlags(t *testing.T) {
	spec := []byte(`openapi: 3.1.0
info:
  title: Property direction
security:
  - bearerAuth: []
components:
  securitySchemes:
    bearerAuth:
      type: http
      scheme: bearer
  schemas:
    Input:
      type: object
      properties:
        serverSecret:
          type: string
          readOnly: true
        accessToken:
          type: string
    Output:
      type: object
      properties:
        password:
          type: string
          writeOnly: true
        privateKey:
          type: string
paths:
  /direction:
    post:
      requestBody:
        content:
          application/json:
            schema:
              $ref: '#/components/schemas/Input'
      responses:
        "200":
          description: OK
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Output'
`)
	inventory, err := Parse(spec)
	if err != nil {
		t.Fatal(err)
	}
	endpoint := findEndpoint(t, inventory, "/direction", "POST")
	if len(endpoint.SchemaFindings) != 2 {
		t.Fatalf("expected only directionally relevant sensitive fields, got %#v", endpoint.SchemaFindings)
	}
	for _, finding := range endpoint.SchemaFindings {
		if finding.PropertyName == "serverSecret" || finding.PropertyName == "password" {
			t.Fatalf("readOnly/writeOnly property was incorrectly flagged: %#v", finding)
		}
	}
}


func TestParseResolvesLocalComponentParameterRequestBodyAndResponseRefs(t *testing.T) {
	spec := []byte(`openapi: 3.1.0
info:
  title: Component references
security:
  - bearerAuth: []
components:
  securitySchemes:
    bearerAuth:
      type: http
      scheme: bearer
  parameters:
    ItemID:
      name: itemId
      in: path
      required: true
      schema:
        type: string
  requestBodies:
    Update:
      required: true
      content:
        application/json:
          schema:
            $ref: '#/components/schemas/UpdateInput'
  responses:
    Item:
      description: Item response
      content:
        application/json:
          schema:
            $ref: '#/components/schemas/ItemOutput'
  schemas:
    UpdateInput:
      type: object
      properties:
        accessToken:
          type: string
    ItemOutput:
      type: object
      properties:
        privateKey:
          type: string
paths:
  /items/{itemId}:
    parameters:
      - $ref: '#/components/parameters/ItemID'
    patch:
      requestBody:
        $ref: '#/components/requestBodies/Update'
      responses:
        "200":
          $ref: '#/components/responses/Item'
`)
	inventory, err := Parse(spec)
	if err != nil {
		t.Fatal(err)
	}
	endpoint := findEndpoint(t, inventory, "/items/{itemId}", "PATCH")
	if len(endpoint.Parameters) != 1 || endpoint.Parameters[0].Name != "itemId" || !endpoint.Parameters[0].Required {
		t.Fatalf("local parameter reference was not resolved: %#v", endpoint.Parameters)
	}
	if endpoint.RequestBody == nil || !endpoint.RequestBody.Required || len(endpoint.RequestBody.Content) != 1 {
		t.Fatalf("local requestBody reference was not resolved: %#v", endpoint.RequestBody)
	}
	if len(endpoint.SchemaFindings) != 2 {
		t.Fatalf("request/response schemas behind component references were not analyzed: %#v", endpoint.SchemaFindings)
	}
	if !hasCandidate(inventory.Findings, "api.schema.sensitive_request_property") ||
		!hasCandidate(inventory.Findings, "api.schema.sensitive_response_property") {
		t.Fatalf("expected schema candidates through component references: %#v", inventory.Findings)
	}
}

func TestResolveLocalObjectRejectsReferenceCycles(t *testing.T) {
	document := map[string]any{"components": map[string]any{"parameters": map[string]any{
		"A": map[string]any{"$ref": "#/components/parameters/B"},
		"B": map[string]any{"$ref": "#/components/parameters/A"},
	}}}
	if resolveLocalObject(map[string]any{"$ref": "#/components/parameters/A"}, document) != nil {
		t.Fatal("cyclic component reference unexpectedly resolved")
	}
}
