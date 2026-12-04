package openapi

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"unicode"

	"gopkg.in/yaml.v3"
)

const (
	MaxSpecBytes  = 5 << 20
	MaxOperations = 5000
)

var (
	ErrInvalidSpec        = errors.New("invalid OpenAPI specification")
	ErrUnsupportedVersion = errors.New("unsupported OpenAPI version")
)

type Inventory struct {
	OpenAPIVersion  string           `json:"openapi_version"`
	Title           string           `json:"title,omitempty"`
	SpecSHA256      string           `json:"spec_sha256"`
	EndpointCount   int              `json:"endpoint_count"`
	SecuritySchemes []SecurityScheme `json:"security_schemes,omitempty"`
	Endpoints       []Endpoint       `json:"endpoints"`
	Findings        []Candidate      `json:"findings,omitempty"`
}

type SecurityScheme struct {
	Name          string `json:"name"`
	Type          string `json:"type"`
	Scheme        string `json:"scheme,omitempty"`
	In            string `json:"in,omitempty"`
	ParameterName string `json:"parameter_name,omitempty"`
}

type Endpoint struct {
	Path             string          `json:"path"`
	Method           string          `json:"method"`
	OperationID      string          `json:"operation_id,omitempty"`
	Tags             []string        `json:"tags,omitempty"`
	Parameters       []Parameter     `json:"parameters,omitempty"`
	RequestBody      *RequestBody    `json:"request_body,omitempty"`
	ResponseCodes    []string        `json:"response_codes,omitempty"`
	SecurityDeclared bool            `json:"security_declared"`
	AuthRequired     bool            `json:"auth_required"`
	SecuritySchemes  []string        `json:"security_schemes,omitempty"`
	SchemaFindings   []SchemaFinding `json:"schema_findings,omitempty"`
}

type Parameter struct {
	Name       string `json:"name"`
	In         string `json:"in"`
	Required   bool   `json:"required"`
	SchemaType string `json:"schema_type,omitempty"`
	SchemaRef  string `json:"schema_ref,omitempty"`
}

type RequestBody struct {
	Required bool          `json:"required"`
	Content  []MediaSchema `json:"content,omitempty"`
}

type MediaSchema struct {
	MediaType  string `json:"media_type"`
	SchemaType string `json:"schema_type,omitempty"`
	SchemaRef  string `json:"schema_ref,omitempty"`
}

type Mapping struct {
	Framework string `json:"framework"`
	ID        string `json:"id"`
	Name      string `json:"name"`
	Guidance  string `json:"mapping_guidance"`
	Reference string `json:"reference_url"`
}

type Candidate struct {
	ID          string    `json:"id"`
	CheckID     string    `json:"check_id"`
	Severity    string    `json:"severity"`
	Confidence  string    `json:"confidence"`
	Path        string    `json:"path"`
	Method      string    `json:"method"`
	Title       string    `json:"title"`
	Description string    `json:"description"`
	Mappings    []Mapping `json:"mappings,omitempty"`
}

var operationMethods = []string{"get", "put", "post", "delete", "options", "head", "patch", "trace"}

var sensitiveTerms = []string{
	"admin", "auth", "login", "logout", "register", "password", "reset",
	"payment", "billing", "transfer", "role", "permission", "token",
	"credential", "user", "account", "secret", "api_key", "api-key", "apikey",
}

// Parse imports an OpenAPI 3.0, 3.1, or 3.2 document into a bounded metadata
// inventory. It never resolves $ref values or performs network requests.
func Parse(data []byte) (*Inventory, error) {
	if len(data) == 0 || len(data) > MaxSpecBytes {
		return nil, fmt.Errorf("%w: specification size is empty or exceeds %d bytes", ErrInvalidSpec, MaxSpecBytes)
	}
	var document map[string]any
	if err := yaml.Unmarshal(data, &document); err != nil {
		return nil, fmt.Errorf("%w: could not decode YAML/JSON", ErrInvalidSpec)
	}
	if document == nil {
		return nil, ErrInvalidSpec
	}

	version := stringValue(document["openapi"])
	if !supportedVersion(version) {
		return nil, ErrUnsupportedVersion
	}
	paths, ok := objectValue(document["paths"])
	if !ok {
		return nil, fmt.Errorf("%w: paths object is required", ErrInvalidSpec)
	}

	globalSecurity, globalSecurityDeclared := document["security"]
	if globalSecurityDeclared {
		if globalSecurity == nil {
			return nil, fmt.Errorf("%w: security must be an array", ErrInvalidSpec)
		}
		if _, _, err := securityNames(globalSecurity); err != nil {
			return nil, err
		}
	}

	inventory := &Inventory{
		OpenAPIVersion: version,
		Title:          safeText(stringValue(object(document["info"])["title"]), 200),
	}
	sum := sha256.Sum256(data)
	inventory.SpecSHA256 = hex.EncodeToString(sum[:])
	inventory.SecuritySchemes = parseSecuritySchemes(document)

	pathNames := make([]string, 0, len(paths))
	for path := range paths {
		pathNames = append(pathNames, path)
	}
	sort.Strings(pathNames)

	for _, path := range pathNames {
		if !strings.HasPrefix(path, "/") || len(path) > 2048 {
			return nil, fmt.Errorf("%w: invalid path key", ErrInvalidSpec)
		}
		pathItem, ok := objectValue(paths[path])
		if !ok {
			continue
		}
		pathParameters := pathItem["parameters"]
		for _, method := range operationMethods {
			rawOperation, exists := pathItem[method]
			if !exists {
				continue
			}
			operation, ok := objectValue(rawOperation)
			if !ok {
				return nil, fmt.Errorf("%w: operation for %s %s must be an object", ErrInvalidSpec, strings.ToUpper(method), path)
			}
			if len(inventory.Endpoints) >= MaxOperations {
				return nil, fmt.Errorf("%w: operation count exceeds %d", ErrInvalidSpec, MaxOperations)
			}

			parameters, err := parseParameters(document, pathParameters, operation["parameters"])
			if err != nil {
				return nil, err
			}
			securityValue := globalSecurity
			securityDeclared := globalSecurityDeclared
			if operationSecurity, exists := operation["security"]; exists {
				securityValue = operationSecurity
				securityDeclared = true
				if operationSecurity == nil {
					return nil, fmt.Errorf("%w: operation security must be an array", ErrInvalidSpec)
				}
			}
			security, authRequired, err := securityNames(securityValue)
			if err != nil {
				return nil, err
			}
			endpoint := Endpoint{
				Path:             path,
				Method:           strings.ToUpper(method),
				OperationID:      safeText(stringValue(operation["operationId"]), 200),
				Tags:             stringList(operation["tags"], 50, 100),
				Parameters:       parameters,
				RequestBody:      parseRequestBody(operation["requestBody"], document),
				ResponseCodes:    sortedKeys(object(operation["responses"])),
				SecurityDeclared: securityDeclared,
				AuthRequired:     authRequired,
				SecuritySchemes:  security,
				SchemaFindings:   analyzeEndpointSchemas(document, operation),
			}
			inventory.Endpoints = append(inventory.Endpoints, endpoint)
			inventory.Findings = append(inventory.Findings, candidatesFor(endpoint)...)
			inventory.Findings = append(inventory.Findings, schemaCandidates(endpoint)...)
		}
	}
	inventory.EndpointCount = len(inventory.Endpoints)
	return inventory, nil
}

func supportedVersion(version string) bool {
	return strings.HasPrefix(version, "3.0.") ||
		strings.HasPrefix(version, "3.1.") ||
		strings.HasPrefix(version, "3.2.")
}

func parseSecuritySchemes(document map[string]any) []SecurityScheme {
	components := object(document["components"])
	schemes, ok := objectValue(components["securitySchemes"])
	if !ok {
		return nil
	}
	names := sortedKeys(schemes)
	out := make([]SecurityScheme, 0, len(names))
	for _, name := range names {
		definition := object(schemes[name])
		out = append(out, SecurityScheme{
			Name:          safeText(name, 128),
			Type:          safeText(stringValue(definition["type"]), 64),
			Scheme:        safeText(stringValue(definition["scheme"]), 64),
			In:            safeText(stringValue(definition["in"]), 32),
			ParameterName: safeText(stringValue(definition["name"]), 128),
		})
	}
	return out
}

func parseParameters(document map[string]any, groups ...any) ([]Parameter, error) {
	byIdentity := make(map[string]Parameter)
	for _, group := range groups {
		if group == nil {
			continue
		}
		values, ok := group.([]any)
		if !ok {
			return nil, fmt.Errorf("%w: parameters must be an array", ErrInvalidSpec)
		}
		for _, value := range values {
			rawParameter, ok := objectValue(value)
			if !ok {
				return nil, fmt.Errorf("%w: parameter must be an object", ErrInvalidSpec)
			}
			parameter := rawParameter
			if stringValue(rawParameter["$ref"]) != "" {
				parameter = resolveLocalObject(value, document)
				if parameter == nil {
					continue
				}
			}
			name := safeText(stringValue(parameter["name"]), 128)
			location := strings.ToLower(safeText(stringValue(parameter["in"]), 32))
			if name == "" || (location != "query" && location != "path" && location != "header" && location != "cookie") {
				continue
			}
			schemaType, schemaRef := schemaSummary(parameter["schema"])
			identity := location + "\x00" + name
			required := boolValue(parameter["required"]) || location == "path"
			byIdentity[identity] = Parameter{
				Name: name, In: location, Required: required,
				SchemaType: schemaType, SchemaRef: schemaRef,
			}
		}
	}
	out := make([]Parameter, 0, len(byIdentity))
	for _, parameter := range byIdentity {
		out = append(out, parameter)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].In == out[j].In {
			return out[i].Name < out[j].Name
		}
		return out[i].In < out[j].In
	})
	return out, nil
}

func parseRequestBody(value any, document map[string]any) *RequestBody {
	body := resolveLocalObject(value, document)
	if body == nil {
		return nil
	}
	content, ok := objectValue(body["content"])
	if !ok {
		return &RequestBody{Required: boolValue(body["required"])}
	}
	mediaTypes := sortedKeys(content)
	result := &RequestBody{Required: boolValue(body["required"])}
	for _, mediaType := range mediaTypes {
		media := object(content[mediaType])
		schemaType, schemaRef := schemaSummary(media["schema"])
		result.Content = append(result.Content, MediaSchema{
			MediaType:  safeText(mediaType, 128),
			SchemaType: schemaType,
			SchemaRef:  schemaRef,
		})
	}
	return result
}

func schemaSummary(value any) (string, string) {
	schema := object(value)
	typeName := ""
	switch raw := schema["type"].(type) {
	case string:
		typeName = safeText(raw, 64)
	case []any:
		types := make([]string, 0, len(raw))
		for _, item := range raw {
			if value := safeText(stringValue(item), 64); value != "" {
				types = append(types, value)
			}
		}
		sort.Strings(types)
		typeName = strings.Join(types, "|")
	}
	ref := stringValue(schema["$ref"])
	if !strings.HasPrefix(ref, "#/") || len(ref) > 512 {
		ref = ""
	}
	return typeName, ref
}

func securityNames(value any) ([]string, bool, error) {
	if value == nil {
		return nil, false, nil
	}
	requirements, ok := value.([]any)
	if !ok {
		return nil, false, fmt.Errorf("%w: security must be an array", ErrInvalidSpec)
	}
	set := make(map[string]struct{})
	authRequired := len(requirements) > 0
	for _, requirement := range requirements {
		entry, ok := objectValue(requirement)
		if !ok {
			return nil, false, fmt.Errorf("%w: security requirement must be an object", ErrInvalidSpec)
		}
		// Security Requirement Objects are OR alternatives. An empty object
		// explicitly permits an anonymous alternative, even if another
		// alternative names one or more schemes.
		if len(entry) == 0 {
			authRequired = false
		}
		for name := range entry {
			if safe := safeText(name, 128); safe != "" {
				set[safe] = struct{}{}
			}
		}
	}
	names := make([]string, 0, len(set))
	for name := range set {
		names = append(names, name)
	}
	sort.Strings(names)
	return names, authRequired, nil
}

func candidatesFor(endpoint Endpoint) []Candidate {
	combined := strings.ToLower(endpoint.Path + " " + endpoint.OperationID)
	sensitive := false
	for _, term := range sensitiveTerms {
		if strings.Contains(combined, term) {
			sensitive = true
			break
		}
	}
	if endpoint.AuthRequired {
		return nil
	}

	checkID := ""
	title := ""
	description := ""
	severity := "medium"
	switch {
	case sensitive && endpoint.SecurityDeclared:
		checkID = "api.sensitive_operation.anonymous"
		title = "Sensitive-looking API operation explicitly permits anonymous access"
		description = "The operation overrides or clears inherited security requirements; confirm anonymous access is intentional."
	case sensitive:
		checkID = "api.sensitive_operation.security_missing"
		title = "Sensitive-looking API operation has no effective security requirement"
		description = "Review whether this operation should require authentication; the OpenAPI document declares no effective security requirement."
	case isMutatingMethod(endpoint.Method) && endpoint.SecurityDeclared:
		checkID = "api.mutating_operation.anonymous"
		title = "Mutating API operation explicitly permits anonymous access"
		description = "The operation has no effective security requirement; confirm unauthenticated state changes are intentional."
		severity = "low"
	case isMutatingMethod(endpoint.Method):
		checkID = "api.mutating_operation.security_missing"
		title = "Mutating API operation has no declared security requirement"
		description = "Review whether this state-changing operation should inherit or declare an authentication requirement."
		severity = "low"
	default:
		return nil
	}
	sum := sha256.Sum256([]byte(checkID + "\x00" + endpoint.Method + "\x00" + endpoint.Path))
	return []Candidate{{
		ID:          "WASP-API-" + hex.EncodeToString(sum[:8]),
		CheckID:     checkID,
		Severity:    severity,
		Confidence:  "low",
		Path:        endpoint.Path,
		Method:      endpoint.Method,
		Title:       title,
		Description: description,
		Mappings:    authorizationMappings(checkID),
	}}
}

func authorizationMappings(checkID string) []Mapping {
	mappings := make([]Mapping, 0, 4)
	if strings.HasPrefix(checkID, "api.sensitive_operation.") {
		mappings = append(mappings,
			Mapping{
				Framework: "OWASP API Security Top 10 (2023)",
				ID:        "API2:2023",
				Name:      "Broken Authentication",
				Guidance:  "related-review-reference",
				Reference: "https://api-security.owasp.org/editions/2023/en/0xa2-broken-authentication/",
			},
			Mapping{
				Framework: "OWASP API Security Top 10 (2023)",
				ID:        "API5:2023",
				Name:      "Broken Function Level Authorization",
				Guidance:  "related-review-reference",
				Reference: "https://api-security.owasp.org/editions/2023/en/0xa5-broken-function-level-authorization/",
			},
			Mapping{
				Framework: "CWE",
				ID:        "CWE-306",
				Name:      "Missing Authentication for Critical Functionality",
				Guidance:  "allowed",
				Reference: "https://cwe.mitre.org/data/definitions/306.html",
			},
		)
	}
	mappings = append(mappings, Mapping{
		Framework: "CWE",
		ID:        "CWE-862",
		Name:      "Missing Authorization",
		Guidance:  "allowed-with-review",
		Reference: "https://cwe.mitre.org/data/definitions/862.html",
	})
	return mappings
}

func isMutatingMethod(method string) bool {
	switch method {
	case "POST", "PUT", "PATCH", "DELETE":
		return true
	default:
		return false
	}
}

func stringList(value any, maxItems, maxLength int) []string {
	values, ok := value.([]any)
	if !ok {
		return nil
	}
	set := make(map[string]struct{})
	for _, item := range values {
		if text := safeText(stringValue(item), maxLength); text != "" {
			set[text] = struct{}{}
		}
		if len(set) >= maxItems {
			break
		}
	}
	out := make([]string, 0, len(set))
	for text := range set {
		out = append(out, text)
	}
	sort.Strings(out)
	return out
}

func sortedKeys(values map[string]any) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func object(value any) map[string]any {
	result, _ := value.(map[string]any)
	return result
}

func objectValue(value any) (map[string]any, bool) {
	result, ok := value.(map[string]any)
	return result, ok
}

func stringValue(value any) string {
	result, _ := value.(string)
	return result
}

func boolValue(value any) bool {
	result, _ := value.(bool)
	return result
}

func safeText(value string, maxLength int) string {
	value = strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, value))
	runes := []rune(value)
	if len(runes) > maxLength {
		value = string(runes[:maxLength])
	}
	return value
}
