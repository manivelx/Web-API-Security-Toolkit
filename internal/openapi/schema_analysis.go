package openapi

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

const (
	maxSchemaDepth = 24
	maxSchemaNodes = 10000
)

type SchemaFinding struct {
	Location     string `json:"location"`
	MediaType    string `json:"media_type,omitempty"`
	StatusCode   string `json:"status_code,omitempty"`
	PropertyPath string `json:"property_path"`
	PropertyName string `json:"property_name"`
	Signal       string `json:"signal"`
}

type schemaWalker struct {
	document map[string]any
	visited  map[string]bool
	nodes    int
	findings map[string]SchemaFinding
}

// analyzeEndpointSchemas inspects only schema structure and property names.
// It never records examples, descriptions, defaults, or user-supplied values.
func analyzeEndpointSchemas(document map[string]any, operation map[string]any) []SchemaFinding {
	w := &schemaWalker{
		document: document,
		visited:  make(map[string]bool),
		findings: make(map[string]SchemaFinding),
	}
	if body := resolveLocalObject(operation["requestBody"], document); body != nil {
		content, _ := objectValue(body["content"])
		for _, mediaType := range sortedKeys(content) {
			media, _ := objectValue(content[mediaType])
			w.walk(media["schema"], "request", mediaType, "", "", 0)
		}
	}
	responses, _ := objectValue(operation["responses"])
	for _, status := range sortedKeys(responses) {
		response := resolveLocalObject(responses[status], document)
		content, _ := objectValue(response["content"])
		for _, mediaType := range sortedKeys(content) {
			media, _ := objectValue(content[mediaType])
			w.walk(media["schema"], "response", mediaType, status, "", 0)
		}
	}
	out := make([]SchemaFinding, 0, len(w.findings))
	for _, finding := range w.findings {
		out = append(out, finding)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Location != b.Location {
			return a.Location < b.Location
		}
		if a.StatusCode != b.StatusCode {
			return a.StatusCode < b.StatusCode
		}
		if a.MediaType != b.MediaType {
			return a.MediaType < b.MediaType
		}
		return a.PropertyPath < b.PropertyPath
	})
	return out
}

func (w *schemaWalker) walk(value any, location, mediaType, status, prefix string, depth int) {
	if depth > maxSchemaDepth || w.nodes >= maxSchemaNodes {
		return
	}
	w.nodes++
	schema, ok := objectValue(value)
	if !ok {
		return
	}
	if ref := stringValue(schema["$ref"]); ref != "" {
		if resolved, key, ok := w.resolveLocalRef(ref); ok && !w.visited[key] {
			w.visited[key] = true
			w.walk(resolved, location, mediaType, status, prefix, depth+1)
			delete(w.visited, key)
		}
	}
	properties, _ := objectValue(schema["properties"])
	for _, name := range sortedKeys(properties) {
		property, _ := objectValue(properties[name])
		propertyPath := name
		if prefix != "" {
			propertyPath = prefix + "." + name
		}
		shouldFlag := isSensitiveProperty(name)
		if location == "request" && boolValue(property["readOnly"]) {
			shouldFlag = false
		}
		if location == "response" && boolValue(property["writeOnly"]) {
			shouldFlag = false
		}
		if shouldFlag {
			signal := "sensitive_request_property"
			if location == "response" {
				signal = "sensitive_response_property"
			}
			finding := SchemaFinding{
				Location: location, MediaType: safeText(mediaType, 128),
				StatusCode: safeText(status, 16), PropertyPath: safeText(propertyPath, 256),
				PropertyName: safeText(name, 128), Signal: signal,
			}
			key := signal + "\x00" + finding.MediaType + "\x00" + finding.StatusCode + "\x00" + finding.PropertyPath
			w.findings[key] = finding
		}
		w.walk(property, location, mediaType, status, propertyPath, depth+1)
	}
	if items, exists := schema["items"]; exists {
		w.walk(items, location, mediaType, status, prefix+"[]", depth+1)
	}
	if additional, ok := objectValue(schema["additionalProperties"]); ok {
		w.walk(additional, location, mediaType, status, prefix+".*", depth+1)
	}
	for _, keyword := range []string{"allOf", "oneOf", "anyOf"} {
		if variants, ok := schema[keyword].([]any); ok {
			for i, variant := range variants {
				w.walk(variant, location, mediaType, status, prefix+"."+keyword+"["+strconv.Itoa(i)+"]", depth+1)
			}
		}
	}
}

func (w *schemaWalker) resolveLocalRef(ref string) (any, string, bool) {
	if len(ref) < 3 || len(ref) > 512 || !strings.HasPrefix(ref, "#/") {
		return nil, "", false
	}
	current := any(w.document)
	parts := strings.Split(strings.TrimPrefix(ref, "#/"), "/")
	for _, part := range parts {
		part = strings.ReplaceAll(strings.ReplaceAll(part, "~1", "/"), "~0", "~")
		switch node := current.(type) {
		case map[string]any:
			var exists bool
			current, exists = node[part]
			if !exists {
				return nil, "", false
			}
		case []any:
			index, err := strconv.Atoi(part)
			if err != nil || index < 0 || index >= len(node) {
				return nil, "", false
			}
			current = node[index]
		default:
			return nil, "", false
		}
	}
	return current, ref, true
}

func isSensitiveProperty(name string) bool {
	var normalizedBuilder strings.Builder
	for i, r := range name {
		if unicode.IsUpper(r) && i > 0 {
			normalizedBuilder.WriteByte('_')
		}
		normalizedBuilder.WriteRune(unicode.ToLower(r))
	}
	normalized := normalizedBuilder.String()
	normalized = strings.NewReplacer("-", "_", ".", "_", " ", "_").Replace(normalized)
	parts := strings.FieldsFunc(normalized, func(r rune) bool { return r == '_' })
	joined := strings.Join(parts, "_")
	switch joined {
	case "password", "passwd", "passphrase", "secret", "client_secret",
		"token", "access_token", "refresh_token", "id_token", "api_key",
		"apikey", "authorization", "ssn", "social_security_number",
		"credit_card", "card_number", "cvv", "cvc", "private_key":
		return true
	default:
		return false
	}
}

func schemaCandidates(endpoint Endpoint) []Candidate {
	request, response := false, false
	for _, finding := range endpoint.SchemaFindings {
		if finding.Location == "request" {
			request = true
		}
		if finding.Location == "response" {
			response = true
		}
	}
	var out []Candidate
	if request {
		out = append(out, newSchemaCandidate(endpoint, "api.schema.sensitive_request_property",
			"Request schema contains a sensitive property",
			"Review whether this property is intentionally writable, protected by object/property-level authorization, and excluded from unintended mass assignment. The schema name alone does not establish exploitability."))
	}
	if response {
		out = append(out, newSchemaCandidate(endpoint, "api.schema.sensitive_response_property",
			"Response schema contains a sensitive property",
			"Review whether this property is appropriate for every caller and whether object/property-level authorization and response filtering are enforced at runtime. The schema name alone does not establish data exposure."))
	}
	return out
}

func newSchemaCandidate(endpoint Endpoint, checkID, title, description string) Candidate {
	sum := sha256.Sum256([]byte(checkID + "\x00" + endpoint.Method + "\x00" + endpoint.Path))
	mappings := []Mapping{{
		Framework: "OWASP API Security Top 10 (2023)", ID: "API3:2023",
		Name:      "Broken Object Property Level Authorization",
		Guidance:  "related-review-reference",
		Reference: "https://api-security.owasp.org/editions/2023/en/0xa3-broken-object-property-level-authorization/",
	}}
	if strings.HasSuffix(checkID, "sensitive_request_property") {
		mappings = append(mappings, Mapping{
			Framework: "CWE", ID: "CWE-915",
			Name:      "Improperly Controlled Modification of Dynamically-Determined Object Attributes",
			Guidance:  "related-review-reference",
			Reference: "https://cwe.mitre.org/data/definitions/915.html",
		})
	} else {
		mappings = append(mappings, Mapping{
			Framework: "CWE", ID: "CWE-200", Name: "Exposure of Sensitive Information to an Unauthorized Actor",
			Guidance:  "related-review-reference",
			Reference: "https://cwe.mitre.org/data/definitions/200.html",
		})
	}
	return Candidate{
		ID: "WASP-API-" + hex.EncodeToString(sum[:8]), CheckID: checkID,
		Severity: "low", Confidence: "low", Path: endpoint.Path, Method: endpoint.Method,
		Title: title, Description: description, Mappings: mappings,
	}
}


func resolveLocalObject(value any, document map[string]any) map[string]any {
	current, ok := objectValue(value)
	if !ok {
		return nil
	}
	visited := make(map[string]bool)
	walker := schemaWalker{document: document}
	for depth := 0; depth < 16; depth++ {
		ref := stringValue(current["$ref"])
		if ref == "" {
			return current
		}
		resolved, key, ok := walker.resolveLocalRef(ref)
		if !ok || visited[key] {
			return nil
		}
		visited[key] = true
		current, ok = objectValue(resolved)
		if !ok {
			return nil
		}
	}
	return nil
}
