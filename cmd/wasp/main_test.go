package main

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"testing"
	"time"

	"github.com/manivelx/Web-API-Security-Toolkit/internal/evidence"
	"github.com/manivelx/Web-API-Security-Toolkit/internal/findings"
	"github.com/manivelx/Web-API-Security-Toolkit/internal/openapi"
)

func TestRequestCommandPersistsOnlyRedactedMetadata(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Set-Cookie", "session=canary-cookie-secret")
		w.Header().Set("X-Contact", "alice@example.test")
		_, _ = w.Write([]byte("canary-response-body"))
	}))
	defer server.Close()

	_, portText, err := net.SplitHostPort(strings.TrimPrefix(server.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	scopePath := filepath.Join(t.TempDir(), "scope.yaml")
	scopeYAML := fmt.Sprintf(`version: 1
assessment:
  id: cli-evidence-test
  authorization: "Local httptest server"
targets:
  hosts: [localhost]
  schemes: [http]
  ports: [%s]
  methods: [GET, HEAD]
  excluded_paths: []
network:
  allow_private_cidrs: ["127.0.0.0/8", "::1/128"]
  deny_cidrs: ["169.254.0.0/16"]
limits:
  max_requests: 2
  requests_per_second: 10
  burst: 2
  request_timeout: 2s
  total_timeout: 5s
  max_response_bytes: 1024
  max_redirects: 0
mode:
  passive: true
  active: false
  allow_state_changing: false
`, portText)
	if err := os.WriteFile(scopePath, []byte(scopeYAML), 0600); err != nil {
		t.Fatal(err)
	}
	evidenceDir := filepath.Join(t.TempDir(), "evidence")
	target := fmt.Sprintf("http://localhost:%s/item?api_key=canary-query-secret", portText)

	if err := run([]string{"request", "--scope", scopePath, "--evidence-dir", evidenceDir, target}); err != nil {
		t.Fatal(err)
	}

	entries, err := os.ReadDir(evidenceDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("expected one evidence record, found %d", len(entries))
	}
	ref := strings.TrimSuffix(entries[0].Name(), ".json")
	record, err := (evidence.Store{Directory: evidenceDir}).Read(ref)
	if err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"evidence", "show", "--dir", evidenceDir, ref}); err != nil {
		t.Fatalf("evidence show command failed: %v", err)
	}
	encoded, err := os.ReadFile(filepath.Join(evidenceDir, entries[0].Name()))
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"canary-query-secret", "canary-cookie-secret", "alice@example.test", "canary-response-body"} {
		if strings.Contains(string(encoded), secret) {
			t.Fatalf("persisted evidence contains %q: %s", secret, encoded)
		}
	}
	if record.ResponseBodySize != int64(len("canary-response-body")) {
		t.Fatalf("response size metadata mismatch: %d", record.ResponseBodySize)
	}
}

func TestEvidenceShowRejectsUnknownReference(t *testing.T) {
	err := run([]string{"evidence", "show", "--dir", t.TempDir(), strings.Repeat("0", 64)})
	if err == nil {
		t.Fatal("expected unknown evidence reference to be rejected")
	}
}

func TestRunOpenAPIWritesPrivateInventoryWithoutOverwriting(t *testing.T) {
	directory := t.TempDir()
	specPath := filepath.Join(directory, "spec.yaml")
	outputPath := filepath.Join(directory, "inventory.json")
	spec := []byte(`openapi: 3.1.0
info:
  title: CLI test API
paths:
  /health:
    get:
      responses:
        "200":
          description: OK
`)
	if err := os.WriteFile(specPath, spec, 0600); err != nil {
		t.Fatal(err)
	}

	if err := runOpenAPI([]string{"inventory", "--file", specPath, "--out", outputPath}); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(outputPath)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
		t.Fatalf("inventory permissions = %o, want 600", info.Mode().Perm())
	}
	encoded, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatal(err)
	}
	var inventory openapi.Inventory
	if err := json.Unmarshal(encoded, &inventory); err != nil {
		t.Fatal(err)
	}
	if inventory.EndpointCount != 1 || inventory.Endpoints[0].Path != "/health" {
		t.Fatalf("unexpected CLI inventory: %#v", inventory)
	}
	if err := runOpenAPI([]string{"inventory", "--file", specPath, "--out", outputPath}); err == nil {
		t.Fatal("CLI overwrote an existing inventory file")
	}
}

func TestActiveCompareObjectUsesTwoEnvCredentialsAndStoresNoSecrets(t *testing.T) {
	const ownerToken = "owner-canary-token-123"
	const otherToken = "other-canary-token-456"
	ownerEnv := "WASP_TEST_OWNER_TOKEN"
	otherEnv := "WASP_TEST_OTHER_TOKEN"
	t.Setenv(ownerEnv, ownerToken)
	t.Setenv(otherEnv, otherToken)

	var requests int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if r.Method != http.MethodGet {
			t.Errorf("unexpected method %q", r.Method)
		}
		if r.Header.Get("Authorization") != "Bearer "+ownerToken &&
			r.Header.Get("Authorization") != "Bearer "+otherToken {
			t.Errorf("unexpected or missing identity credential")
		}
		w.Header().Set("Set-Cookie", "session=active-canary-cookie")
		_, _ = w.Write([]byte("same-private-object-representation"))
	}))
	defer server.Close()

	_, portText, err := net.SplitHostPort(strings.TrimPrefix(server.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	scopePath := filepath.Join(t.TempDir(), "active-scope.yaml")
	scopeYAML := fmt.Sprintf(`version: 1
assessment:
  id: local-active-lab
  authorization: "Operator-owned local lab"
targets:
  hosts: [localhost]
  schemes: [http]
  ports: [%s]
  methods: [GET]
  excluded_paths: []
network:
  allow_private_cidrs: ["127.0.0.0/8", "::1/128"]
  deny_cidrs: ["169.254.0.0/16"]
limits:
  max_requests: 2
  requests_per_second: 10
  burst: 2
  request_timeout: 2s
  total_timeout: 5s
  max_response_bytes: 1024
  max_redirects: 0
mode:
  passive: true
  active: true
  allow_state_changing: false
`, portText)
	if err := os.WriteFile(scopePath, []byte(scopeYAML), 0600); err != nil {
		t.Fatal(err)
	}
	evidenceDir := filepath.Join(t.TempDir(), "evidence")
	findingsDir := filepath.Join(t.TempDir(), "findings")
	target := fmt.Sprintf("http://localhost:%s/api/resource/explicit-7", portText)

	if err := run([]string{
		"active", "compare-object",
		"--scope", scopePath,
		"--url", target,
		"--owner-token-env", ownerEnv,
		"--other-token-env", otherEnv,
		"--evidence-dir", evidenceDir,
		"--findings-dir", findingsDir,
		"--confirm-authorized-lab",
	}); err != nil {
		t.Fatal(err)
	}
	if requests != 2 {
		t.Fatalf("expected exactly two requests, got %d", requests)
	}
	entries, err := os.ReadDir(evidenceDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("expected two metadata evidence records, got %d", len(entries))
	}
	storedFindings, err := (findings.Store{Directory: findingsDir}).List()
	if err != nil {
		t.Fatal(err)
	}
	if len(storedFindings) != 1 || storedFindings[0].Status != findings.StatusCandidate || len(storedFindings[0].EvidenceRefs) != 2 {
		t.Fatalf("active comparison should persist one candidate linked to both evidence records: %#v", storedFindings)
	}
	for _, entry := range entries {
		encoded, err := os.ReadFile(filepath.Join(evidenceDir, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		for _, secret := range []string{ownerToken, otherToken, "active-canary-cookie", "same-private-object-representation"} {
			if strings.Contains(string(encoded), secret) {
				t.Fatalf("evidence persisted sensitive canary %q", secret)
			}
		}
	}
}

func TestActiveCompareObjectRequiresActiveScopeAndAcknowledgement(t *testing.T) {
	scopePath := filepath.Join(t.TempDir(), "scope.yaml")
	scopeYAML := `version: 1
assessment:
  id: passive-only
  authorization: "Local test"
targets:
  hosts: [localhost]
  schemes: [http]
  ports: [3000]
  methods: [GET]
  excluded_paths: []
network:
  allow_private_cidrs: ["127.0.0.0/8"]
  deny_cidrs: ["169.254.0.0/16"]
limits:
  max_requests: 2
  requests_per_second: 1
  burst: 1
  request_timeout: 2s
  total_timeout: 5s
  max_response_bytes: 1024
  max_redirects: 0
mode:
  passive: true
  active: false
  allow_state_changing: false
`
	if err := os.WriteFile(scopePath, []byte(scopeYAML), 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"active", "compare-object", "--scope", scopePath,
		"--url", "http://localhost:3000/api/resource/7",
		"--owner-token-env", "WASP_OWNER", "--other-token-env", "WASP_OTHER"}
	if err := run(args); err == nil || !strings.Contains(err.Error(), "acknowledgement") {
		t.Fatalf("missing acknowledgement should be rejected first, got %v", err)
	}
	args = append(args, "--confirm-authorized-lab")
	if err := run(args); err == nil || !strings.Contains(err.Error(), "mode.active=true") {
		t.Fatalf("passive-only scope should reject active checks, got %v", err)
	}
}

func TestActiveCompareObjectRejectsOutOfScopeURLAndMissingCredentials(t *testing.T) {
	ownerEnv := "WASP_TEST_MISSING_OWNER"
	otherEnv := "WASP_TEST_MISSING_OTHER"
	t.Setenv(ownerEnv, "")
	t.Setenv(otherEnv, "")

	scopePath := filepath.Join(t.TempDir(), "active-scope.yaml")
	scopeYAML := `version: 1
assessment:
  id: active-gate-test
  authorization: "Local test lab"
targets:
  hosts: [localhost]
  schemes: [http]
  ports: [3000]
  methods: [GET]
  excluded_paths: []
network:
  allow_private_cidrs: ["127.0.0.0/8", "::1/128"]
  deny_cidrs: ["169.254.0.0/16"]
limits:
  max_requests: 2
  requests_per_second: 2
  burst: 2
  request_timeout: 2s
  total_timeout: 5s
  max_response_bytes: 1024
  max_redirects: 0
mode:
  passive: true
  active: true
  allow_state_changing: false
`
	if err := os.WriteFile(scopePath, []byte(scopeYAML), 0600); err != nil {
		t.Fatal(err)
	}
	baseArgs := []string{"active", "compare-object", "--scope", scopePath,
		"--owner-token-env", ownerEnv, "--other-token-env", otherEnv, "--confirm-authorized-lab"}

	outOfScope := append(append([]string{}, baseArgs...), "--url", "http://example.test:3000/api/item/7")
	if err := run(outOfScope); err == nil || !strings.Contains(err.Error(), "outside the configured GET scope") {
		t.Fatalf("out-of-scope URL should be rejected before credential access, got %v", err)
	}
	missingCredentials := append(append([]string{}, baseArgs...), "--url", "http://localhost:3000/api/item/7")
	if err := run(missingCredentials); err == nil || !strings.Contains(err.Error(), "non-empty credentials") {
		t.Fatalf("missing credentials should be rejected before network activity, got %v", err)
	}
}

func TestResolvedCommitPrefersExplicitAndUsesBuildRevisionFallback(t *testing.T) {
	settings := []debug.BuildSetting{{Key: "vcs.revision", Value: "1234567890abcdef1234567890abcdef12345678"}}
	if got := resolvedCommit("abcdef0123456789", settings); got != "abcdef012345" {
		t.Fatalf("explicit commit should be shortened: %q", got)
	}
	if got := resolvedCommit("unknown", settings); got != "1234567890ab" {
		t.Fatalf("expected embedded VCS revision fallback, got %q", got)
	}
	if got := resolvedCommit("unknown", nil); got != "unknown" {
		t.Fatalf("missing build metadata should remain unknown, got %q", got)
	}
}

func TestFindingsTransitionRequiresStoredEvidenceAndManualConfirmation(t *testing.T) {
	findingDir := filepath.Join(t.TempDir(), "findings")
	evidenceDir := filepath.Join(t.TempDir(), "evidence")
	record, err := evidence.NewRecord("GET", "http://localhost:3000/api/item/9", 200, http.Header{}, 10, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	ref, err := (evidence.Store{Directory: evidenceDir}).Write(record)
	if err != nil {
		t.Fatal(err)
	}
	candidate, err := findings.NewCandidate("api.authz.object_access", "Potential object access", "medium", "low",
		"Review object ownership.", "GET", "http://localhost:3000/api/item/9", ref, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (findings.Store{Directory: findingDir}).Write(candidate); err != nil {
		t.Fatal(err)
	}

	base := []string{"findings", "transition", "--dir", findingDir, "--evidence-dir", evidenceDir,
		"--id", candidate.ID, "--status", "validated", "--evidence-ref", ref}
	if err := run(base); err == nil || !strings.Contains(err.Error(), "confirm-manual-review") {
		t.Fatalf("manual confirmation should be required, got %v", err)
	}
	args := append(append([]string{}, base...), "--confirm-manual-review")
	if err := run(args); err != nil {
		t.Fatal(err)
	}
	stored, err := (findings.Store{Directory: findingDir}).Read(candidate.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Status != findings.StatusValidated || stored.Validation == nil || stored.Validation.EvidenceRef != ref {
		t.Fatalf("finding transition was not persisted: %#v", stored)
	}
}

func TestFindingsTransitionRejectsUnknownEvidenceReference(t *testing.T) {
	findingDir := filepath.Join(t.TempDir(), "findings")
	evidenceDir := filepath.Join(t.TempDir(), "evidence")
	candidate, err := findings.NewCandidate("api.authz.object_access", "Potential object access", "medium", "low",
		"Review object ownership.", "GET", "http://localhost:3000/api/item/9", strings.Repeat("a", 64), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (findings.Store{Directory: findingDir}).Write(candidate); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"findings", "transition", "--dir", findingDir, "--evidence-dir", evidenceDir,
		"--id", candidate.ID, "--status", "validated", "--evidence-ref", strings.Repeat("b", 64), "--confirm-manual-review"}); err == nil {
		t.Fatal("transition should reject evidence references absent from the evidence store")
	}
}


func TestFindingsReportCLIWritesMarkdownAndJSONWithoutOverwrite(t *testing.T) {
	findingDir := filepath.Join(t.TempDir(), "findings")
	item, err := findings.NewCandidate("api.authz.object_access", "Potential cross-identity object access",
		"medium", "low", "Review object ownership.", "GET",
		"http://localhost:3000/rest/basket/7", strings.Repeat("a", 64), time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (findings.Store{Directory: findingDir}).Write(item); err != nil {
		t.Fatal(err)
	}

	markdownPath := filepath.Join(t.TempDir(), "report.md")
	if err := run([]string{"findings", "report", "--dir", findingDir, "--format", "markdown", "--out", markdownPath}); err != nil {
		t.Fatal(err)
	}
	markdown, err := os.ReadFile(markdownPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(markdown), item.ID) || !strings.Contains(string(markdown), "Remediation guidance") {
		t.Fatalf("incomplete Markdown report: %s", markdown)
	}
	info, err := os.Stat(markdownPath)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
		t.Fatalf("report permissions = %o, want 600", info.Mode().Perm())
	}
	if err := run([]string{"findings", "report", "--dir", findingDir, "--format", "markdown", "--out", markdownPath}); err == nil {
		t.Fatal("report command overwrote existing file")
	}

	jsonPath := filepath.Join(t.TempDir(), "report.json")
	if err := run([]string{"findings", "report", "--dir", findingDir, "--format", "json", "--out", jsonPath}); err != nil {
		t.Fatal(err)
	}
	encoded, err := os.ReadFile(jsonPath)
	if err != nil {
		t.Fatal(err)
	}
	var report findings.Report
	if err := json.Unmarshal(encoded, &report); err != nil {
		t.Fatal(err)
	}
	if report.FindingCount != 1 || report.Findings[0].ID != item.ID {
		t.Fatalf("unexpected JSON report: %#v", report)
	}
	if err := run([]string{"findings", "report", "--dir", findingDir, "--format", "xml"}); err == nil {
		t.Fatal("unsupported report format accepted")
	}
}
