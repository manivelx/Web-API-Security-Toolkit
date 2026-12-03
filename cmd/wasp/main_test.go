package main

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/manivelx/Web-API-Security-Toolkit/internal/evidence"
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
