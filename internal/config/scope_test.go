package config

import (
	"strings"
	"testing"
)

const validScope = `version: 1
assessment:
  id: local-lab
  authorization: "Operator-owned local lab"
targets:
  hosts: [localhost]
  schemes: [http]
  ports: [3000]
  methods: [GET, HEAD]
  excluded_paths: [/logout]
network:
  allow_private_cidrs: [127.0.0.0/8]
  deny_cidrs: [169.254.0.0/16]
limits:
  max_requests: 100
  requests_per_second: 2
  burst: 2
  request_timeout: 5s
  total_timeout: 2m
  max_response_bytes: 1048576
  max_redirects: 3
mode:
  passive: true
  active: false
  allow_state_changing: false
`

func TestParseScopeAcceptsValidScope(t *testing.T) {
	if _, err := ParseScope([]byte(validScope)); err != nil {
		t.Fatalf("ParseScope() error = %v", err)
	}
}

func TestParseScopeRejectsUnknownField(t *testing.T) {
	input := strings.Replace(validScope, "version: 1", "version: 1\nunknown: true", 1)
	if _, err := ParseScope([]byte(input)); err == nil {
		t.Fatal("expected unknown field to be rejected")
	}
}

func TestParseScopeRejectsMultipleDocuments(t *testing.T) {
	if _, err := ParseScope([]byte(validScope + "\n---\nversion: 1\n")); err == nil {
		t.Fatal("expected multiple documents to be rejected")
	}
}

func TestParseScopeRejectsWildcardHost(t *testing.T) {
	input := strings.Replace(validScope, "hosts: [localhost]", "hosts: ['*.example.test']", 1)
	if _, err := ParseScope([]byte(input)); err == nil {
		t.Fatal("expected wildcard host to be rejected")
	}
}

func TestParseScopeRejectsUnsafeMethodWithoutGates(t *testing.T) {
	input := strings.Replace(validScope, "methods: [GET, HEAD]", "methods: [GET, POST]", 1)
	if _, err := ParseScope([]byte(input)); err == nil {
		t.Fatal("expected POST to require active and state-changing gates")
	}
}

func TestParseScopeRejectsInvalidLimits(t *testing.T) {
	input := strings.Replace(validScope, "max_requests: 100", "max_requests: 0", 1)
	if _, err := ParseScope([]byte(input)); err == nil {
		t.Fatal("expected zero request budget to be rejected")
	}
}

func TestParseScopeRejectsInvalidCIDR(t *testing.T) {
	input := strings.Replace(validScope, "127.0.0.0/8", "not-a-cidr", 1)
	if _, err := ParseScope([]byte(input)); err == nil {
		t.Fatal("expected invalid CIDR to be rejected")
	}
}

func TestParseScopeRejectsAmbiguousNumericHost(t *testing.T) {
	for _, host := range []string{"127.1", "0127.0.0.1", "2130706433"} {
		input := strings.Replace(validScope, "hosts: [localhost]", "hosts: ["+host+"]", 1)
		if _, err := ParseScope([]byte(input)); err == nil {
			t.Fatalf("expected ambiguous numeric host %q to be rejected", host)
		}
	}
}

func TestParseScopeRejectsNonCanonicalCIDR(t *testing.T) {
	input := strings.Replace(validScope, "127.0.0.0/8", "127.0.0.1/8", 1)
	if _, err := ParseScope([]byte(input)); err == nil {
		t.Fatal("expected CIDR with host bits set to be rejected")
	}
}


func TestActiveLabExampleIsNarrowAndReadOnly(t *testing.T) {
	cfg, err := LoadScope("../../configs/active-lab.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Mode.Active || cfg.Mode.AllowStateChanging {
		t.Fatalf("active lab example must enable active mode but forbid state changes: %#v", cfg.Mode)
	}
	if len(cfg.Targets.Hosts) != 1 || cfg.Targets.Hosts[0] != "localhost" ||
		len(cfg.Targets.Ports) != 1 || cfg.Targets.Ports[0] != 3000 ||
		len(cfg.Targets.Schemes) != 1 || cfg.Targets.Schemes[0] != "http" {
		t.Fatalf("active lab example is not restricted to localhost:3000: %#v", cfg.Targets)
	}
	if len(cfg.Targets.Methods) != 1 || cfg.Targets.Methods[0] != "GET" {
		t.Fatalf("active lab example must permit GET only: %#v", cfg.Targets.Methods)
	}
	if cfg.Limits.MaxRequests != 2 || cfg.Limits.MaxRedirects != 0 {
		t.Fatalf("active lab example must have a two-request budget and no redirects: %#v", cfg.Limits)
	}
}
