package scope

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/manivelx/Web-API-Security-Toolkit/internal/config"
)

const scopeYAML = `version: 1
assessment:
  id: local-lab
  authorization: "Operator-owned lab"
targets:
  hosts: [localhost, api.example.test]
  schemes: [http, https]
  ports: [80, 443, 3000]
  methods: [GET, HEAD]
  excluded_paths: [/logout, /admin/delete]
network:
  allow_private_cidrs: [127.0.0.0/8, 10.0.0.0/8]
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

func testPolicy(t *testing.T) *Policy {
	t.Helper()
	cfg, err := config.ParseScope([]byte(scopeYAML))
	if err != nil {
		t.Fatal(err)
	}
	p, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func mustParseIP(t *testing.T, raw string) netip.Addr {
	t.Helper()
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		t.Fatal(err)
	}
	return addr
}

func TestPolicySnapshotsMutableConfiguration(t *testing.T) {
	cfg, err := config.ParseScope([]byte(scopeYAML))
	if err != nil {
		t.Fatal(err)
	}
	p, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Targets.Schemes[0] = "https"
	cfg.Targets.Hosts[0] = "mutated.example"
	cfg.Network.AllowPrivateCIDRs[0] = "192.168.0.0/16"
	if _, err := p.AuthorizeURL("http://localhost:3000/", "GET"); err != nil {
		t.Fatalf("original policy should remain unchanged after caller mutation: %v", err)
	}
	if err := p.AuthorizeIP(mustParseIP(t, "127.0.0.1")); err != nil {
		t.Fatalf("original IP allow-list should remain unchanged: %v", err)
	}
}

func TestAuthorizeURLAcceptsInScopeURL(t *testing.T) {
	d, err := testPolicy(t).AuthorizeURL("http://LOCALHOST:3000/health", "get")
	if err != nil {
		t.Fatal(err)
	}
	if d.Host != "localhost" || d.Port != 3000 || d.Method != "GET" {
		t.Fatalf("unexpected decision: %+v", d)
	}
}

func TestAuthorizeURLRejectsOutOfScopeHost(t *testing.T) {
	_, err := testPolicy(t).AuthorizeURL("https://evil.example/", "GET")
	if err == nil {
		t.Fatal("expected out-of-scope host rejection")
	}
}

func TestAuthorizeURLRejectsOutOfScopePort(t *testing.T) {
	_, err := testPolicy(t).AuthorizeURL("http://localhost:8080/", "GET")
	if err == nil {
		t.Fatal("expected out-of-scope port rejection")
	}
}

func TestAuthorizeURLRejectsUserInfo(t *testing.T) {
	_, err := testPolicy(t).AuthorizeURL("http://user:pass@localhost:3000/", "GET")
	if err == nil {
		t.Fatal("expected userinfo rejection")
	}
}

func TestAuthorizeURLRejectsExcludedPath(t *testing.T) {
	for _, path := range []string{"/logout", "/logout/now", "/admin/delete"} {
		_, err := testPolicy(t).AuthorizeURL("http://localhost:3000"+path, "GET")
		if err == nil {
			t.Fatalf("expected excluded path %q to be rejected", path)
		}
	}
}

func TestAuthorizeURLRejectsEncodedDotSegments(t *testing.T) {
	_, err := testPolicy(t).AuthorizeURL("http://localhost:3000/a/%2e%2e/admin", "GET")
	if err == nil {
		t.Fatal("expected encoded dot segment rejection")
	}
}

func TestAuthorizeURLRejectsDisallowedMethod(t *testing.T) {
	_, err := testPolicy(t).AuthorizeURL("http://localhost:3000/", "POST")
	if err == nil {
		t.Fatal("expected POST rejection")
	}
}

func TestAuthorizeURLRejectsFragmentAndZone(t *testing.T) {
	for _, raw := range []string{"http://localhost:3000/#fragment", "http://[fe80::1%25eth0]:3000/"} {
		_, err := testPolicy(t).AuthorizeURL(raw, "GET")
		if err == nil {
			t.Fatalf("expected rejection for %q", raw)
		}
	}
}

func TestAuthorizeIPRequiresPrivateAllowList(t *testing.T) {
	p := testPolicy(t)
	for _, ip := range []string{"127.0.0.1", "10.2.3.4"} {
		if err := p.AuthorizeIP(mustParseIP(t, ip)); err != nil {
			t.Fatalf("expected %s allowed: %v", ip, err)
		}
	}
	if err := p.AuthorizeIP(mustParseIP(t, "192.168.1.10")); err == nil {
		t.Fatal("expected unlisted private IP rejection")
	}
}

func TestExplicitDenyOverridesPrivateAllow(t *testing.T) {
	p := testPolicy(t)
	if err := p.AuthorizeIP(mustParseIP(t, "169.254.10.20")); err == nil {
		t.Fatal("expected explicit deny to override")
	}
}

func TestAuthorizeIPUnmapsIPv4MappedIPv6(t *testing.T) {
	if err := testPolicy(t).AuthorizeIP(mustParseIP(t, "::ffff:127.0.0.1")); err != nil {
		t.Fatalf("IPv4-mapped loopback should match the explicit IPv4 allow-list: %v", err)
	}
}

func TestAuthorizeIPRejectsSharedAndDocumentationRanges(t *testing.T) {
	for _, raw := range []string{"100.64.0.1", "192.0.2.10", "198.18.0.1", "2001:db8::1", "64:ff9b::c000:201", "3fff::1"} {
		if err := testPolicy(t).AuthorizeIP(mustParseIP(t, raw)); err == nil {
			t.Fatalf("expected special-use IP %s to be denied", raw)
		}
	}
}

func TestAuthorizeIPAcceptsPublicAddress(t *testing.T) {
	if err := testPolicy(t).AuthorizeIP(mustParseIP(t, "1.1.1.1")); err != nil {
		t.Fatalf("public IP should pass address class check: %v", err)
	}
}

func TestCanonicalHostRejectsAmbiguousNumericIPv4(t *testing.T) {
	for _, host := range []string{"127.1", "0127.0.0.1", "2130706433"} {
		if _, err := canonicalHost(host); err == nil {
			t.Fatalf("expected ambiguous numeric host %q to be rejected", host)
		}
	}
}

func TestCanonicalHostPunycodeAndCase(t *testing.T) {
	got, err := canonicalHost("API.EXAMPLE.TEST.")
	if err != nil || got != "api.example.test" {
		t.Fatalf("canonicalHost() = %q, %v", got, err)
	}
	if _, err := canonicalHost("bücher.example"); err == nil {
		t.Fatal("expected non-ASCII host to require punycode")
	}
}

func TestExcludedPathBoundary(t *testing.T) {
	p := testPolicy(t)
	if _, err := p.AuthorizeURL("http://localhost:3000/logout-other", "GET"); err != nil {
		t.Fatalf("prefix boundary should not overmatch: %v", err)
	}
}

func TestEncodedSlashCannotEscapeExcludedPrefix(t *testing.T) {
	_, err := testPolicy(t).AuthorizeURL("http://localhost:3000/logout%2Fchild", "GET")
	if err == nil || !strings.Contains(err.Error(), "excluded") {
		t.Fatalf("expected encoded path under excluded prefix to be rejected, got %v", err)
	}
}
