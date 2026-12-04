package netx

import (
	"context"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/manivelx/Web-API-Security-Toolkit/internal/config"
	"github.com/manivelx/Web-API-Security-Toolkit/internal/scope"
)

type staticResolver struct {
	ips   []netip.Addr
	err   error
	calls atomic.Int32
}

func (r *staticResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	r.calls.Add(1)
	return r.ips, r.err
}

func parseIP(t *testing.T, raw string) netip.Addr {
	t.Helper()
	ip, err := netip.ParseAddr(raw)
	if err != nil {
		t.Fatal(err)
	}
	return ip
}

func newTestClient(t *testing.T, port int, resolver Resolver, maxRequests int, maxBytes int64, maxRedirects int) *Client {
	t.Helper()
	yaml := fmt.Sprintf(`version: 1
assessment:
  id: local-test
  authorization: "Local httptest server"
targets:
  hosts: [localhost]
  schemes: [http]
  ports: [%d]
  methods: [GET, HEAD]
  excluded_paths: [/blocked]
network:
  allow_private_cidrs: ["127.0.0.0/8", "::1/128"]
  deny_cidrs: ["169.254.0.0/16"]
limits:
  max_requests: %d
  requests_per_second: 100
  burst: 100
  request_timeout: 2s
  total_timeout: 10s
  max_response_bytes: %d
  max_redirects: %d
mode:
  passive: true
  active: false
  allow_state_changing: false
`, port, maxRequests, maxBytes, maxRedirects)
	cfg, err := config.ParseScope([]byte(yaml))
	if err != nil {
		t.Fatal(err)
	}
	policy, err := scope.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	client, err := New(policy, cfg.Limits, resolver)
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func testServer(t *testing.T, handler http.HandlerFunc) (*httptest.Server, int) {
	t.Helper()
	server := httptest.NewServer(handler)
	_, portText, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	var port int
	if _, err := fmt.Sscanf(portText, "%d", &port); err != nil {
		t.Fatal(err)
	}
	return server, port
}

func TestDoMakesBoundedInScopeRequest(t *testing.T) {
	server, port := testServer(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	})
	defer server.Close()

	resolver := &staticResolver{ips: []netip.Addr{parseIP(t, "127.0.0.1")}}
	client := newTestClient(t, port, resolver, 3, 32, 2)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	got, err := client.Do(ctx, "GET", fmt.Sprintf("http://localhost:%d/private/path?token=do-not-leak", port))
	if err != nil {
		t.Fatal(err)
	}
	if got.StatusCode != http.StatusOK || string(got.Body) != "ok" {
		t.Fatalf("unexpected response: status=%d body=%q", got.StatusCode, got.Body)
	}
	if resolver.calls.Load() != 1 {
		t.Fatalf("expected one DNS resolution, got %d", resolver.calls.Load())
	}
	if got.FinalURL != fmt.Sprintf("http://localhost:%d/", port) {
		t.Fatalf("response metadata should expose origin only, got %q", got.FinalURL)
	}
}

func TestDoRejectsRedirectOutsideScopeBeforeSecondResolution(t *testing.T) {
	var hits atomic.Int32
	server, port := testServer(t, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Redirect(w, r, "http://outside.example:8080/", http.StatusFound)
	})
	defer server.Close()

	resolver := &staticResolver{ips: []netip.Addr{parseIP(t, "127.0.0.1")}}
	client := newTestClient(t, port, resolver, 5, 32, 3)
	_, err := client.Do(context.Background(), "GET", fmt.Sprintf("http://localhost:%d/", port))
	if err == nil {
		t.Fatal("expected redirect scope rejection")
	}
	if hits.Load() != 1 || resolver.calls.Load() != 1 {
		t.Fatalf("redirect escaped policy: hits=%d DNS=%d", hits.Load(), resolver.calls.Load())
	}
}

func TestDoRejectsMixedSafeAndDeniedDNSAnswers(t *testing.T) {
	server, port := testServer(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("must not reach server"))
	})
	defer server.Close()

	resolver := &staticResolver{ips: []netip.Addr{
		parseIP(t, "127.0.0.1"),
		parseIP(t, "169.254.169.254"),
	}}
	client := newTestClient(t, port, resolver, 5, 64, 1)
	_, err := client.Do(context.Background(), "GET", fmt.Sprintf("http://localhost:%d/", port))
	if err == nil {
		t.Fatal("expected mixed DNS answer rejection")
	}
}

func TestDoEnforcesResponseByteLimit(t *testing.T) {
	server, port := testServer(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("123456"))
	})
	defer server.Close()

	resolver := &staticResolver{ips: []netip.Addr{parseIP(t, "127.0.0.1")}}
	client := newTestClient(t, port, resolver, 5, 5, 1)
	_, err := client.Do(context.Background(), "GET", fmt.Sprintf("http://localhost:%d/", port))
	if err != ErrResponseTooLarge {
		t.Fatalf("expected response size error, got %v", err)
	}
}

func TestDoEnforcesRequestBudget(t *testing.T) {
	server, port := testServer(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	})
	defer server.Close()

	resolver := &staticResolver{ips: []netip.Addr{parseIP(t, "127.0.0.1")}}
	client := newTestClient(t, port, resolver, 1, 32, 0)
	target := fmt.Sprintf("http://localhost:%d/", port)
	if _, err := client.Do(context.Background(), "GET", target); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Do(context.Background(), "GET", target); err != ErrBudgetExceeded {
		t.Fatalf("expected budget error, got %v", err)
	}
}

func TestDialPinnedRejectsMissingContext(t *testing.T) {
	client := &Client{}
	if _, err := client.dialPinned(context.Background(), "tcp", "localhost:80"); err == nil {
		t.Fatal("expected connection without pinned destination to be rejected")
	}
}

type rotatingResolver struct {
	mu    sync.Mutex
	sets  [][]netip.Addr
	calls int
}

func (r *rotatingResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	index := r.calls
	r.calls++
	if index >= len(r.sets) {
		index = len(r.sets) - 1
	}
	return r.sets[index], nil
}

func TestDoRevalidatesDNSOnEveryRequest(t *testing.T) {
	server, port := testServer(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	})
	defer server.Close()

	resolver := &rotatingResolver{sets: [][]netip.Addr{
		{parseIP(t, "127.0.0.1")},
		{parseIP(t, "169.254.169.254")},
	}}
	client := newTestClient(t, port, resolver, 4, 32, 0)
	target := fmt.Sprintf("http://localhost:%d/", port)
	if _, err := client.Do(context.Background(), "GET", target); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Do(context.Background(), "GET", target); err == nil {
		t.Fatal("expected changed DNS answer to be rejected")
	}
}

func TestConcurrentRequestsCannotExceedBudget(t *testing.T) {
	var hits atomic.Int32
	server, port := testServer(t, func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("ok"))
	})
	defer server.Close()

	resolver := &staticResolver{ips: []netip.Addr{parseIP(t, "127.0.0.1")}}
	client := newTestClient(t, port, resolver, 3, 32, 0)
	target := fmt.Sprintf("http://localhost:%d/", port)

	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = client.Do(context.Background(), "GET", target)
		}()
	}
	wg.Wait()
	if got := hits.Load(); got != 3 {
		t.Fatalf("expected exactly 3 requests to reach server, got %d", got)
	}
}

func TestDoFallsBackAcrossValidatedDualStackAnswers(t *testing.T) {
	server, port := testServer(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("dual-stack-ok"))
	})
	defer server.Close()

	// The test server listens only on IPv4. The first validated IPv6 address
	// should fail to connect, after which the client may try the validated
	// IPv4 answer without performing another DNS lookup.
	resolver := &staticResolver{ips: []netip.Addr{
		parseIP(t, "::1"),
		parseIP(t, "127.0.0.1"),
	}}
	client := newTestClient(t, port, resolver, 2, 64, 0)
	got, err := client.Do(context.Background(), "GET", fmt.Sprintf("http://localhost:%d/", port))
	if err != nil {
		t.Fatal(err)
	}
	if string(got.Body) != "dual-stack-ok" {
		t.Fatalf("unexpected body: %q", got.Body)
	}
}

func TestDoCapturesVerifiedTLSMetadata(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("secure"))
	}))
	defer server.Close()

	_, portText, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	var port int
	if _, err := fmt.Sscanf(portText, "%d", &port); err != nil {
		t.Fatal(err)
	}

	yaml := fmt.Sprintf(`version: 1
assessment:
  id: local-tls-test
  authorization: "Local httptest TLS server"
targets:
  hosts: [127.0.0.1]
  schemes: [https]
  ports: [%d]
  methods: [GET, HEAD]
  excluded_paths: []
network:
  allow_private_cidrs: ["127.0.0.0/8", "::1/128"]
  deny_cidrs: ["169.254.0.0/16"]
limits:
  max_requests: 3
  requests_per_second: 100
  burst: 100
  request_timeout: 2s
  total_timeout: 10s
  max_response_bytes: 1024
  max_redirects: 1
mode:
  passive: true
  active: false
  allow_state_changing: false
`, port)
	cfg, err := config.ParseScope([]byte(yaml))
	if err != nil {
		t.Fatal(err)
	}
	policy, err := scope.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	resolver := &staticResolver{ips: []netip.Addr{parseIP(t, "127.0.0.1")}}
	client, err := New(policy, cfg.Limits, resolver)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	transport := client.http.Transport.(*http.Transport)
	transport.TLSClientConfig.RootCAs = roots

	got, err := client.Do(context.Background(), "GET", fmt.Sprintf("https://127.0.0.1:%d/", port))
	if err != nil {
		t.Fatal(err)
	}
	if got.TLS == nil {
		t.Fatal("TLS response metadata was not captured")
	}
	if got.TLS.Version != "TLS 1.2" && got.TLS.Version != "TLS 1.3" {
		t.Fatalf("unexpected negotiated TLS version: %q", got.TLS.Version)
	}
	if got.TLS.CipherSuite == "" || got.TLS.PeerCertificate == nil {
		t.Fatalf("TLS cipher/certificate metadata missing: %#v", got.TLS)
	}
	if !got.TLS.PeerCertificate.Verified {
		t.Fatalf("test certificate should be verified: %#v", got.TLS.PeerCertificate)
	}
	if len(got.TLS.PeerCertificate.SHA256Fingerprint) != 64 {
		t.Fatalf("unexpected certificate fingerprint: %#v", got.TLS.PeerCertificate)
	}
}


func TestDoWithBearerAddsCredentialWithoutExposingIt(t *testing.T) {
	const secret = "test-token_123=="
	server, port := testServer(t, func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer "+secret {
			t.Errorf("Authorization header mismatch")
		}
		_, _ = w.Write([]byte("ok"))
	})
	defer server.Close()

	resolver := &staticResolver{ips: []netip.Addr{parseIP(t, "127.0.0.1")}}
	client := newTestClient(t, port, resolver, 2, 32, 0)
	got, err := client.DoWithBearer(context.Background(), "GET", fmt.Sprintf("http://localhost:%d/object/1", port), secret)
	if err != nil {
		t.Fatal(err)
	}
	if got.StatusCode != http.StatusOK || string(got.Body) != "ok" {
		t.Fatalf("unexpected response status=%d", got.StatusCode)
	}
}

func TestDoWithBearerRejectsMalformedCredentialBeforeNetwork(t *testing.T) {
	server, port := testServer(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	resolver := &staticResolver{ips: []netip.Addr{parseIP(t, "127.0.0.1")}}
	client := newTestClient(t, port, resolver, 2, 32, 0)
	for _, token := range []string{"", "contains space", "bad\r\nheader", "bad=middle=value"} {
		if _, err := client.DoWithBearer(context.Background(), "GET", fmt.Sprintf("http://localhost:%d/", port), token); err == nil {
			t.Fatalf("expected malformed credential to be rejected")
		}
	}
	if resolver.calls.Load() != 0 {
		t.Fatalf("invalid credentials caused DNS/network preparation: %d lookups", resolver.calls.Load())
	}
}

func TestSameOriginNormalisesDefaultPorts(t *testing.T) {
	a, _ := url.Parse("https://example.test/resource")
	b, _ := url.Parse("https://EXAMPLE.test:443/next")
	if !sameOrigin(a, b) {
		t.Fatal("equivalent HTTPS origins should match")
	}
	c, _ := url.Parse("https://example.test:444/next")
	if sameOrigin(a, c) {
		t.Fatal("different ports must not be treated as the same origin")
	}
}


func TestDoWithBearerReturnsRedirectWithoutFollowingIt(t *testing.T) {
	var hits atomic.Int32
	server, port := testServer(t, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Redirect(w, r, "http://outside.example:8080/collect", http.StatusFound)
	})
	defer server.Close()

	resolver := &staticResolver{ips: []netip.Addr{parseIP(t, "127.0.0.1")}}
	client := newTestClient(t, port, resolver, 3, 32, 3)
	got, err := client.DoWithBearer(context.Background(), "GET", fmt.Sprintf("http://localhost:%d/object/7", port), "valid-token")
	if err != nil {
		t.Fatal(err)
	}
	if got.StatusCode != http.StatusFound {
		t.Fatalf("expected redirect response to be returned, got %d", got.StatusCode)
	}
	if hits.Load() != 1 || resolver.calls.Load() != 1 {
		t.Fatalf("credential-bearing redirect was followed: hits=%d DNS=%d", hits.Load(), resolver.calls.Load())
	}
}
