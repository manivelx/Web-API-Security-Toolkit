package netx

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

type trackedBody struct {
	reader io.Reader
	closed atomic.Bool
}

func (b *trackedBody) Read(p []byte) (int, error) {
	return b.reader.Read(p)
}

func (b *trackedBody) Close() error {
	b.closed.Store(true)
	return nil
}

func TestWaitRateHonorsConfiguredRate(t *testing.T) {
	client := &Client{
		tokens:   0,
		rate:     20,
		burst:    1,
		lastFill: time.Now(),
	}
	started := time.Now()
	if err := client.waitRate(context.Background()); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(started); elapsed < 40*time.Millisecond {
		t.Fatalf("rate limiter returned too early: %s", elapsed)
	}
}

func TestWaitRateHonorsContextDeadline(t *testing.T) {
	client := &Client{
		tokens:   0,
		rate:     1,
		burst:    1,
		lastFill: time.Now(),
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Millisecond)
	defer cancel()
	if err := client.waitRate(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context deadline, got %v", err)
	}
}

func TestDoHonorsExpiredAssessmentDeadlineBeforeDNS(t *testing.T) {
	resolver := &staticResolver{ips: []netip.Addr{parseIP(t, "127.0.0.1")}}
	client := newTestClient(t, 3000, resolver, 1, 32, 0)
	client.totalDeadline = time.Now().Add(-time.Second)

	_, err := client.Do(context.Background(), "GET", "http://localhost:3000/")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected assessment deadline error, got %v", err)
	}
	if resolver.calls.Load() != 0 {
		t.Fatalf("DNS was queried after the assessment deadline: %d calls", resolver.calls.Load())
	}
}

func TestDoClosesResponseBodyWhenSizeLimitExceeded(t *testing.T) {
	resolver := &staticResolver{ips: []netip.Addr{parseIP(t, "127.0.0.1")}}
	client := newTestClient(t, 3000, resolver, 1, 4, 0)
	body := &trackedBody{reader: strings.NewReader("12345")}
	client.http = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       body,
		}, nil
	})}

	_, err := client.Do(context.Background(), "GET", "http://localhost:3000/")
	if !errors.Is(err, ErrResponseTooLarge) {
		t.Fatalf("expected response size error, got %v", err)
	}
	if !body.closed.Load() {
		t.Fatal("response body was not closed after size-limit rejection")
	}
}

func TestDoClosesRedirectBodyBeforeScopeRejection(t *testing.T) {
	resolver := &staticResolver{ips: []netip.Addr{parseIP(t, "127.0.0.1")}}
	client := newTestClient(t, 3000, resolver, 2, 32, 1)
	body := &trackedBody{reader: strings.NewReader("redirect")}
	var calls atomic.Int32
	client.http = &http.Client{
		Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			calls.Add(1)
			return &http.Response{
				StatusCode: http.StatusFound,
				Header:     http.Header{"Location": []string{"http://outside.example/"}},
				Body:       body,
			}, nil
		}),
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	_, err := client.Do(context.Background(), "GET", "http://localhost:3000/")
	if err == nil {
		t.Fatal("expected redirect scope rejection")
	}
	if !body.closed.Load() || calls.Load() != 1 {
		t.Fatalf("redirect cleanup failed: closed=%v transport calls=%d", body.closed.Load(), calls.Load())
	}
}

func TestDoIgnoresProxyEnvironment(t *testing.T) {
	server, port := testServer(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("direct"))
	})
	defer server.Close()
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("ALL_PROXY", "http://127.0.0.1:1")

	resolver := &staticResolver{ips: []netip.Addr{parseIP(t, "127.0.0.1")}}
	client := newTestClient(t, port, resolver, 1, 32, 0)
	got, err := client.Do(context.Background(), "GET", fmt.Sprintf("http://localhost:%d/", port))
	if err != nil {
		t.Fatal(err)
	}
	if string(got.Body) != "direct" {
		t.Fatalf("unexpected response body: %q", got.Body)
	}
}

func TestDoUsesPinnedIPv6Destination(t *testing.T) {
	listener, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback is unavailable: %v", err)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ipv6"))
	}))
	server.Listener = listener
	server.Start()
	defer server.Close()

	_, portText, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	var port int
	if _, err := fmt.Sscanf(portText, "%d", &port); err != nil {
		t.Fatal(err)
	}
	resolver := &staticResolver{ips: []netip.Addr{parseIP(t, "::1")}}
	client := newTestClient(t, port, resolver, 1, 32, 0)
	got, err := client.Do(context.Background(), "GET", fmt.Sprintf("http://localhost:%d/", port))
	if err != nil {
		t.Fatal(err)
	}
	if string(got.Body) != "ipv6" {
		t.Fatalf("unexpected IPv6 response: %q", got.Body)
	}
}

func TestAssessmentHTTPTransportConstructionIsConfinedToNetx(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", ".."))
	transportLiteral := regexp.MustCompile(`http\.(Client|Transport)\s*\{`)
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			if entry.Name() == ".git" || entry.Name() == "vendor" {
				return filepath.SkipDir
			}
			return nil
		}
		if filepath.Ext(path) != ".go" || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		relative, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		if strings.HasPrefix(relative, filepath.Join("internal", "netx")+string(os.PathSeparator)) {
			return nil
		}
		source, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if transportLiteral.Match(source) {
			t.Errorf("assessment HTTP client/transport construction outside internal/netx: %s", relative)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
