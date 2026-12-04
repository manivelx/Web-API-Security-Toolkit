package netx

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/manivelx/Web-API-Security-Toolkit/internal/config"
	"github.com/manivelx/Web-API-Security-Toolkit/internal/scope"
	"github.com/manivelx/Web-API-Security-Toolkit/internal/tlsmeta"
)

var (
	ErrBudgetExceeded   = errors.New("assessment request budget exhausted")
	ErrResponseTooLarge = errors.New("response exceeded configured byte limit")
	ErrRedirectLimit    = errors.New("redirect limit exceeded")
	ErrNoDNSAnswers     = errors.New("DNS returned no addresses")
)

type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

type Response struct {
	StatusCode int
	// Header may contain sensitive Set-Cookie or application data; redact
	// before persisting or displaying it.
	Header http.Header
	// Body may contain personal or application data; do not persist it
	// without the evidence-redaction pipeline.
	Body      []byte
	FinalURL  string
	Redirects []string
	TLS       *tlsmeta.Metadata
}

type destinationKey struct{}

type pinnedDestination struct {
	host string
	port uint16
	ips  []netip.Addr
}

type Client struct {
	policy   *scope.Policy
	resolver Resolver
	dialer   net.Dialer
	http     *http.Client

	maxRequests      int
	requestTimeout   time.Duration
	totalDeadline    time.Time
	maxResponseBytes int64
	maxRedirects     int

	mu       sync.Mutex
	requests int
	tokens   float64
	lastFill time.Time
	rate     float64
	burst    float64
}

// New constructs a bounded HTTP client. The client intentionally has no
// proxy, cookie jar, automatic redirects, or insecure TLS mode.
func New(policy *scope.Policy, limits config.Limits, resolver Resolver) (*Client, error) {
	if policy == nil {
		return nil, fmt.Errorf("scope policy is required")
	}
	requestTimeout, err := time.ParseDuration(limits.RequestTimeout)
	if err != nil {
		return nil, fmt.Errorf("invalid request timeout: %w", err)
	}
	totalTimeout, err := time.ParseDuration(limits.TotalTimeout)
	if err != nil {
		return nil, fmt.Errorf("invalid total timeout: %w", err)
	}
	if limits.MaxRequests < 1 || limits.MaxRequests > 100000 ||
		limits.RequestsPerSecond < 1 || limits.RequestsPerSecond > 100 ||
		limits.Burst < 1 || limits.Burst > 100 ||
		limits.MaxResponseBytes < 1 || limits.MaxResponseBytes > 50*1024*1024 ||
		limits.MaxRedirects < 0 || limits.MaxRedirects > 10 {
		return nil, fmt.Errorf("invalid or unsafe HTTP client limits")
	}
	if requestTimeout < time.Second || requestTimeout > 2*time.Minute ||
		totalTimeout < time.Second || totalTimeout > 30*time.Minute {
		return nil, fmt.Errorf("HTTP client timeouts are outside supported bounds")
	}
	if resolver == nil {
		resolver = net.DefaultResolver
	}

	c := &Client{
		policy:           policy,
		resolver:         resolver,
		maxRequests:      limits.MaxRequests,
		requestTimeout:   requestTimeout,
		totalDeadline:    time.Now().Add(totalTimeout),
		maxResponseBytes: limits.MaxResponseBytes,
		maxRedirects:     limits.MaxRedirects,
		tokens:           float64(limits.Burst),
		burst:            float64(limits.Burst),
		rate:             float64(limits.RequestsPerSecond),
		lastFill:         time.Now(),
	}

	transport := &http.Transport{
		Proxy:                 nil,
		DisableKeepAlives:     true,
		DisableCompression:    true,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		MaxConnsPerHost:       1,
		ResponseHeaderTimeout: requestTimeout,
		DialContext:           c.dialPinned,
	}
	c.http = &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Timeout: requestTimeout,
	}
	return c, nil
}

// Do sends one GET or HEAD request without application credentials.
func (c *Client) Do(ctx context.Context, method, rawURL string) (*Response, error) {
	return c.do(ctx, method, rawURL, "")
}

// DoWithBearer sends one GET or HEAD request with a narrowly scoped Bearer
// credential. Credentials are never logged or persisted. Redirects that
// change origin are refused so the credential cannot be forwarded elsewhere.
func (c *Client) DoWithBearer(ctx context.Context, method, rawURL, token string) (*Response, error) {
	if !validBearerToken(token) {
		return nil, fmt.Errorf("invalid Bearer credential")
	}
	return c.do(ctx, method, rawURL, token)
}

func validBearerToken(token string) bool {
	if token == "" || len(token) > 8192 {
		return false
	}
	core := strings.TrimRight(token, "=")
	if core == "" {
		return false
	}
	for _, r := range core {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') || strings.ContainsRune("-._~+/", r)) {
			return false
		}
	}
	return true
}

// do sends a bounded request through the immutable scope and DNS/IP policy.
func (c *Client) do(ctx context.Context, method, rawURL, bearer string) (*Response, error) {
	method = strings.ToUpper(method)
	if method != http.MethodGet && method != http.MethodHead {
		return nil, fmt.Errorf("only GET and HEAD are available in the initial transport phase")
	}
	totalCtx, cancel := context.WithDeadline(ctx, c.totalDeadline)
	defer cancel()

	current := rawURL
	redirects := make([]string, 0, c.maxRedirects)
	for hop := 0; ; hop++ {
		if err := totalCtx.Err(); err != nil {
			return nil, err
		}
		decision, err := c.policy.AuthorizeURL(current, method)
		if err != nil {
			return nil, fmt.Errorf("scope denied request: %w", err)
		}
		if err := c.reserveRequest(totalCtx); err != nil {
			return nil, err
		}
		if err := c.waitRate(totalCtx); err != nil {
			return nil, err
		}

		ips, err := c.resolveAndAuthorize(totalCtx, decision.Host)
		if err != nil {
			return nil, err
		}
		requestCtx, requestCancel := context.WithTimeout(totalCtx, c.requestTimeout)
		requestCtx = context.WithValue(requestCtx, destinationKey{}, pinnedDestination{
			host: decision.Host,
			port: decision.Port,
			ips:  ips,
		})
		req, err := http.NewRequestWithContext(requestCtx, method, decision.URL.String(), nil)
		if err != nil {
			requestCancel()
			return nil, fmt.Errorf("could not create HTTP request")
		}
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		resp, err := c.http.Do(req)
		if err != nil {
			requestCancel()
			if errors.Is(err, context.DeadlineExceeded) {
				return nil, fmt.Errorf("HTTP request timed out")
			}
			if errors.Is(err, context.Canceled) {
				return nil, context.Canceled
			}
			var networkErr net.Error
			if errors.As(err, &networkErr) && networkErr.Timeout() {
				return nil, fmt.Errorf("HTTP request timed out")
			}
			return nil, fmt.Errorf("HTTP request failed (transport details omitted to protect target data)")
		}

		if isRedirect(resp.StatusCode) {
			location := resp.Header.Get("Location")
			if bearer != "" {
				_ = resp.Body.Close()
				requestCancel()
				return &Response{StatusCode: resp.StatusCode, Header: resp.Header.Clone(), FinalURL: redactURL(decision.URL), Redirects: redactedURLs(redirects), TLS: tlsmeta.FromConnectionState(resp.TLS)}, nil
			}
			_ = resp.Body.Close()
			requestCancel()
			if location == "" {
				return &Response{StatusCode: resp.StatusCode, Header: resp.Header.Clone(), FinalURL: redactURL(decision.URL), Redirects: redactedURLs(redirects), TLS: tlsmeta.FromConnectionState(resp.TLS)}, nil
			}
			if hop >= c.maxRedirects {
				return nil, ErrRedirectLimit
			}
			next, err := decision.URL.Parse(location)
			if err != nil {
				return nil, fmt.Errorf("invalid redirect location")
			}
			if bearer != "" && !sameOrigin(decision.URL, next) {
				return nil, fmt.Errorf("credential-bearing redirect changed origin; request stopped")
			}
			redirects = append(redirects, redactURL(decision.URL))
			current = next.String()
			continue
		}

		body, readErr := io.ReadAll(io.LimitReader(resp.Body, c.maxResponseBytes+1))
		closeErr := resp.Body.Close()
		requestCancel()
		if readErr != nil {
			return nil, fmt.Errorf("read response: %w", readErr)
		}
		if int64(len(body)) > c.maxResponseBytes {
			return nil, ErrResponseTooLarge
		}
		if closeErr != nil {
			return nil, fmt.Errorf("close response body: %w", closeErr)
		}
		return &Response{
			StatusCode: resp.StatusCode,
			Header:     resp.Header.Clone(),
			Body:       body,
			FinalURL:   redactURL(decision.URL),
			Redirects:  redirects,
			TLS:        tlsmeta.FromConnectionState(resp.TLS),
		}, nil
	}
}

func (c *Client) resolveAndAuthorize(ctx context.Context, host string) ([]netip.Addr, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		if err := c.policy.AuthorizeIP(addr); err != nil {
			return nil, fmt.Errorf("destination IP denied: %w", err)
		}
		return []netip.Addr{addr}, nil
	}
	ips, err := c.resolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, fmt.Errorf("resolve target host: %w", err)
	}
	if len(ips) == 0 {
		return nil, ErrNoDNSAnswers
	}
	normalised := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		ip = ip.Unmap()
		if err := c.policy.AuthorizeIP(ip); err != nil {
			return nil, fmt.Errorf("DNS answer %s denied: %w", ip, err)
		}
		normalised = append(normalised, ip)
	}
	return normalised, nil
}

func (c *Client) dialPinned(ctx context.Context, network, address string) (net.Conn, error) {
	pinned, ok := ctx.Value(destinationKey{}).(pinnedDestination)
	if !ok {
		return nil, fmt.Errorf("refusing connection without a validated destination")
	}
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("invalid dial address")
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 || uint16(port) != pinned.port {
		return nil, fmt.Errorf("dial port does not match validated scope")
	}
	if host != pinned.host {
		return nil, fmt.Errorf("dial host does not match validated scope")
	}
	var lastErr error
	for _, ip := range pinned.ips {
		if err := c.policy.AuthorizeIP(ip); err != nil {
			return nil, fmt.Errorf("pinned destination no longer satisfies policy: %w", err)
		}
		conn, err := c.dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), portText))
		if err == nil {
			return conn, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	if lastErr == nil {
		return nil, ErrNoDNSAnswers
	}
	return nil, lastErr
}

func (c *Client) reserveRequest(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.requests >= c.maxRequests {
		return ErrBudgetExceeded
	}
	c.requests++
	return nil
}

func (c *Client) waitRate(ctx context.Context) error {
	for {
		c.mu.Lock()
		now := time.Now()
		elapsed := now.Sub(c.lastFill).Seconds()
		c.tokens += elapsed * c.rate
		if c.tokens > c.burst {
			c.tokens = c.burst
		}
		c.lastFill = now
		if c.tokens >= 1 {
			c.tokens--
			c.mu.Unlock()
			return nil
		}
		wait := time.Duration((1 - c.tokens) / c.rate * float64(time.Second))
		c.mu.Unlock()

		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func sameOrigin(a, b *url.URL) bool {
	if a == nil || b == nil || !strings.EqualFold(a.Scheme, b.Scheme) ||
		!strings.EqualFold(a.Hostname(), b.Hostname()) {
		return false
	}
	port := func(u *url.URL) string {
		if value := u.Port(); value != "" {
			return value
		}
		if strings.EqualFold(u.Scheme, "https") {
			return "443"
		}
		return "80"
	}
	return port(a) == port(b)
}

func isRedirect(status int) bool {
	switch status {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther,
		http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return true
	default:
		return false
	}
}

// ValidateRedirectReference is a small helper useful to tests and adapters
// that need to resolve a relative Location without sending a request.
func ValidateRedirectReference(base *url.URL, location string) (*url.URL, error) {
	if base == nil {
		return nil, fmt.Errorf("base URL is required")
	}
	return base.Parse(location)
}

func redactURL(u *url.URL) string {
	if u == nil {
		return ""
	}
	redacted := *u
	// Response metadata is intentionally reduced to the origin until the
	// evidence-redaction pipeline can safely retain endpoint-level details.
	redacted.Path = "/"
	redacted.RawPath = ""
	redacted.RawQuery = ""
	redacted.ForceQuery = false
	return redacted.String()
}

func redactedURLs(values []string) []string {
	out := make([]string, len(values))
	copy(out, values)
	return out
}
