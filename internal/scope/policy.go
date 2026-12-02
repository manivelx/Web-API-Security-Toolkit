package scope

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"github.com/manivelx/Web-API-Security-Toolkit/internal/config"
)

type Policy struct {
	scope *config.Scope
	hosts map[string]struct{}
}

type Decision struct {
	URL    *url.URL
	Host   string
	Port   uint16
	Method string
}

// New creates an immutable request policy from a validated scope.
func New(s *config.Scope) (*Policy, error) {
	if s == nil {
		return nil, fmt.Errorf("scope is required")
	}
	if err := s.Validate(); err != nil {
		return nil, err
	}
	// Copy all mutable slices so callers cannot weaken a live policy after
	// construction by mutating the original configuration.
	snapshot := *s
	snapshot.Targets.Hosts = append([]string(nil), s.Targets.Hosts...)
	snapshot.Targets.Schemes = append([]string(nil), s.Targets.Schemes...)
	snapshot.Targets.Ports = append([]int(nil), s.Targets.Ports...)
	snapshot.Targets.Methods = append([]string(nil), s.Targets.Methods...)
	snapshot.Targets.ExcludedPaths = append([]string(nil), s.Targets.ExcludedPaths...)
	snapshot.Network.AllowPrivateCIDRs = append([]string(nil), s.Network.AllowPrivateCIDRs...)
	snapshot.Network.DenyCIDRs = append([]string(nil), s.Network.DenyCIDRs...)
	hosts := make(map[string]struct{}, len(snapshot.Targets.Hosts))
	for _, host := range snapshot.Targets.Hosts {
		canonical, err := canonicalHost(host)
		if err != nil {
			return nil, fmt.Errorf("invalid scoped host %q: %w", host, err)
		}
		hosts[canonical] = struct{}{}
	}
	return &Policy{scope: &snapshot, hosts: hosts}, nil
}

// AuthorizeURL validates the URL, method, exact host, scheme, port and path.
// It does not resolve DNS or perform network activity.
func (p *Policy) AuthorizeURL(rawURL, method string) (Decision, error) {
	if p == nil || p.scope == nil {
		return Decision{}, fmt.Errorf("scope policy is not initialised")
	}
	u, err := url.ParseRequestURI(rawURL)
	if err != nil {
		return Decision{}, fmt.Errorf("invalid URL syntax")
	}
	if u.Opaque != "" || u.Host == "" || u.User != nil || u.Fragment != "" ||
		strings.Contains(rawURL, "#") || strings.HasSuffix(u.Host, ":") {
		return Decision{}, fmt.Errorf("URL contains unsupported or ambiguous components")
	}
	u.Scheme = strings.ToLower(u.Scheme)
	if u.Scheme != "http" && u.Scheme != "https" {
		return Decision{}, fmt.Errorf("scheme %q is not allowed", u.Scheme)
	}
	if !contains(p.scope.Targets.Schemes, u.Scheme) {
		return Decision{}, fmt.Errorf("scheme %q is outside scope", u.Scheme)
	}
	host, err := canonicalHost(u.Hostname())
	if err != nil {
		return Decision{}, fmt.Errorf("invalid URL hostname: %w", err)
	}
	if _, ok := p.hosts[host]; !ok {
		return Decision{}, fmt.Errorf("host %q is outside scope", host)
	}
	portText := u.Port()
	port := uint16(0)
	if portText == "" {
		if u.Scheme == "https" {
			port = 443
		} else {
			port = 80
		}
	} else {
		n, err := strconv.Atoi(portText)
		if err != nil || n < 1 || n > 65535 {
			return Decision{}, fmt.Errorf("invalid port %q", portText)
		}
		port = uint16(n)
	}
	if !containsInt(p.scope.Targets.Ports, int(port)) {
		return Decision{}, fmt.Errorf("port %d is outside scope", port)
	}
	method = strings.ToUpper(method)
	if !contains(p.scope.Targets.Methods, method) {
		return Decision{}, fmt.Errorf("method %q is outside scope", method)
	}
	if err := validatePath(u, p.scope.Targets.ExcludedPaths); err != nil {
		return Decision{}, err
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if err := p.AuthorizeIP(addr); err != nil {
			return Decision{}, err
		}
	}
	if (u.Scheme == "http" && port == 80) || (u.Scheme == "https" && port == 443) {
		if strings.Contains(host, ":") {
			u.Host = "[" + host + "]"
		} else {
			u.Host = host
		}
	} else {
		u.Host = net.JoinHostPort(host, strconv.Itoa(int(port)))
	}
	return Decision{URL: u, Host: host, Port: port, Method: method}, nil
}

// AuthorizeIP applies explicit deny CIDRs and private/special-use protections.
// A private or special-use address is accepted only when it is explicitly
// included in allow_private_cidrs; explicit deny CIDRs always take precedence.
func (p *Policy) AuthorizeIP(addr netip.Addr) error {
	if p == nil || p.scope == nil {
		return fmt.Errorf("scope policy is not initialised")
	}
	if !addr.IsValid() {
		return fmt.Errorf("invalid destination IP")
	}
	addr = addr.Unmap()
	if addr.IsUnspecified() || addr.IsMulticast() ||
		(addr.Is4() && addr == netip.MustParseAddr("255.255.255.255")) {
		return fmt.Errorf("destination IP %s is never permitted", addr)
	}
	for _, raw := range p.scope.Network.DenyCIDRs {
		prefix, _ := netip.ParsePrefix(raw)
		if prefix.Contains(addr) {
			return fmt.Errorf("destination IP %s is explicitly denied", addr)
		}
	}
	if isSpecialOrPrivate(addr) {
		for _, raw := range p.scope.Network.AllowPrivateCIDRs {
			prefix, _ := netip.ParsePrefix(raw)
			if prefix.Contains(addr) {
				return nil
			}
		}
		return fmt.Errorf("destination IP %s is private or special-use and not explicitly allowed", addr)
	}
	return nil
}

func canonicalHost(host string) (string, error) {
	if host == "" || strings.ContainsAny(host, "%/\\@") {
		return "", fmt.Errorf("empty or invalid hostname")
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.Zone() != "" {
			return "", fmt.Errorf("IPv6 zone identifiers are not supported")
		}
		return addr.Unmap().String(), nil
	}
	if net.ParseIP(host) != nil || strings.Trim(host, "0123456789.") == "" {
		return "", fmt.Errorf("non-canonical or ambiguous IP literal")
	}
	if len(host) > 253 {
		return "", fmt.Errorf("hostname is too long")
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("invalid DNS hostname")
		}
		for _, r := range label {
			if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-') {
				return "", fmt.Errorf("hostname must use ASCII DNS form (IDNs must be punycode)")
			}
		}
	}
	return host, nil
}

func validatePath(u *url.URL, excluded []string) error {
	escaped := u.EscapedPath()
	decoded, err := url.PathUnescape(escaped)
	if err != nil {
		return fmt.Errorf("invalid escaped URL path")
	}
	if strings.ContainsAny(decoded, "\\\x00") || strings.Contains(strings.ToLower(escaped), "%25") {
		return fmt.Errorf("URL path contains a forbidden or ambiguous encoding")
	}
	for _, r := range decoded {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("URL path contains a control character")
		}
	}
	for _, segment := range strings.Split(decoded, "/") {
		if segment == "." || segment == ".." {
			return fmt.Errorf("URL path contains dot segments")
		}
	}
	for _, prefix := range excluded {
		if decoded == prefix || strings.HasPrefix(decoded, strings.TrimSuffix(prefix, "/")+"/") {
			return fmt.Errorf("URL path is excluded by scope")
		}
	}
	return nil
}

func isSpecialOrPrivate(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return true
	}
	// Explicitly classify shared, documentation, benchmarking, protocol,
	// and reserved ranges as special-use. These require a deliberate lab
	// allow-list entry just like RFC1918 and loopback addresses.
	ranges := []string{
		"100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24",
		"192.31.196.0/24", "192.52.193.0/24", "192.88.99.0/24",
		"192.175.48.0/24", "198.18.0.0/15", "198.51.100.0/24",
		"203.0.113.0/24", "240.0.0.0/4",
		"64:ff9b::/96", "64:ff9b:1::/48", "100::/64",
		"2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20",
	}
	for _, raw := range ranges {
		if netip.MustParsePrefix(raw).Contains(addr) {
			return true
		}
	}
	return false
}

func contains(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func containsInt(values []int, want int) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}
