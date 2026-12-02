package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

var (
	hostLabelPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	ErrInvalidScope  = errors.New("invalid scope")
)

type Scope struct {
	Version    int        `yaml:"version"`
	Assessment Assessment `yaml:"assessment"`
	Targets    Targets    `yaml:"targets"`
	Network    Network    `yaml:"network"`
	Limits     Limits     `yaml:"limits"`
	Mode       Mode       `yaml:"mode"`
}

type Assessment struct {
	ID            string `yaml:"id"`
	Authorization string `yaml:"authorization"`
}

type Targets struct {
	Hosts         []string `yaml:"hosts"`
	Schemes       []string `yaml:"schemes"`
	Ports         []int    `yaml:"ports"`
	Methods       []string `yaml:"methods"`
	ExcludedPaths []string `yaml:"excluded_paths"`
}

type Network struct {
	AllowPrivateCIDRs []string `yaml:"allow_private_cidrs"`
	DenyCIDRs         []string `yaml:"deny_cidrs"`
}

type Limits struct {
	MaxRequests       int    `yaml:"max_requests"`
	RequestsPerSecond int    `yaml:"requests_per_second"`
	Burst             int    `yaml:"burst"`
	RequestTimeout    string `yaml:"request_timeout"`
	TotalTimeout      string `yaml:"total_timeout"`
	MaxResponseBytes  int64  `yaml:"max_response_bytes"`
	MaxRedirects      int    `yaml:"max_redirects"`
}

type Mode struct {
	Passive            bool `yaml:"passive"`
	Active             bool `yaml:"active"`
	AllowStateChanging bool `yaml:"allow_state_changing"`
}

// LoadScope parses a scope file with unknown fields rejected, then validates it.
// Parsing and validation perform no network activity.
func LoadScope(path string) (*Scope, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read scope: %w", err)
	}
	return ParseScope(data)
}

func ParseScope(data []byte) (*Scope, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)

	var scope Scope
	if err := dec.Decode(&scope); err != nil {
		return nil, fmt.Errorf("%w: decode YAML: %v", ErrInvalidScope, err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return nil, fmt.Errorf("%w: multiple YAML documents are not allowed", ErrInvalidScope)
		}
		return nil, fmt.Errorf("%w: trailing YAML: %v", ErrInvalidScope, err)
	}
	if err := scope.Validate(); err != nil {
		return nil, err
	}
	return &scope, nil
}

func (s *Scope) Validate() error {
	if s.Version != 1 {
		return invalid("version must be 1")
	}
	if strings.TrimSpace(s.Assessment.ID) == "" {
		return invalid("assessment.id is required")
	}
	if strings.TrimSpace(s.Assessment.Authorization) == "" {
		return invalid("assessment.authorization is required")
	}
	if len(s.Targets.Hosts) == 0 || len(s.Targets.Schemes) == 0 ||
		len(s.Targets.Ports) == 0 || len(s.Targets.Methods) == 0 {
		return invalid("targets.hosts, schemes, ports, and methods must be non-empty")
	}

	for _, host := range s.Targets.Hosts {
		if err := validateHost(host); err != nil {
			return err
		}
	}
	for _, scheme := range s.Targets.Schemes {
		if scheme != "http" && scheme != "https" {
			return invalid("unsupported scheme %q (only http and https are allowed)", scheme)
		}
	}
	for _, port := range s.Targets.Ports {
		if port < 1 || port > 65535 {
			return invalid("port %d is outside 1..65535", port)
		}
	}
	for _, method := range s.Targets.Methods {
		if method != strings.ToUpper(method) || !slices.Contains([]string{"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}, method) {
			return invalid("unsupported or non-canonical HTTP method %q", method)
		}
		if method != "GET" && method != "HEAD" && method != "OPTIONS" && !s.Mode.Active {
			return invalid("method %s requires mode.active=true", method)
		}
		if method != "GET" && method != "HEAD" && method != "OPTIONS" && !s.Mode.AllowStateChanging {
			return invalid("method %s requires mode.allow_state_changing=true", method)
		}
	}
	for _, path := range s.Targets.ExcludedPaths {
		if !strings.HasPrefix(path, "/") || strings.Contains(path, "..") {
			return invalid("excluded path %q must be an absolute path without '..'", path)
		}
	}
	for _, raw := range append(append([]string{}, s.Network.AllowPrivateCIDRs...), s.Network.DenyCIDRs...) {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil {
			return invalid("invalid CIDR %q", raw)
		}
		if prefix != prefix.Masked() || prefix.Addr().Is4In6() {
			return invalid("CIDR %q must be a canonical network prefix", raw)
		}
	}
	if s.Limits.MaxRequests < 1 || s.Limits.MaxRequests > 100000 {
		return invalid("limits.max_requests must be between 1 and 100000")
	}
	if s.Limits.RequestsPerSecond < 1 || s.Limits.RequestsPerSecond > 100 {
		return invalid("limits.requests_per_second must be between 1 and 100")
	}
	if s.Limits.Burst < 1 || s.Limits.Burst > 100 {
		return invalid("limits.burst must be between 1 and 100")
	}
	if s.Limits.MaxResponseBytes < 1 || s.Limits.MaxResponseBytes > 50*1024*1024 {
		return invalid("limits.max_response_bytes must be between 1 and 52428800")
	}
	if s.Limits.MaxRedirects < 0 || s.Limits.MaxRedirects > 10 {
		return invalid("limits.max_redirects must be between 0 and 10")
	}
	if _, err := boundedDuration(s.Limits.RequestTimeout, 1*time.Second, 2*time.Minute); err != nil {
		return invalid("limits.request_timeout: %v", err)
	}
	if _, err := boundedDuration(s.Limits.TotalTimeout, 1*time.Second, 30*time.Minute); err != nil {
		return invalid("limits.total_timeout: %v", err)
	}
	if !s.Mode.Passive && !s.Mode.Active {
		return invalid("at least one assessment mode must be enabled")
	}
	if s.Mode.AllowStateChanging && !s.Mode.Active {
		return invalid("mode.allow_state_changing requires mode.active=true")
	}
	return nil
}

func validateHost(host string) error {
	if host == "" || strings.TrimSpace(host) != host || strings.ContainsAny(host, "/:@*") {
		return invalid("host %q must be an exact hostname or IP (wildcards are not supported)", host)
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.Zone() != "" {
			return invalid("scoped IPv6 address %q is not supported", host)
		}
		return nil
	}
	if net.ParseIP(host) != nil {
		return invalid("IP address %q is not in canonical form", host)
	}
	name := strings.TrimSuffix(strings.ToLower(host), ".")
	if strings.Trim(name, "0123456789.") == "" {
		return invalid("ambiguous numeric hostname %q is not allowed", host)
	}
	if len(name) == 0 || len(name) > 253 {
		return invalid("invalid hostname %q", host)
	}
	for _, label := range strings.Split(name, ".") {
		if !hostLabelPattern.MatchString(label) {
			return invalid("invalid hostname %q", host)
		}
	}
	return nil
}

func boundedDuration(raw string, min, max time.Duration) (time.Duration, error) {
	d, err := time.ParseDuration(raw)
	if err != nil {
		return 0, err
	}
	if d < min || d > max {
		return 0, fmt.Errorf("must be between %s and %s", min, max)
	}
	return d, nil
}

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidScope, fmt.Sprintf(format, args...))
}
