package tlsmeta

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"regexp"
	"time"
)

// Certificate contains privacy-conscious metadata for the peer leaf
// certificate. It deliberately excludes the raw certificate, subject,
 // issuer, serial number, and individual SAN values.
type Certificate struct {
	SHA256Fingerprint string `json:"sha256_fingerprint"`
	NotBefore         string `json:"not_before"`
	NotAfter          string `json:"not_after"`
	DNSNameCount      int    `json:"dns_name_count"`
	IPAddressCount    int    `json:"ip_address_count"`
	IsCA              bool   `json:"is_ca"`
	SignatureAlgorithm string `json:"signature_algorithm"`
	Verified          bool   `json:"verified"`
}

// Metadata records negotiated connection properties without retaining raw
// certificates or server-controlled certificate names.
type Metadata struct {
	Version            string       `json:"version"`
	CipherSuite        string       `json:"cipher_suite"`
	NegotiatedProtocol string       `json:"negotiated_protocol,omitempty"`
	DidResume          bool         `json:"did_resume"`
	PeerCertificate    *Certificate `json:"peer_certificate,omitempty"`
}

var safeALPN = regexp.MustCompile(`^[A-Za-z0-9._/-]{1,32}$`)

// FromConnectionState takes a detached, privacy-conscious snapshot of a TLS
// connection. A nil state produces nil metadata.
func FromConnectionState(state *tls.ConnectionState) *Metadata {
	if state == nil {
		return nil
	}
	metadata := &Metadata{
		Version:     versionName(state.Version),
		CipherSuite: tls.CipherSuiteName(state.CipherSuite),
		DidResume:   state.DidResume,
	}
	if state.NegotiatedProtocol != "" {
		if safeALPN.MatchString(state.NegotiatedProtocol) {
			metadata.NegotiatedProtocol = state.NegotiatedProtocol
		} else {
			metadata.NegotiatedProtocol = "other"
		}
	}
	if len(state.PeerCertificates) == 0 {
		return metadata
	}

	leaf := state.PeerCertificates[0]
	fingerprint := sha256.Sum256(leaf.Raw)
	metadata.PeerCertificate = &Certificate{
		SHA256Fingerprint:  hex.EncodeToString(fingerprint[:]),
		NotBefore:          leaf.NotBefore.UTC().Format(time.RFC3339Nano),
		NotAfter:           leaf.NotAfter.UTC().Format(time.RFC3339Nano),
		DNSNameCount:       len(leaf.DNSNames),
		IPAddressCount:     len(leaf.IPAddresses),
		IsCA:               leaf.IsCA,
		SignatureAlgorithm: leaf.SignatureAlgorithm.String(),
		Verified:            len(state.VerifiedChains) > 0,
	}
	return metadata
}

// Clone returns a detached copy suitable for passing across package
// boundaries or retaining after the underlying TLS connection is closed.
func Clone(metadata *Metadata) *Metadata {
	if metadata == nil {
		return nil
	}
	cloned := *metadata
	if metadata.PeerCertificate != nil {
		certificate := *metadata.PeerCertificate
		cloned.PeerCertificate = &certificate
	}
	return &cloned
}

func versionName(version uint16) string {
	switch version {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionSSL30:
		return "SSL 3.0"
	default:
		return "unknown"
	}
}
