package tlsmeta

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"net"
	"testing"
	"time"
)

func TestFromConnectionStateCapturesSafeTLSMetadata(t *testing.T) {
	now := time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)
	certificate := &x509.Certificate{
		Raw:                []byte("test-certificate-der"),
		NotBefore:          now.Add(-time.Hour),
		NotAfter:           now.Add(24 * time.Hour),
		DNSNames:           []string{"internal.example.test", "api.example.test"},
		IPAddresses:        []net.IP{net.ParseIP("127.0.0.1")},
		IsCA:               false,
		SignatureAlgorithm: x509.SHA256WithRSA,
	}
	state := &tls.ConnectionState{
		Version:            tls.VersionTLS13,
		CipherSuite:        tls.TLS_AES_128_GCM_SHA256,
		NegotiatedProtocol: "h2",
		DidResume:          true,
		PeerCertificates:   []*x509.Certificate{certificate},
		VerifiedChains:     [][]*x509.Certificate{{certificate}},
	}

	got := FromConnectionState(state)
	if got == nil || got.Version != "TLS 1.3" || got.CipherSuite != "TLS_AES_128_GCM_SHA256" {
		t.Fatalf("unexpected negotiated TLS metadata: %#v", got)
	}
	if got.NegotiatedProtocol != "h2" || !got.DidResume {
		t.Fatalf("ALPN/session metadata missing: %#v", got)
	}
	if got.PeerCertificate == nil {
		t.Fatal("peer certificate metadata missing")
	}
	sum := sha256.Sum256(certificate.Raw)
	if got.PeerCertificate.SHA256Fingerprint != hex.EncodeToString(sum[:]) {
		t.Fatalf("unexpected certificate fingerprint: %#v", got.PeerCertificate)
	}
	if got.PeerCertificate.DNSNameCount != 2 || got.PeerCertificate.IPAddressCount != 1 || !got.PeerCertificate.Verified {
		t.Fatalf("unexpected certificate summary: %#v", got.PeerCertificate)
	}
	if got.PeerCertificate.NotAfter != now.Add(24*time.Hour).Format(time.RFC3339Nano) {
		t.Fatalf("unexpected certificate expiry: %s", got.PeerCertificate.NotAfter)
	}
}

func TestFromConnectionStateDoesNotRetainUntrustedALPNText(t *testing.T) {
	got := FromConnectionState(&tls.ConnectionState{
		Version:            tls.VersionTLS12,
		CipherSuite:        tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		NegotiatedProtocol: "h2\nsecret=value",
	})
	if got.NegotiatedProtocol != "other" {
		t.Fatalf("unsafe ALPN value was retained: %q", got.NegotiatedProtocol)
	}
}

func TestCloneDetachesCertificateMetadata(t *testing.T) {
	original := &Metadata{Version: "TLS 1.3", PeerCertificate: &Certificate{SHA256Fingerprint: "fingerprint"}}
	cloned := Clone(original)
	cloned.PeerCertificate.SHA256Fingerprint = "changed"
	if original.PeerCertificate.SHA256Fingerprint != "fingerprint" {
		t.Fatal("clone shares nested certificate metadata")
	}
	if Clone(nil) != nil || FromConnectionState(nil) != nil {
		t.Fatal("nil TLS state/metadata should remain nil")
	}
}
