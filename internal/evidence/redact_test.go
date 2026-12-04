package evidence

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/manivelx/Web-API-Security-Toolkit/internal/tlsmeta"
)

func TestRedactURLRemovesCredentialsAndSensitiveQueryValues(t *testing.T) {
	got := RedactURL("https://canary-user:canary-pass@example.test/api/reset-password/canary-path-secret?access_token=canary-token&safe=hello&api_key=canary-key#fragment")
	for _, secret := range []string{"canary-user", "canary-pass", "canary-token", "canary-key", "canary-path-secret", "fragment"} {
		if strings.Contains(got, secret) {
			t.Fatalf("URL retained sensitive value %q: %s", secret, got)
		}
	}
	if !strings.Contains(got, "safe=hello") || !strings.Contains(got, "access_token=%5BREDACTED%5D") {
		t.Fatalf("unexpected redacted URL: %s", got)
	}
}

func TestRedactHeadersAndText(t *testing.T) {
	headers := http.Header{
		"Authorization":   []string{"Bearer canary-bearer"},
		"Cookie":          []string{"session=canary-cookie"},
		"X-Request-Id":    []string{"request-123"},
		"X-Debug-Info":    []string{"email=alice@example.test phone=415-555-0123"},
		"X-Api-Key":       []string{"canary-api-key"},
		"X-Client-Secret": []string{"canary-client-secret"},
		"Location":        []string{"/next?token=canary-location-secret"},
		"Link":            []string{"<https://example.test/?api_key=canary-link-secret>; rel=next"},
		"X-Session-ID":    []string{"canary-session-secret"},
		"X-Access-Key":    []string{"canary-access-key-secret"},
	}
	got := RedactHeaders(headers)
	encoded, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"canary-bearer", "canary-cookie", "canary-api-key", "canary-client-secret", "canary-location-secret", "canary-link-secret", "canary-session-secret", "canary-access-key-secret", "alice@example.test", "415-555-0123"} {
		if strings.Contains(string(encoded), secret) {
			t.Fatalf("redacted headers retained %q: %s", secret, encoded)
		}
	}
	if got["X-Request-Id"][0] != "request-123" {
		t.Fatalf("non-sensitive header changed: %#v", got)
	}
}

func TestNewRecordNeverPersistsBodyOrCanarySecrets(t *testing.T) {
	headers := http.Header{
		"Authorization": []string{"Bearer canary-header-secret"},
		"Content-Type":  []string{"application/json"},
	}
	record, err := NewRecord(
		"get",
		"https://example.test/items?token=canary-query-secret",
		http.StatusOK,
		headers,
		int64(len("canary-body-secret")),
		time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC),
	)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"canary-header-secret", "canary-query-secret", "canary-body-secret"} {
		if strings.Contains(string(encoded), secret) {
			t.Fatalf("evidence record retained %q: %s", secret, encoded)
		}
	}
	if record.ResponseBodySize != int64(len("canary-body-secret")) {
		t.Fatalf("body size metadata lost: %d", record.ResponseBodySize)
	}
}

func TestStoreWriteReadAndPermissions(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "evidence")
	record, err := NewRecord("GET", "https://example.test/?api_key=hidden", 200, nil, 12, time.Unix(1, 0))
	if err != nil {
		t.Fatal(err)
	}
	store := Store{Directory: directory}
	ref, err := store.Write(record)
	if err != nil {
		t.Fatal(err)
	}
	if ref != record.ID {
		t.Fatalf("unexpected evidence ref: %s", ref)
	}
	loaded, err := store.Read(ref)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(loaded, record) {
		t.Fatalf("round-trip mismatch: %#v != %#v", loaded, record)
	}
	info, err := os.Stat(filepath.Join(directory, ref+".json"))
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
		t.Fatalf("evidence file permissions = %o, want 600", info.Mode().Perm())
	}
	if _, err := store.Write(record); err != nil {
		t.Fatalf("idempotent write failed: %v", err)
	}
}

func TestStoreRejectsUnredactedRecordEvenWhenReferenceIsRecomputed(t *testing.T) {
	record, err := NewRecord("GET", "https://example.test/", 200, nil, 0, time.Unix(1, 0))
	if err != nil {
		t.Fatal(err)
	}
	record.ResponseHeaders["X-Request-Id"] = []string{"contact=alice@example.test"}
	payload := recordPayload{
		CapturedAt:       record.CapturedAt,
		Method:           record.Method,
		URL:              record.URL,
		StatusCode:       record.StatusCode,
		ResponseHeaders:  record.ResponseHeaders,
		ResponseBodySize: record.ResponseBodySize,
	}
	record.ID, err = recordID(payload)
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	store := Store{Directory: directory}
	if _, err := store.Write(record); err == nil {
		t.Fatal("store accepted an unredacted record with a recomputed reference")
	}

	encoded, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, record.ID+".json"), encoded, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Read(record.ID); err == nil {
		t.Fatal("store read accepted an unredacted record with a recomputed reference")
	}
}

func TestStoreRejectsTamperedRecordAndUnsafeReference(t *testing.T) {
	directory := t.TempDir()
	record, err := NewRecord("GET", "https://example.test/", 200, nil, 0, time.Unix(1, 0))
	if err != nil {
		t.Fatal(err)
	}
	record.URL = "https://attacker.test/"
	if _, err := (Store{Directory: directory}).Write(record); err == nil {
		t.Fatal("expected tampered record to be rejected")
	}
	if _, err := (Store{Directory: directory}).Read("../escape"); err == nil {
		t.Fatal("expected unsafe reference to be rejected")
	}
}


func TestStoreRoundTripsTLSMetadataWithoutRawCertificate(t *testing.T) {
	metadata := &tlsmeta.Metadata{
		Version:            "TLS 1.3",
		CipherSuite:        "TLS_AES_128_GCM_SHA256",
		NegotiatedProtocol: "h2",
		PeerCertificate: &tlsmeta.Certificate{
			SHA256Fingerprint:   strings.Repeat("a", 64),
			NotBefore:           "2026-12-01T00:00:00Z",
			NotAfter:            "2027-12-01T00:00:00Z",
			DNSNameCount:        2,
			IPAddressCount:      1,
			SignatureAlgorithm:  "SHA256-RSA",
			Verified:             true,
		},
	}
	record, err := NewRecordWithTLS("GET", "https://example.test/", 200, nil, 32, metadata, time.Unix(1, 0))
	if err != nil {
		t.Fatal(err)
	}
	metadata.PeerCertificate.SHA256Fingerprint = "caller-mutated"
	if record.TLS.PeerCertificate.SHA256Fingerprint != strings.Repeat("a", 64) {
		t.Fatal("record retained caller-owned TLS metadata")
	}
	encoded, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "Raw") || strings.Contains(string(encoded), "example.test") && strings.Contains(string(encoded), "internal") {
		t.Fatalf("TLS evidence unexpectedly contains raw certificate material: %s", encoded)
	}
	store := Store{Directory: t.TempDir()}
	ref, err := store.Write(record)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := store.Read(ref)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(loaded, record) {
		t.Fatalf("TLS evidence round-trip mismatch: %#v != %#v", loaded.TLS, record.TLS)
	}
	loaded.TLS.Version = "TLS 1.0"
	if _, err := store.Write(loaded); err == nil {
		t.Fatal("store accepted TLS metadata changed without a matching evidence reference")
	}
}
