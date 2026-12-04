package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/manivelx/Web-API-Security-Toolkit/internal/tlsmeta"
)

var (
	ErrInvalidRecord  = errors.New("invalid evidence record")
	emailPattern      = regexp.MustCompile(`(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b`)
	phonePattern      = regexp.MustCompile(`\b(?:\+?\d{1,3}[-. ]?)?(?:\(?\d{3}\)?[-. ]?)\d{3}[-. ]?\d{4}\b`)
	ssnPattern        = regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`)
	assignmentPattern = regexp.MustCompile(`(?i)\b(api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|password|passwd|secret|token)\b(\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s,;&]+)`)
	authPattern       = regexp.MustCompile(`(?i)\b(authorization|proxy-authorization)\s*:\s*(?:bearer|basic)\s+[^\s,;]+`)
)

const redacted = "[REDACTED]"

// Record contains only redacted response metadata. Response bodies and request
// headers are deliberately excluded from the persistence schema.
type Record struct {
	ID               string              `json:"id"`
	CapturedAt       string              `json:"captured_at"`
	Method           string              `json:"method"`
	URL              string              `json:"url"`
	StatusCode       int                 `json:"status_code"`
	ResponseHeaders  map[string][]string `json:"response_headers"`
	ResponseBodySize int64               `json:"response_body_size"`
	TLS              *tlsmeta.Metadata   `json:"tls,omitempty"`
}

type recordPayload struct {
	CapturedAt       string              `json:"captured_at"`
	Method           string              `json:"method"`
	URL              string              `json:"url"`
	StatusCode       int                 `json:"status_code"`
	ResponseHeaders  map[string][]string `json:"response_headers"`
	ResponseBodySize int64               `json:"response_body_size"`
	TLS              *tlsmeta.Metadata   `json:"tls,omitempty"`
}

// NewRecord constructs a redacted metadata record without TLS details. The
// body itself is never accepted, copied, hashed, or persisted.
func NewRecord(method, rawURL string, statusCode int, headers http.Header, bodySize int64, capturedAt time.Time) (Record, error) {
	return NewRecordWithTLS(method, rawURL, statusCode, headers, bodySize, nil, capturedAt)
}

// NewRecordWithTLS adds a detached, privacy-conscious TLS metadata snapshot to
// the evidence payload. Raw certificates and response bodies are never stored.
func NewRecordWithTLS(method, rawURL string, statusCode int, headers http.Header, bodySize int64, tlsMetadata *tlsmeta.Metadata, capturedAt time.Time) (Record, error) {
	method = strings.ToUpper(strings.TrimSpace(method))
	if method == "" || strings.ContainsAny(method, " \t\r\n") || statusCode < 100 || statusCode > 599 || bodySize < 0 {
		return Record{}, ErrInvalidRecord
	}
	if capturedAt.IsZero() {
		capturedAt = time.Now().UTC()
	} else {
		capturedAt = capturedAt.UTC()
	}
	payload := recordPayload{
		CapturedAt:       capturedAt.Format(time.RFC3339Nano),
		Method:           method,
		URL:              RedactURL(rawURL),
		StatusCode:       statusCode,
		ResponseHeaders:  RedactHeaders(headers),
		ResponseBodySize: bodySize,
		TLS:              tlsmeta.Clone(tlsMetadata),
	}
	id, err := recordID(payload)
	if err != nil {
		return Record{}, fmt.Errorf("create evidence identifier: %w", err)
	}
	return Record{
		ID:               id,
		CapturedAt:       payload.CapturedAt,
		Method:           payload.Method,
		URL:              payload.URL,
		StatusCode:       payload.StatusCode,
		ResponseHeaders:  payload.ResponseHeaders,
		ResponseBodySize: payload.ResponseBodySize,
		TLS:              tlsmeta.Clone(payload.TLS),
	}, nil
}

// RedactHeaders returns a detached header map with credential-bearing headers
// replaced wholesale and common PII/secrets removed from other values.
func RedactHeaders(headers http.Header) map[string][]string {
	out := make(map[string][]string, len(headers))
	for name, values := range headers {
		canonical := http.CanonicalHeaderKey(name)
		if sensitiveHeader(canonical) {
			out[canonical] = []string{redacted}
			continue
		}
		clean := make([]string, len(values))
		for i, value := range values {
			switch canonical {
			case "Location", "Content-Location":
				clean[i] = redactReference(value)
			case "Link", "Refresh":
				clean[i] = redacted
			default:
				clean[i] = RedactText(value)
			}
		}
		out[canonical] = clean
	}
	return out
}

// RedactURL removes userinfo, fragments, and sensitive query values. Other
// query values are still scanned for credentials and common PII.
func RedactURL(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return "[invalid-url]"
	}
	parsed.User = nil
	parsed.Fragment = ""
	segments := strings.Split(parsed.Path, "/")
	for i := 0; i+1 < len(segments); i++ {
		if sensitivePathSegment(segments[i]) && segments[i+1] != "" {
			segments[i+1] = redacted
			i++
		}
	}
	parsed.Path = RedactText(strings.Join(segments, "/"))
	parsed.RawPath = ""
	query := parsed.Query()
	for key, values := range query {
		for i, value := range values {
			if sensitiveName(key) {
				values[i] = redacted
			} else {
				values[i] = RedactText(value)
			}
		}
		query[key] = values
	}
	parsed.RawQuery = query.Encode()
	return parsed.String()
}

func redactReference(raw string) string {
	ref, err := url.Parse(raw)
	if err != nil {
		return redacted
	}
	if ref.IsAbs() {
		return RedactURL(raw)
	}
	base := &url.URL{Scheme: "https", Host: "redaction.invalid"}
	resolved := base.ResolveReference(ref)
	safe := RedactURL(resolved.String())
	parsed, err := url.Parse(safe)
	if err != nil {
		return redacted
	}
	if parsed.Host == base.Host {
		return parsed.RequestURI()
	}
	return safe
}

// RedactText masks common credential assignments, authorization values,
// email addresses, phone numbers, and US Social Security number patterns.
func RedactText(value string) string {
	value = authPattern.ReplaceAllString(value, "$1: "+redacted)
	value = assignmentPattern.ReplaceAllString(value, "$1$2"+redacted)
	value = emailPattern.ReplaceAllString(value, redacted)
	value = phonePattern.ReplaceAllString(value, redacted)
	value = ssnPattern.ReplaceAllString(value, redacted)
	return value
}

func sensitiveHeader(name string) bool {
	normalised := normaliseName(name)
	if strings.Contains(normalised, "authorization") ||
		strings.Contains(normalised, "auth") ||
		strings.Contains(normalised, "cookie") ||
		strings.Contains(normalised, "token") ||
		strings.Contains(normalised, "secret") ||
		strings.Contains(normalised, "key") ||
		strings.Contains(normalised, "password") ||
		strings.Contains(normalised, "credential") ||
		strings.Contains(normalised, "session") ||
		strings.Contains(normalised, "signature") {
		return true
	}
	return false
}

func sensitiveName(name string) bool {
	normalised := normaliseName(name)
	if strings.Contains(normalised, "authorization") ||
		strings.Contains(normalised, "auth") ||
		strings.Contains(normalised, "token") ||
		strings.Contains(normalised, "secret") ||
		strings.Contains(normalised, "key") ||
		strings.Contains(normalised, "password") ||
		strings.Contains(normalised, "credential") ||
		strings.Contains(normalised, "session") ||
		strings.Contains(normalised, "signature") {
		return true
	}
	switch normalised {
	case "auth", "key", "passwd", "session", "sessionid", "code", "signature", "sig":
		return true
	default:
		return false
	}
}

func sensitivePathSegment(segment string) bool {
	switch normaliseName(segment) {
	case "auth", "authorization", "token", "accesstoken", "refreshtoken",
		"apikey", "key", "accesskey", "secret", "password", "passwd", "session", "sessionid",
		"reset", "resetpassword", "code", "signature":
		return true
	default:
		return false
	}
}

func normaliseName(name string) string {
	name = strings.ToLower(name)
	name = strings.NewReplacer("-", "", "_", "").Replace(name)
	return name
}

func recordID(payload recordPayload) (string, error) {
	encoded, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:]), nil
}

// Store writes one JSON metadata record per content-derived reference. Files
// are created with owner-only permissions; records are never overwritten.
type Store struct {
	Directory string
}

func validateRecord(record Record) error {
	capturedAt, err := time.Parse(time.RFC3339Nano, record.CapturedAt)
	if err != nil {
		return ErrInvalidRecord
	}
	sanitised, err := NewRecordWithTLS(
		record.Method,
		record.URL,
		record.StatusCode,
		http.Header(record.ResponseHeaders),
		record.ResponseBodySize,
		record.TLS,
		capturedAt,
	)
	if err != nil || sanitised.ID != record.ID {
		return ErrInvalidRecord
	}
	return nil
}

func (s Store) Write(record Record) (string, error) {
	if err := validateRecord(record); err != nil {
		return "", err
	}
	if s.Directory == "" {
		return "", fmt.Errorf("evidence directory is required")
	}
	if err := os.MkdirAll(s.Directory, 0700); err != nil {
		return "", fmt.Errorf("create evidence directory: %w", err)
	}
	if err := os.Chmod(s.Directory, 0700); err != nil {
		return "", fmt.Errorf("secure evidence directory permissions: %w", err)
	}
	path := filepath.Join(s.Directory, record.ID+".json")
	encoded, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return "", fmt.Errorf("encode evidence: %w", err)
	}
	encoded = append(encoded, '\n')
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			existing, readErr := os.ReadFile(path)
			if readErr == nil && string(existing) == string(encoded) {
				return record.ID, nil
			}
		}
		return "", fmt.Errorf("create evidence record: %w", err)
	}
	writeErr := func() error {
		if _, err := file.Write(encoded); err != nil {
			return err
		}
		return file.Sync()
	}()
	closeErr := file.Close()
	if writeErr != nil || closeErr != nil {
		_ = os.Remove(path)
		if writeErr != nil {
			return "", fmt.Errorf("write evidence record: %w", writeErr)
		}
		return "", fmt.Errorf("close evidence record: %w", closeErr)
	}
	return record.ID, nil
}

// Read loads a record by its SHA-256 reference and verifies its content ID.
func (s Store) Read(id string) (Record, error) {
	if len(id) != sha256.Size*2 {
		return Record{}, ErrInvalidRecord
	}
	if _, err := hex.DecodeString(id); err != nil {
		return Record{}, ErrInvalidRecord
	}
	data, err := os.ReadFile(filepath.Join(s.Directory, id+".json"))
	if err != nil {
		return Record{}, err
	}
	var record Record
	if err := json.Unmarshal(data, &record); err != nil {
		return Record{}, fmt.Errorf("decode evidence: %w", err)
	}
	if record.ID != id || validateRecord(record) != nil {
		return Record{}, ErrInvalidRecord
	}
	return record, nil
}
