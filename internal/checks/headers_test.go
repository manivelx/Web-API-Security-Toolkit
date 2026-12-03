package checks

import (
	"net/http"
	"strings"
	"testing"
)

func TestAnalyzeHTTPResponseFindingsHaveEvidenceReferences(t *testing.T) {
	headers := http.Header{
		"Server":       []string{"nginx/1.2.3"},
		"X-Powered-By": []string{"framework/9.9"},
	}
	findings := Analyze("http://api.example.test/", headers, "evidence-123")
	if len(findings) == 0 {
		t.Fatal("expected passive header findings")
	}
	for _, finding := range findings {
		if finding.EvidenceRef != "evidence-123" || finding.ID == "" || finding.CheckID == "" {
			t.Fatalf("finding is missing stable evidence metadata: %+v", finding)
		}
	}
}

func TestAnalyzeHTTPSChecksHSTSAndCookieFlagsWithoutLeakingValues(t *testing.T) {
	headers := http.Header{
		"Set-Cookie": []string{"session=super-secret-cookie; Path=/"},
	}
	findings := Analyze("https://api.example.test/", headers, "evidence-cookie")
	if len(findings) == 0 {
		t.Fatal("expected HTTPS hardening findings")
	}
	for _, finding := range findings {
		if finding.EvidenceRef != "evidence-cookie" {
			t.Fatalf("finding has wrong evidence reference: %+v", finding)
		}
		if finding.Description == "" {
			t.Fatalf("finding has no explanation: %+v", finding)
		}
		if strings.Contains(finding.Title+" "+finding.Description, "super-secret-cookie") {
			t.Fatalf("finding leaked cookie value: %+v", finding)
		}
	}
	if !hasFinding(findings, "headers.hsts.missing_or_short") ||
		!hasFinding(findings, "cookies.secure.missing") ||
		!hasFinding(findings, "cookies.httponly.missing") ||
		!hasFinding(findings, "cookies.samesite.missing") {
		t.Fatalf("expected HSTS and cookie findings, got %+v", findings)
	}
}

func TestAnalyzeHonoursCSPFrameAncestorsAndHSTS(t *testing.T) {
	headers := http.Header{
		"Content-Security-Policy":   []string{"default-src 'self'; frame-ancestors 'none'"},
		"X-Content-Type-Options":    []string{"nosniff"},
		"Referrer-Policy":           []string{"strict-origin-when-cross-origin"},
		"Permissions-Policy":        []string{"camera=(), microphone=()"},
		"Strict-Transport-Security": []string{
			"max-age=31536000; includeSubDomains",
		},
		"Set-Cookie": []string{"sid=opaque; Secure; HttpOnly; SameSite=Lax"},
	}
	findings := Analyze("https://api.example.test/", headers, "evidence-secure")
	if hasFinding(findings, "headers.csp.missing") ||
		hasFinding(findings, "headers.frame_ancestors.missing") ||
		hasFinding(findings, "headers.content_type.nosniff") ||
		hasFinding(findings, "headers.hsts.missing_or_short") ||
		hasFinding(findings, "cookies.secure.missing") ||
		hasFinding(findings, "cookies.httponly.missing") ||
		hasFinding(findings, "cookies.samesite.missing") {
		t.Fatalf("secure response produced an unexpected hardening finding: %+v", findings)
	}
}

func TestAnalyzeDoesNotRequireHSTSForHTTPAndRequiresEvidence(t *testing.T) {
	if got := Analyze("http://api.example.test/", nil, "evidence-http"); hasFinding(got, "headers.hsts.missing_or_short") {
		t.Fatalf("HTTP response should not be checked for HSTS: %+v", got)
	}
	if got := Analyze("https://api.example.test/", nil, ""); got != nil {
		t.Fatalf("findings without evidence reference must be suppressed: %+v", got)
	}
}

func TestFindingIDsAreStableForSameEvidenceAndCheck(t *testing.T) {
	headers := http.Header{}
	first := Analyze("http://api.example.test/", headers, "same-evidence")
	second := Analyze("http://api.example.test/", headers, "same-evidence")
	if len(first) != len(second) {
		t.Fatalf("finding counts differ: %d vs %d", len(first), len(second))
	}
	for i := range first {
		if first[i].ID != second[i].ID {
			t.Fatalf("finding ID changed: %q vs %q", first[i].ID, second[i].ID)
		}
	}
}

func TestAnalyzeReportsConservativeCORSConfigurationCandidates(t *testing.T) {
	headers := http.Header{
		"Access-Control-Allow-Origin":      []string{"*"},
		"Access-Control-Allow-Credentials": []string{"true"},
	}
	findings := Analyze("https://api.example.test/", headers, "cors-evidence")
	if !hasFinding(findings, "cors.wildcard.credentials_flag") {
		t.Fatalf("expected wildcard/credentials CORS candidate, got %+v", findings)
	}
	for _, finding := range findings {
		if strings.Contains(finding.Title+" "+finding.Description, "api.example.test") {
			t.Fatalf("finding unexpectedly includes request-specific data: %+v", finding)
		}
	}
}

func TestAnalyzeBodyDetectsVerboseErrorWithoutLeakingBody(t *testing.T) {
	body := []byte("Traceback (most recent call last):\nSECRET_DB_HOST=internal-db.example")
	findings := AnalyzeBody(body, "text/plain; charset=utf-8", "body-evidence")
	if !hasFinding(findings, "body.verbose_error") {
		t.Fatalf("expected verbose error candidate, got %+v", findings)
	}
	for _, finding := range findings {
		if strings.Contains(finding.Title+" "+finding.Description, "internal-db.example") ||
			strings.Contains(finding.Title+" "+finding.Description, "SECRET_DB_HOST") {
			t.Fatalf("finding leaked response body content: %+v", finding)
		}
	}
}

func TestAnalyzeBodySkipsBinaryAndOversizedContentIsBounded(t *testing.T) {
	binary := AnalyzeBody([]byte("panic: do not inspect"), "application/octet-stream", "binary-evidence")
	if len(binary) != 0 {
		t.Fatalf("binary content should not be inspected: %+v", binary)
	}
	oversized := append(make([]byte, 1<<20), []byte("panic: beyond scan limit")...)
	if findings := AnalyzeBody(oversized, "text/plain", "bounded-evidence"); len(findings) != 0 {
		t.Fatalf("content beyond the scan limit should not be inspected: %+v", findings)
	}
}

func hasFinding(findings []Finding, checkID string) bool {
	for _, finding := range findings {
		if finding.CheckID == checkID {
			return true
		}
	}
	return false
}

