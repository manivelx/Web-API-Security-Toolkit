package checks

import (
	"crypto/sha256"
	"encoding/hex"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/manivelx/Web-API-Security-Toolkit/internal/tlsmeta"
)

type Severity string

const (
	SeverityInfo   Severity = "info"
	SeverityHigh   Severity = "high"
	SeverityLow    Severity = "low"
	SeverityMedium Severity = "medium"
)

type Finding struct {
	ID          string   `json:"id"`
	CheckID     string   `json:"check_id"`
	Title       string   `json:"title"`
	Severity    Severity `json:"severity"`
	Confidence  string   `json:"confidence"`
	Description string   `json:"description"`
	EvidenceRef string   `json:"evidence_ref"`
}

// Analyze performs passive response-header checks only. It never sends
// requests, reads response bodies, or includes raw header values in findings.
// Findings are emitted only when tied to a persisted evidence reference.
func Analyze(rawURL string, headers http.Header, evidenceRef string) []Finding {
	if strings.TrimSpace(evidenceRef) == "" {
		return nil
	}
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return nil
	}

	var findings []Finding
	add := func(checkID, title string, severity Severity, confidence, description string) {
		findings = append(findings, newFinding(checkID, title, severity, confidence, description, evidenceRef))
	}

	csp := strings.Join(headers.Values("Content-Security-Policy"), ";")
	if csp == "" {
		if len(headers.Values("Content-Security-Policy-Report-Only")) > 0 {
			add("headers.csp.enforced", "Content Security Policy is report-only", SeverityMedium, "high",
				"A report-only policy does not enforce browser content restrictions.")
		} else {
			add("headers.csp.missing", "Content Security Policy is missing", SeverityMedium, "medium",
				"Review whether this response should enforce a Content-Security-Policy.")
		}
	}

	xContentType := strings.TrimSpace(strings.ToLower(headers.Get("X-Content-Type-Options")))
	if xContentType != "nosniff" {
		add("headers.content_type.nosniff", "X-Content-Type-Options is not nosniff", SeverityMedium, "high",
			"Set X-Content-Type-Options: nosniff to reduce MIME-sniffing risk.")
	}

	if !hasDirective(csp, "frame-ancestors") && strings.TrimSpace(headers.Get("X-Frame-Options")) == "" {
		add("headers.frame_ancestors.missing", "No frame embedding restriction detected", SeverityMedium, "medium",
			"Set CSP frame-ancestors or an appropriate X-Frame-Options policy if framing is not required.")
	}

	referrerPolicy := strings.ToLower(strings.TrimSpace(headers.Get("Referrer-Policy")))
	if referrerPolicy == "" {
		add("headers.referrer_policy.missing", "Referrer-Policy is missing", SeverityLow, "medium",
			"Choose an explicit Referrer-Policy appropriate for the application.")
	} else if containsDirective(referrerPolicy, "unsafe-url") {
		add("headers.referrer_policy.unsafe", "Referrer-Policy permits full URL referrers", SeverityLow, "high",
			"Review whether sending full referrer URLs to other origins is necessary.")
	}

	if strings.TrimSpace(headers.Get("Permissions-Policy")) == "" {
		add("headers.permissions_policy.missing", "Permissions-Policy is missing", SeverityInfo, "low",
			"Consider restricting browser features that the application does not use.")
	}

	if strings.EqualFold(parsed.Scheme, "https") {
		maxAge, ok := hstsMaxAge(headers.Values("Strict-Transport-Security"))
		if !ok || maxAge < 15552000 {
			add("headers.hsts.missing_or_short", "HSTS is missing or has a short max-age", SeverityMedium, "high",
				"For HTTPS services, review Strict-Transport-Security and consider a max-age of at least six months.")
		}
		findCookieFindings(headers, add)
	}

	corsOrigin := strings.TrimSpace(headers.Get("Access-Control-Allow-Origin"))
	if corsOrigin == "*" {
		if strings.EqualFold(strings.TrimSpace(headers.Get("Access-Control-Allow-Credentials")), "true") {
			add("cors.wildcard.credentials_flag", "Wildcard CORS origin is paired with credentials", SeverityInfo, "high",
				"Browsers reject credentialed CORS responses that use a wildcard origin; review the intended policy.")
		} else {
			add("cors.wildcard_origin", "CORS permits every origin", SeverityInfo, "low",
				"Confirm that resources exposed with a wildcard origin are intentionally public.")
		}
	} else if strings.EqualFold(corsOrigin, "null") {
		add("cors.null_origin", "CORS permits the null origin", SeverityLow, "low",
			"Review whether opaque origins, including sandboxed documents, should access this resource.")
	}

	if strings.TrimSpace(headers.Get("Server")) != "" {
		add("headers.server.present", "Server response header is present", SeverityInfo, "low",
			"Review whether the Server header exposes unnecessary implementation or version details.")
	}
	if strings.TrimSpace(headers.Get("X-Powered-By")) != "" {
		add("headers.powered_by.present", "X-Powered-By response header is present", SeverityInfo, "medium",
			"Remove unnecessary framework or runtime identification headers.")
	}

	return findings
}

func hasDirective(policy, wanted string) bool {
	for _, directive := range strings.Split(policy, ";") {
		fields := strings.Fields(strings.TrimSpace(directive))
		if len(fields) > 0 && strings.EqualFold(fields[0], wanted) {
			return true
		}
	}
	return false
}

func containsDirective(value, wanted string) bool {
	for _, part := range strings.Split(value, ",") {
		if strings.EqualFold(strings.TrimSpace(part), wanted) {
			return true
		}
	}
	return false
}

func hstsMaxAge(values []string) (int64, bool) {
	for _, value := range values {
		for _, directive := range strings.Split(value, ";") {
			key, raw, ok := strings.Cut(strings.TrimSpace(directive), "=")
			if !ok || !strings.EqualFold(strings.TrimSpace(key), "max-age") {
				continue
			}
			age, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
			if err == nil && age >= 0 {
				return age, true
			}
		}
	}
	return 0, false
}

func findCookieFindings(headers http.Header, add func(string, string, Severity, string, string)) {
	missingSecure := 0
	missingHTTPOnly := 0
	missingSameSite := 0
	for _, value := range headers.Values("Set-Cookie") {
		parts := strings.Split(value, ";")
		hasSecure, hasHTTPOnly, hasSameSite := false, false, false
		for _, part := range parts[1:] {
			key, _, _ := strings.Cut(strings.TrimSpace(part), "=")
			switch strings.ToLower(key) {
			case "secure":
				hasSecure = true
			case "httponly":
				hasHTTPOnly = true
			case "samesite":
				hasSameSite = true
			}
		}
		if !hasSecure {
			missingSecure++
		}
		if !hasHTTPOnly {
			missingHTTPOnly++
		}
		if !hasSameSite {
			missingSameSite++
		}
	}
	if missingSecure > 0 {
		add("cookies.secure.missing", "Cookie Secure attribute is missing", SeverityMedium, "high",
			strconv.Itoa(missingSecure)+" cookie(s) in this response omit Secure.")
	}
	if missingHTTPOnly > 0 {
		add("cookies.httponly.missing", "Cookie HttpOnly attribute is missing", SeverityLow, "medium",
			strconv.Itoa(missingHTTPOnly)+" cookie(s) omit HttpOnly; confirm script access is intentional.")
	}
	if missingSameSite > 0 {
		add("cookies.samesite.missing", "Cookie SameSite attribute is missing", SeverityLow, "medium",
			strconv.Itoa(missingSameSite)+" cookie(s) omit SameSite; choose an explicit cross-site policy.")
	}
}

// AnalyzeBody checks a bounded in-memory text response for generic verbose-error
// signatures. It never returns matched content and never persists the body.
func AnalyzeBody(body []byte, contentType, evidenceRef string) []Finding {
	if strings.TrimSpace(evidenceRef) == "" || len(body) == 0 {
		return nil
	}
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		return nil
	}
	mediaType = strings.ToLower(mediaType)
	if !strings.HasPrefix(mediaType, "text/") &&
		!strings.Contains(mediaType, "json") &&
		!strings.Contains(mediaType, "xml") &&
		!strings.Contains(mediaType, "javascript") {
		return nil
	}
	if len(body) > 1<<20 {
		body = body[:1<<20]
	}
	lower := strings.ToLower(string(body))
	markers := []string{
		"traceback (most recent call last)",
		"exception in thread ",
		"sqlstate[",
		"fatal error:",
		"panic:",
		"stack trace:",
		"whoops! we're sorry",
		"debug mode is enabled",
	}
	for _, marker := range markers {
		if strings.Contains(lower, marker) {
			return []Finding{newFinding(
				"body.verbose_error",
				"Verbose error details may be exposed",
				SeverityMedium,
				"low",
				"The response matched a generic stack-trace or database-error signature; review whether internal implementation details are exposed.",
				evidenceRef,
			)}
		}
	}
	return nil
}

func newFinding(checkID, title string, severity Severity, confidence, description, evidenceRef string) Finding {
	sum := sha256.Sum256([]byte(checkID + "\x00" + evidenceRef))
	return Finding{
		ID:          "WASP-" + hex.EncodeToString(sum[:8]),
		CheckID:     checkID,
		Title:       title,
		Severity:    severity,
		Confidence:  confidence,
		Description: description,
		EvidenceRef: evidenceRef,
	}
}


// AnalyzeTLS evaluates TLS metadata captured during the already-authorized
// HTTPS request. It performs no additional network activity.
func AnalyzeTLS(metadata *tlsmeta.Metadata, evidenceRef string) []Finding {
	if metadata == nil || strings.TrimSpace(evidenceRef) == "" {
		return nil
	}
	var findings []Finding
	add := func(checkID, title string, severity Severity, confidence, description string) {
		findings = append(findings, newFinding(checkID, title, severity, confidence, description, evidenceRef))
	}

	switch metadata.Version {
	case "SSL 3.0":
		add("tls.protocol.obsolete", "Obsolete SSL protocol negotiated", SeverityHigh, "high",
			"The connection negotiated SSL 3.0; disable obsolete SSL protocols and require modern TLS.")
	case "TLS 1.0", "TLS 1.1":
		add("tls.protocol.deprecated", "Deprecated TLS protocol negotiated", SeverityMedium, "high",
			"The connection negotiated a deprecated TLS version; require TLS 1.2 or newer.")
	}

	certificate := metadata.PeerCertificate
	if certificate == nil {
		return findings
	}
	if !certificate.Verified {
		add("tls.certificate.unverified", "Peer certificate verification was not recorded", SeverityMedium, "medium",
			"The TLS connection metadata does not show a verified certificate chain; confirm certificate verification remains enabled.")
	}

	now := time.Now().UTC()
	notBefore, beforeErr := time.Parse(time.RFC3339Nano, certificate.NotBefore)
	notAfter, afterErr := time.Parse(time.RFC3339Nano, certificate.NotAfter)
	if beforeErr != nil || afterErr != nil {
		add("tls.certificate.validity_unavailable", "Certificate validity metadata is unavailable", SeverityLow, "medium",
			"Review the peer certificate validity period using the original endpoint configuration.")
		return findings
	}
	if notBefore.After(now) {
		add("tls.certificate.not_yet_valid", "Peer certificate is not yet valid", SeverityHigh, "high",
			"The peer certificate validity period starts in the future; verify the certificate and system clock.")
	}
	if notAfter.Before(now) {
		add("tls.certificate.expired", "Peer certificate has expired", SeverityHigh, "high",
			"The peer certificate validity period has ended; renew and deploy a currently valid certificate.")
	} else if time.Until(notAfter) <= 30*24*time.Hour {
		add("tls.certificate.expiring_soon", "Peer certificate expires within 30 days", SeverityLow, "high",
			"Renew the peer certificate before its recorded expiration date.")
	}
	return findings
}
