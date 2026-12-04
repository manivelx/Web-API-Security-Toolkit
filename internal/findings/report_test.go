package findings

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func reportFixture(t *testing.T, checkID, target, ref string) Finding {
	t.Helper()
	item, err := NewCandidate(checkID, "Potential issue", "medium", "low", "Review the endpoint.", "GET", target, ref,
		time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	return item
}

func TestRenderJSONIncludesStableMetadataAndRemediation(t *testing.T) {
	item := reportFixture(t, "api.authz.object_access", "http://localhost:3000/rest/basket/7", strings.Repeat("a", 64))
	encoded, err := RenderJSON([]Finding{item})
	if err != nil {
		t.Fatal(err)
	}
	var report Report
	if err := json.Unmarshal(encoded, &report); err != nil {
		t.Fatal(err)
	}
	if report.SchemaVersion != ReportSchemaVersion || report.FindingCount != 1 || len(report.Findings) != 1 {
		t.Fatalf("unexpected report: %#v", report)
	}
	got := report.Findings[0]
	if got.ID != item.ID || got.Status != StatusCandidate || len(got.EvidenceRefs) != 1 ||
		!strings.Contains(got.Remediation, "authenticated principal") {
		t.Fatalf("missing report data: %#v", got)
	}
	if strings.Contains(string(encoded), "response_body") || strings.Contains(string(encoded), "token") {
		t.Fatalf("unexpected sensitive/body fields: %s", encoded)
	}
}

func TestRenderMarkdownEscapesUntrustedTextAndLabelsCandidates(t *testing.T) {
	item := reportFixture(t, "api.authz.object_access", "http://localhost:3000/rest/basket/7", strings.Repeat("b", 64))
	item.Title = "Title\n## injected | `code`"
	item.Description = "Description\n- injected"
	encoded, err := RenderMarkdown([]Finding{item})
	if err != nil {
		t.Fatal(err)
	}
	text := string(encoded)
	if strings.Contains(text, "\n## injected") || strings.Contains(text, "\n- injected") {
		t.Fatalf("untrusted text created Markdown structure: %s", text)
	}
	if !strings.Contains(text, "Candidate findings are not confirmed vulnerabilities") {
		t.Fatalf("candidate qualification missing: %s", text)
	}
}

func TestBuildReportSortsAndRejectsDuplicates(t *testing.T) {
	first := reportFixture(t, "check.one", "http://localhost:3000/a", strings.Repeat("a", 64))
	second := reportFixture(t, "check.two", "http://localhost:3000/b", strings.Repeat("b", 64))
	report, err := BuildReport([]Finding{second, first})
	if err != nil {
		t.Fatal(err)
	}
	if report.Findings[0].ID > report.Findings[1].ID {
		t.Fatal("not sorted")
	}
	if _, err := BuildReport([]Finding{first, first}); err == nil {
		t.Fatal("duplicates accepted")
	}
	if _, err := BuildReport([]Finding{{ID: "invalid"}}); err == nil {
		t.Fatal("invalid finding accepted")
	}
}

func TestRenderMarkdownEmptyReport(t *testing.T) {
	encoded, err := RenderMarkdown(nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(encoded), "No findings are recorded.") {
		t.Fatalf("unexpected empty report: %s", encoded)
	}
}
