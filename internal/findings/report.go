package findings

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

const ReportSchemaVersion = "1.0"

type Report struct {
	SchemaVersion string          `json:"schema_version"`
	FindingCount  int             `json:"finding_count"`
	Findings      []ReportFinding `json:"findings"`
}

type ReportFinding struct {
	ID           string      `json:"id"`
	CheckID      string      `json:"check_id"`
	Title        string      `json:"title"`
	Severity     string      `json:"severity"`
	Confidence   string      `json:"confidence"`
	Status       Status      `json:"status"`
	Description  string      `json:"description"`
	Target       string      `json:"target"`
	Method       string      `json:"method"`
	Remediation  string      `json:"remediation"`
	EvidenceRefs []string    `json:"evidence_refs"`
	FirstSeen    string      `json:"first_seen"`
	LastSeen     string      `json:"last_seen"`
	Validation   *Validation `json:"validation,omitempty"`
}

// BuildReport validates and deterministically orders metadata-only findings.
func BuildReport(items []Finding) (Report, error) {
	report := Report{
		SchemaVersion: ReportSchemaVersion,
		Findings:      make([]ReportFinding, 0, len(items)),
	}
	seen := make(map[string]struct{}, len(items))
	for _, item := range items {
		if err := Validate(item); err != nil {
			return Report{}, fmt.Errorf("invalid finding %q: %w", item.ID, err)
		}
		if _, exists := seen[item.ID]; exists {
			return Report{}, fmt.Errorf("duplicate finding %q", item.ID)
		}
		seen[item.ID] = struct{}{}
		refs := append([]string(nil), item.EvidenceRefs...)
		sort.Strings(refs)
		report.Findings = append(report.Findings, ReportFinding{
			ID:           item.ID,
			CheckID:      item.CheckID,
			Title:        item.Title,
			Severity:     item.Severity,
			Confidence:   item.Confidence,
			Status:       item.Status,
			Description:  item.Description,
			Target:       item.Target,
			Method:       item.Method,
			Remediation:  remediationFor(item.CheckID),
			EvidenceRefs: refs,
			FirstSeen:    item.FirstSeen,
			LastSeen:     item.LastSeen,
			Validation:   item.Validation,
		})
	}
	sort.Slice(report.Findings, func(i, j int) bool {
		return report.Findings[i].ID < report.Findings[j].ID
	})
	report.FindingCount = len(report.Findings)
	return report, nil
}

func RenderJSON(items []Finding) ([]byte, error) {
	report, err := BuildReport(items)
	if err != nil {
		return nil, err
	}
	var output bytes.Buffer
	encoder := json.NewEncoder(&output)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(report); err != nil {
		return nil, err
	}
	return output.Bytes(), nil
}

func RenderMarkdown(items []Finding) ([]byte, error) {
	report, err := BuildReport(items)
	if err != nil {
		return nil, err
	}
	var output strings.Builder
	output.WriteString("# Web & API Security Toolkit — Findings Report\n\n")
	fmt.Fprintf(&output, "- Schema version: %s\n- Findings: %d\n\n", report.SchemaVersion, report.FindingCount)
	if report.FindingCount == 0 {
		output.WriteString("No findings are recorded.\n")
		return []byte(output.String()), nil
	}
	counts := map[Status]int{}
	for _, item := range report.Findings {
		counts[item.Status]++
	}
	output.WriteString("## Status summary\n\n")
	fmt.Fprintf(&output, "- Candidate: %d\n- Validated: %d\n- False positive: %d\n\n",
		counts[StatusCandidate], counts[StatusValidated], counts[StatusFalsePositive])
	output.WriteString("## Findings\n")
	for _, item := range report.Findings {
		fmt.Fprintf(&output, "\n### %s — %s\n\n", markdownText(item.ID), markdownText(item.Title))
		fmt.Fprintf(&output, "- **Status:** %s\n- **Severity:** %s\n- **Confidence:** %s\n- **Check:** %s\n- **Request:** %s %s\n",
			markdownText(string(item.Status)), markdownText(item.Severity), markdownText(item.Confidence),
			markdownText(item.CheckID), markdownText(item.Method), inlineCode(item.Target))
		fmt.Fprintf(&output, "- **First seen:** %s\n- **Last seen:** %s\n\n",
			markdownText(item.FirstSeen), markdownText(item.LastSeen))
		fmt.Fprintf(&output, "**Description:** %s\n\n**Remediation guidance:** %s\n\n",
			markdownText(item.Description), markdownText(item.Remediation))
		output.WriteString("**Evidence references:**\n")
		for _, ref := range item.EvidenceRefs {
			fmt.Fprintf(&output, "- %s\n", inlineCode(ref))
		}
		if item.Validation != nil {
			fmt.Fprintf(&output, "\n**Manual review:** %s using evidence %s at %s\n",
				markdownText(string(item.Validation.Status)), inlineCode(item.Validation.EvidenceRef),
				markdownText(item.Validation.RecordedAt))
		}
	}
	output.WriteString("\n---\n\nThis report contains finding metadata and evidence references only. It does not include response bodies, credentials, cookies, or raw identity labels. Candidate findings are not confirmed vulnerabilities.\n")
	return []byte(output.String()), nil
}

func remediationFor(checkID string) string {
	switch checkID {
	case "api.authz.object_access":
		return "Verify object ownership on every request using the authenticated principal; deny cross-account access by default and add second-account regression tests."
	default:
		return "Review the affected endpoint and check-specific evidence, confirm the root cause, and apply the least-privilege remediation appropriate to the verified issue."
	}
}

func markdownText(value string) string {
	value = strings.ReplaceAll(value, "\\", "\\\\")
	value = strings.ReplaceAll(value, "`", "\\`")
	value = strings.ReplaceAll(value, "|", "\\|")
	value = strings.ReplaceAll(value, "\r", " ")
	value = strings.ReplaceAll(value, "\n", " ")
	return value
}

func inlineCode(value string) string {
	return "`" + strings.ReplaceAll(value, "`", "\\`") + "`"
}
