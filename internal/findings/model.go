package findings

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/manivelx/Web-API-Security-Toolkit/internal/evidence"
)

type Status string

const (
	StatusCandidate     Status = "candidate"
	StatusValidated     Status = "validated"
	StatusFalsePositive Status = "false_positive"
)

var (
	ErrInvalidFinding    = errors.New("invalid finding")
	ErrInvalidTransition = errors.New("invalid finding status transition")
)

type Validation struct {
	Status      Status `json:"status"`
	EvidenceRef string `json:"evidence_ref"`
	RecordedAt  string `json:"recorded_at"`
}

type Finding struct {
	ID           string      `json:"id"`
	DedupKey     string      `json:"dedup_key"`
	CheckID      string      `json:"check_id"`
	Title        string      `json:"title"`
	Severity     string      `json:"severity"`
	Confidence   string      `json:"confidence"`
	Description  string      `json:"description"`
	Target       string      `json:"target"`
	Method       string      `json:"method"`
	Status       Status      `json:"status"`
	EvidenceRefs []string    `json:"evidence_refs"`
	FirstSeen    string      `json:"first_seen"`
	LastSeen     string      `json:"last_seen"`
	Validation   *Validation `json:"validation,omitempty"`
}

// NewCandidate creates a metadata-only candidate. Its deduplication key is
// stable across runs and deliberately excludes evidence IDs and timestamps.
func NewCandidate(checkID, title, severity, confidence, description, method, target, evidenceRef string, seenAt time.Time) (Finding, error) {
	checkID = strings.TrimSpace(checkID)
	title = strings.TrimSpace(title)
	severity = strings.ToLower(strings.TrimSpace(severity))
	confidence = strings.ToLower(strings.TrimSpace(confidence))
	method = strings.ToUpper(strings.TrimSpace(method))
	if checkID == "" || title == "" || description == "" || target == "" ||
		!validSeverity(severity) || !validConfidence(confidence) ||
		(method != http.MethodGet && method != http.MethodHead) || !validEvidenceRef(evidenceRef) {
		return Finding{}, ErrInvalidFinding
	}
	if seenAt.IsZero() {
		seenAt = time.Now().UTC()
	} else {
		seenAt = seenAt.UTC()
	}
	safeTarget := evidence.RedactURL(target)
	if safeTarget == "[invalid-url]" {
		return Finding{}, ErrInvalidFinding
	}
	key := makeDedupKey(checkID, method, safeTarget)
	return Finding{
		ID:           "WASP-" + key[:16],
		DedupKey:     key,
		CheckID:      checkID,
		Title:        title,
		Severity:     severity,
		Confidence:   confidence,
		Description:  evidence.RedactText(description),
		Target:       safeTarget,
		Method:       method,
		Status:       StatusCandidate,
		EvidenceRefs: []string{strings.ToLower(evidenceRef)},
		FirstSeen:    seenAt.Format(time.RFC3339Nano),
		LastSeen:     seenAt.Format(time.RFC3339Nano),
	}, nil
}

func Merge(existing, incoming Finding) (Finding, error) {
	if validate(existing) != nil || validate(incoming) != nil || existing.DedupKey != incoming.DedupKey {
		return Finding{}, ErrInvalidFinding
	}
	merged := existing
	seen := make(map[string]struct{}, len(existing.EvidenceRefs))
	for _, ref := range existing.EvidenceRefs {
		seen[ref] = struct{}{}
	}
	for _, ref := range incoming.EvidenceRefs {
		if _, ok := seen[ref]; !ok {
			merged.EvidenceRefs = append(merged.EvidenceRefs, ref)
			seen[ref] = struct{}{}
		}
	}
	first, _ := time.Parse(time.RFC3339Nano, merged.FirstSeen)
	incomingFirst, _ := time.Parse(time.RFC3339Nano, incoming.FirstSeen)
	if incomingFirst.Before(first) {
		merged.FirstSeen = incoming.FirstSeen
	}
	last, _ := time.Parse(time.RFC3339Nano, merged.LastSeen)
	incomingLast, _ := time.Parse(time.RFC3339Nano, incoming.LastSeen)
	if incomingLast.After(last) {
		merged.LastSeen = incoming.LastSeen
	}
	return merged, nil
}

// Transition requires independent evidence for every manual state change.
// Automated checks are not permitted to mark a finding validated.
func Transition(finding Finding, next Status, evidenceRef string, at time.Time) (Finding, error) {
	if validate(finding) != nil || finding.Status != StatusCandidate ||
		(next != StatusValidated && next != StatusFalsePositive) || !validEvidenceRef(evidenceRef) {
		return Finding{}, ErrInvalidTransition
	}
	if at.IsZero() {
		at = time.Now().UTC()
	} else {
		at = at.UTC()
	}
	updated := finding
	updated.Status = next
	evidenceRef = strings.ToLower(evidenceRef)
	found := false
	for _, ref := range updated.EvidenceRefs {
		if ref == evidenceRef {
			found = true
			break
		}
	}
	if !found {
		updated.EvidenceRefs = append(updated.EvidenceRefs, evidenceRef)
	}
	updated.Validation = &Validation{
		Status:      next,
		EvidenceRef: evidenceRef,
		RecordedAt:  at.Format(time.RFC3339Nano),
	}
	return updated, nil
}

func validate(f Finding) error {
	if f.ID == "" || len(f.DedupKey) != 64 || f.CheckID == "" || f.Title == "" ||
		!validSeverity(f.Severity) || !validConfidence(f.Confidence) ||
		f.Target == "" || (f.Method != http.MethodGet && f.Method != http.MethodHead) ||
		(f.Status != StatusCandidate && f.Status != StatusValidated && f.Status != StatusFalsePositive) ||
		len(f.EvidenceRefs) == 0 {
		return ErrInvalidFinding
	}
	if evidence.RedactURL(f.Target) != f.Target || evidence.RedactText(f.Description) != f.Description {
		return ErrInvalidFinding
	}
	if _, err := time.Parse(time.RFC3339Nano, f.FirstSeen); err != nil {
		return ErrInvalidFinding
	}
	if _, err := time.Parse(time.RFC3339Nano, f.LastSeen); err != nil {
		return ErrInvalidFinding
	}
	seenRefs := make(map[string]struct{}, len(f.EvidenceRefs))
	for _, ref := range f.EvidenceRefs {
		if !validEvidenceRef(ref) || ref != strings.ToLower(ref) {
			return ErrInvalidFinding
		}
		if _, exists := seenRefs[ref]; exists {
			return ErrInvalidFinding
		}
		seenRefs[ref] = struct{}{}
	}
	if f.DedupKey != makeDedupKey(f.CheckID, f.Method, f.Target) || f.ID != "WASP-"+f.DedupKey[:16] {
		return ErrInvalidFinding
	}
	if f.Status == StatusCandidate && f.Validation != nil {
		return ErrInvalidFinding
	}
	if f.Status != StatusCandidate {
		if f.Validation == nil || f.Validation.Status != f.Status || !validEvidenceRef(f.Validation.EvidenceRef) {
			return ErrInvalidFinding
		}
		if _, exists := seenRefs[f.Validation.EvidenceRef]; !exists {
			return ErrInvalidFinding
		}
		if _, err := time.Parse(time.RFC3339Nano, f.Validation.RecordedAt); err != nil {
			return ErrInvalidFinding
		}
	}
	return nil
}

func makeDedupKey(checkID, method, target string) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{checkID, method, target}, "\x00")))
	return hex.EncodeToString(sum[:])
}

func validEvidenceRef(ref string) bool {
	if len(ref) != 64 {
		return false
	}
	_, err := hex.DecodeString(ref)
	return err == nil
}

func validSeverity(value string) bool {
	switch value {
	case "info", "low", "medium", "high", "critical":
		return true
	}
	return false
}

func validConfidence(value string) bool {
	switch value {
	case "low", "medium", "high":
		return true
	}
	return false
}

// Validate exposes structural validation to the persistence boundary.
func Validate(f Finding) error {
	if err := validate(f); err != nil {
		return fmt.Errorf("%w", err)
	}
	return nil
}
