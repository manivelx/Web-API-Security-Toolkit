package findings

import (
	"errors"
	"strings"
	"testing"
	"time"
)

const evidenceOne = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
const evidenceTwo = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

func TestCandidateDeduplicationIsStableAcrossEvidenceAndTime(t *testing.T) {
	first, err := NewCandidate("api.authz.object_access", "Cross identity access", "medium", "low",
		"Review access for the supplied object.", "GET", "http://localhost:3000/api/items/17", evidenceOne,
		time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	second, err := NewCandidate("api.authz.object_access", "Cross identity access", "medium", "low",
		"Review access for the supplied object.", "GET", "http://localhost:3000/api/items/17", evidenceTwo,
		time.Date(2026, 12, 4, 11, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if first.ID != second.ID || first.DedupKey != second.DedupKey {
		t.Fatal("evidence IDs and timestamps must not affect deduplication")
	}
	if err := Validate(first); err != nil {
		t.Fatalf("candidate did not validate: %v", err)
	}
}

func TestCandidateDeduplicationUsesCheckMethodAndTarget(t *testing.T) {
	base, err := NewCandidate("api.authz.object_access", "Title", "medium", "low", "Description",
		"GET", "http://localhost:3000/api/items/17", evidenceOne, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	otherCheck, _ := NewCandidate("api.authz.function_access", "Title", "medium", "low", "Description",
		"GET", "http://localhost:3000/api/items/17", evidenceOne, time.Now())
	otherTarget, _ := NewCandidate("api.authz.object_access", "Title", "medium", "low", "Description",
		"GET", "http://localhost:3000/api/items/18", evidenceOne, time.Now())
	otherMethod, _ := NewCandidate("api.authz.object_access", "Title", "medium", "low", "Description",
		"HEAD", "http://localhost:3000/api/items/17", evidenceOne, time.Now())
	if base.DedupKey == otherCheck.DedupKey || base.DedupKey == otherTarget.DedupKey || base.DedupKey == otherMethod.DedupKey {
		t.Fatal("different check, method, or target must produce a distinct deduplication key")
	}
}

func TestMergePreservesManualStatusAndUnionsEvidence(t *testing.T) {
	at := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	first, err := NewCandidate("api.authz.object_access", "Title", "medium", "low", "Description",
		"GET", "http://localhost:3000/api/items/17", evidenceOne, at)
	if err != nil {
		t.Fatal(err)
	}
	second, err := NewCandidate("api.authz.object_access", "Title", "medium", "low", "Description",
		"GET", "http://localhost:3000/api/items/17", evidenceTwo, at.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	merged, err := Merge(first, second)
	if err != nil {
		t.Fatal(err)
	}
	if len(merged.EvidenceRefs) != 2 || merged.LastSeen != second.LastSeen {
		t.Fatalf("unexpected merge result: %#v", merged)
	}
	validated, err := Transition(merged, StatusValidated, evidenceTwo, at.Add(2*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	updated, err := Merge(validated, first)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Status != StatusValidated || updated.Validation == nil {
		t.Fatal("new observation must not downgrade a manually validated finding")
	}
}

func TestTransitionRequiresManualEvidenceAndOnlyFromCandidate(t *testing.T) {
	candidate, err := NewCandidate("api.authz.object_access", "Title", "medium", "low", "Description",
		"GET", "http://localhost:3000/api/items/17", evidenceOne, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Transition(candidate, StatusValidated, "bad-ref", time.Now()); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("expected invalid evidence to be rejected, got %v", err)
	}
	validated, err := Transition(candidate, StatusValidated, evidenceTwo, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(validated); err != nil {
		t.Fatalf("validated finding invalid: %v", err)
	}
	if _, err := Transition(validated, StatusFalsePositive, evidenceOne, time.Now()); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("terminal transition should be rejected, got %v", err)
	}
}

func TestCandidateRedactsTargetAndDescription(t *testing.T) {
	candidate, err := NewCandidate("api.authz.object_access", "Title", "medium", "low",
		"Contact alice@example.test and token=secret-value", "GET",
		"http://localhost:3000/api/items/17?access_token=secret-query",
		evidenceOne, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	encoded := candidate.Target + " " + candidate.Description
	for _, secret := range []string{"secret-value", "alice@example.test", "secret-query"} {
		if strings.Contains(encoded, secret) {
			t.Fatalf("sensitive value was not redacted: %s", secret)
		}
	}
}

func TestValidateRejectsTamperedIdentityAndSensitiveMetadata(t *testing.T) {
	candidate, err := NewCandidate("api.authz.object_access", "Title", "medium", "low", "Description",
		"GET", "http://localhost:3000/api/items/17", evidenceOne, time.Now())
	if err != nil {
		t.Fatal(err)
	}

	shortKey := candidate
	shortKey.DedupKey = "x"
	if err := Validate(shortKey); !errors.Is(err, ErrInvalidFinding) {
		t.Fatalf("short dedup key should be rejected without panic: %v", err)
	}
	secretTarget := candidate
	secretTarget.Target = "http://localhost:3000/api/items/17?access_token=secret"
	if err := Validate(secretTarget); !errors.Is(err, ErrInvalidFinding) {
		t.Fatalf("unredacted target should be rejected: %v", err)
	}
	badDescription := candidate
	badDescription.Description = "token=secret"
	if err := Validate(badDescription); !errors.Is(err, ErrInvalidFinding) {
		t.Fatalf("unredacted description should be rejected: %v", err)
	}
}
