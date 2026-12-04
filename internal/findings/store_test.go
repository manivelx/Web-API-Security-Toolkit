package findings

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestStoreWritesImmutableSnapshotsAndReadsLatest(t *testing.T) {
	store := Store{Directory: filepath.Join(t.TempDir(), "findings")}
	at := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	candidate, err := NewCandidate("api.authz.object_access", "Cross identity access", "medium", "low",
		"Review the supplied object.", "GET", "http://localhost:3000/api/basket/5", evidenceOne, at)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Write(candidate); err != nil {
		t.Fatal(err)
	}
	validated, err := Transition(candidate, StatusValidated, evidenceTwo, at.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Write(validated); err != nil {
		t.Fatal(err)
	}

	got, err := store.Read(candidate.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != StatusValidated || got.Validation == nil || got.Validation.EvidenceRef != evidenceTwo {
		t.Fatalf("expected latest validated snapshot, got %#v", got)
	}
	entries, err := os.ReadDir(store.Directory)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("expected two append-only snapshots, got %d", len(entries))
	}
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
			t.Fatalf("finding snapshot permissions are %o, expected 0600", info.Mode().Perm())
		}
	}
}

func TestStoreObserveMergesEvidenceAndPreservesManualStatus(t *testing.T) {
	store := Store{Directory: filepath.Join(t.TempDir(), "findings")}
	at := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	candidate, err := NewCandidate("api.authz.object_access", "Cross identity access", "medium", "low",
		"Review the supplied object.", "GET", "http://localhost:3000/api/basket/5", evidenceOne, at)
	if err != nil {
		t.Fatal(err)
	}
	first, err := store.Observe(candidate)
	if err != nil {
		t.Fatal(err)
	}
	if first.Status != StatusCandidate {
		t.Fatalf("expected candidate, got %s", first.Status)
	}

	validated, err := Transition(first, StatusValidated, evidenceTwo, at.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Write(validated); err != nil {
		t.Fatal(err)
	}

	newObservation, err := NewCandidate("api.authz.object_access", "Cross identity access", "medium", "low",
		"Review the supplied object.", "GET", "http://localhost:3000/api/basket/5", strings.Repeat("c", 64), at.Add(2*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	merged, err := store.Observe(newObservation)
	if err != nil {
		t.Fatal(err)
	}
	if merged.Status != StatusValidated || len(merged.EvidenceRefs) != 3 {
		t.Fatalf("automated observation downgraded or lost evidence: %#v", merged)
	}
}

func TestStoreListIsDeterministicAndIgnoresMissingDirectory(t *testing.T) {
	store := Store{Directory: filepath.Join(t.TempDir(), "not-created")}
	empty, err := store.List()
	if err != nil || len(empty) != 0 {
		t.Fatalf("expected empty list, got %#v, %v", empty, err)
	}
	at := time.Now()
	for _, target := range []string{"http://localhost:3000/z", "http://localhost:3000/a"} {
		candidate, err := NewCandidate("headers.test", "Header finding", "low", "medium", "Review header.",
			"GET", target, evidenceOne, at)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.Write(candidate); err != nil {
			t.Fatal(err)
		}
	}
	listed, err := store.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(listed) != 2 || listed[0].ID > listed[1].ID {
		t.Fatalf("findings are not deterministically sorted: %#v", listed)
	}
}

func TestStoreRejectsCorruptAndOversizedSnapshots(t *testing.T) {
	store := Store{Directory: filepath.Join(t.TempDir(), "findings")}
	candidate, err := NewCandidate("api.authz.object_access", "Title", "medium", "low", "Description",
		"GET", "http://localhost:3000/api/item/1", evidenceOne, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Write(candidate); err != nil {
		t.Fatal(err)
	}
	path := store.snapshotPath(candidate.ID, 1)
	if err := os.WriteFile(path, []byte("{invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Read(candidate.ID); err == nil {
		t.Fatal("corrupt snapshot should be rejected")
	}

	if err := os.WriteFile(path, make([]byte, maxFindingRecordBytes+1), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Read(candidate.ID); !errors.Is(err, ErrInvalidFinding) {
		t.Fatalf("oversized snapshot should be rejected, got %v", err)
	}
}

func TestStoreRejectsTamperedSnapshotFields(t *testing.T) {
	store := Store{Directory: filepath.Join(t.TempDir(), "findings")}
	candidate, err := NewCandidate("api.authz.object_access", "Title", "medium", "low", "Description",
		"GET", "http://localhost:3000/api/item/1", evidenceOne, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Write(candidate); err != nil {
		t.Fatal(err)
	}
	path := store.snapshotPath(candidate.ID, 1)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var record snapshot
	if err := json.Unmarshal(data, &record); err != nil {
		t.Fatal(err)
	}
	record.Finding.Description = "token=exposed-secret"
	data, err = json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Read(candidate.ID); !errors.Is(err, ErrInvalidFinding) {
		t.Fatalf("tampered snapshot should be rejected, got %v", err)
	}
}
