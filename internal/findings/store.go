package findings

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

const maxFindingRecordBytes = 1 << 20

type snapshot struct {
	Revision int64   `json:"revision"`
	Finding  Finding `json:"finding"`
}

type Store struct {
	Directory string
}

func (s Store) Write(finding Finding) (string, error) {
	if err := Validate(finding); err != nil {
		return "", err
	}
	if !validFindingID(finding.ID) {
		return "", ErrInvalidFinding
	}
	if strings.TrimSpace(s.Directory) == "" {
		return "", fmt.Errorf("finding directory is required")
	}
	if err := os.MkdirAll(s.Directory, 0700); err != nil {
		return "", fmt.Errorf("create finding directory: %w", err)
	}
	if err := os.Chmod(s.Directory, 0700); err != nil {
		return "", fmt.Errorf("secure finding directory permissions: %w", err)
	}

	for attempt := 0; attempt < 10; attempt++ {
		revision, err := s.nextRevision(finding.ID)
		if err != nil {
			return "", err
		}
		entry := snapshot{Revision: revision, Finding: finding}
		data, err := json.MarshalIndent(entry, "", "  ")
		if err != nil {
			return "", fmt.Errorf("encode finding snapshot: %w", err)
		}
		data = append(data, '\n')
		path := s.snapshotPath(finding.ID, revision)
		file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if errors.Is(err, os.ErrExist) {
			continue
		}
		if err != nil {
			return "", fmt.Errorf("create finding snapshot: %w", err)
		}
		writeErr := func() error {
			if _, err := file.Write(data); err != nil {
				return err
			}
			return file.Sync()
		}()
		closeErr := file.Close()
		if writeErr != nil || closeErr != nil {
			_ = os.Remove(path)
			if writeErr != nil {
				return "", fmt.Errorf("write finding snapshot: %w", writeErr)
			}
			return "", fmt.Errorf("close finding snapshot: %w", closeErr)
		}
		return finding.ID, nil
	}
	return "", fmt.Errorf("could not allocate a unique finding revision")
}

func (s Store) Read(id string) (Finding, error) {
	if !validFindingID(id) || strings.TrimSpace(s.Directory) == "" {
		return Finding{}, ErrInvalidFinding
	}
	entries, err := os.ReadDir(s.Directory)
	if err != nil {
		return Finding{}, err
	}
	var latest Finding
	var latestRevision int64 = -1
	found := false
	for _, entry := range entries {
		revision, ok := parseSnapshotName(id, entry.Name())
		if !ok || entry.IsDir() {
			continue
		}
		candidate, err := s.readSnapshot(filepath.Join(s.Directory, entry.Name()), id, revision)
		if err != nil {
			return Finding{}, err
		}
		if !found || revision > latestRevision {
			latest = candidate
			latestRevision = revision
			found = true
		}
	}
	if !found {
		return Finding{}, os.ErrNotExist
	}
	return latest, nil
}

func (s Store) List() ([]Finding, error) {
	if strings.TrimSpace(s.Directory) == "" {
		return nil, fmt.Errorf("finding directory is required")
	}
	entries, err := os.ReadDir(s.Directory)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []Finding{}, nil
		}
		return nil, err
	}
	ids := make(map[string]struct{})
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if len(name) < len("WASP-")+16+1+20+len(".json") {
			continue
		}
		id := name[:len("WASP-")+16]
		if validFindingID(id) {
			if _, ok := parseSnapshotName(id, name); ok {
				ids[id] = struct{}{}
			}
		}
	}
	findings := make([]Finding, 0, len(ids))
	for id := range ids {
		finding, err := s.Read(id)
		if err != nil {
			return nil, err
		}
		findings = append(findings, finding)
	}
	sort.Slice(findings, func(i, j int) bool { return findings[i].ID < findings[j].ID })
	return findings, nil
}


 // Observe merges a fresh automated candidate into the current snapshot. It
 // preserves any manually assigned terminal status and never validates a
 // finding based on automated observations.
func (s Store) Observe(candidate Finding) (Finding, error) {
	if candidate.Status != StatusCandidate || Validate(candidate) != nil {
		return Finding{}, ErrInvalidFinding
	}
	existing, err := s.Read(candidate.ID)
	if errors.Is(err, os.ErrNotExist) {
		if _, writeErr := s.Write(candidate); writeErr != nil {
			return Finding{}, writeErr
		}
		return candidate, nil
	}
	if err != nil {
		return Finding{}, err
	}
	merged, err := Merge(existing, candidate)
	if err != nil {
		return Finding{}, err
	}
	if _, err := s.Write(merged); err != nil {
		return Finding{}, err
	}
	return merged, nil
}

func (s Store) nextRevision(id string) (int64, error) {
	entries, err := os.ReadDir(s.Directory)
	if err != nil {
		return 0, err
	}
	var max int64
	for _, entry := range entries {
		if revision, ok := parseSnapshotName(id, entry.Name()); ok && revision > max {
			max = revision
		}
	}
	return max + 1, nil
}

func (s Store) snapshotPath(id string, revision int64) string {
	return filepath.Join(s.Directory, fmt.Sprintf("%s-%020d.json", id, revision))
}

func (s Store) readSnapshot(path, id string, revision int64) (Finding, error) {
	info, err := os.Stat(path)
	if err != nil {
		return Finding{}, err
	}
	if info.Size() < 1 || info.Size() > maxFindingRecordBytes {
		return Finding{}, ErrInvalidFinding
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return Finding{}, err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var entry snapshot
	if err := decoder.Decode(&entry); err != nil {
		return Finding{}, fmt.Errorf("decode finding snapshot: %w", err)
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return Finding{}, ErrInvalidFinding
	}
	if entry.Revision != revision || entry.Finding.ID != id || Validate(entry.Finding) != nil {
		return Finding{}, ErrInvalidFinding
	}
	return entry.Finding, nil
}

func parseSnapshotName(id, name string) (int64, bool) {
	prefix := id + "-"
	if !strings.HasPrefix(name, prefix) || !strings.HasSuffix(name, ".json") {
		return 0, false
	}
	raw := strings.TrimSuffix(strings.TrimPrefix(name, prefix), ".json")
	if len(raw) != 20 {
		return 0, false
	}
	revision, err := strconv.ParseInt(raw, 10, 64)
	return revision, err == nil && revision > 0
}

func validFindingID(id string) bool {
	if len(id) != len("WASP-")+16 || !strings.HasPrefix(id, "WASP-") {
		return false
	}
	_, err := strconv.ParseUint(strings.TrimPrefix(id, "WASP-"), 16, 64)
	return err == nil
}
