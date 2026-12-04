package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"time"

	"github.com/manivelx/Web-API-Security-Toolkit/internal/active"
	"github.com/manivelx/Web-API-Security-Toolkit/internal/checks"
	"github.com/manivelx/Web-API-Security-Toolkit/internal/config"
	"github.com/manivelx/Web-API-Security-Toolkit/internal/evidence"
	"github.com/manivelx/Web-API-Security-Toolkit/internal/findings"
	"github.com/manivelx/Web-API-Security-Toolkit/internal/netx"
	"github.com/manivelx/Web-API-Security-Toolkit/internal/openapi"
	"github.com/manivelx/Web-API-Security-Toolkit/internal/scope"
)

var (
	version = "0.1.0-dev"
	commit  = "unknown"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "wasp:", err)
		os.Exit(1)
	}
}

func buildSettings() []debug.BuildSetting {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return nil
	}
	return info.Settings
}

func resolvedCommit(explicit string, settings []debug.BuildSetting) string {
	if explicit != "" && explicit != "unknown" {
		return shortCommit(explicit)
	}
	for _, setting := range settings {
		if setting.Key == "vcs.revision" && setting.Value != "" {
			return shortCommit(setting.Value)
		}
	}
	return "unknown"
}

func shortCommit(value string) string {
	value = strings.TrimSpace(value)
	if len(value) > 12 {
		return value[:12]
	}
	return value
}

func run(args []string) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		printUsage()
		return nil
	}

	switch args[0] {
	case "version":
		fmt.Printf("wasp %s (commit %s)\n", version, resolvedCommit(commit, buildSettings()))
		return nil
	case "scope":
		if len(args) < 2 || args[1] != "validate" {
			return fmt.Errorf("expected: wasp scope validate --scope <file>")
		}
		fs := flag.NewFlagSet("scope validate", flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		scopePath := fs.String("scope", "", "path to scope YAML")
		if err := fs.Parse(args[2:]); err != nil {
			return err
		}
		if *scopePath == "" {
			return fmt.Errorf("--scope is required")
		}
		cfg, err := config.LoadScope(*scopePath)
		if err != nil {
			return err
		}
		fmt.Printf("Scope valid: %s (%d host(s), %d request(s) max)\n",
			cfg.Assessment.ID, len(cfg.Targets.Hosts), cfg.Limits.MaxRequests)
		return nil
	case "evidence":
		if len(args) < 2 || args[1] != "show" {
			return fmt.Errorf("expected: wasp evidence show --dir <directory> <reference>")
		}
		fs := flag.NewFlagSet("evidence show", flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		directory := fs.String("dir", ".wasp/evidence", "evidence store directory")
		if err := fs.Parse(args[2:]); err != nil {
			return err
		}
		if fs.NArg() != 1 {
			return fmt.Errorf("expected: wasp evidence show --dir <directory> <reference>")
		}
		record, err := (evidence.Store{Directory: *directory}).Read(fs.Arg(0))
		if err != nil {
			return fmt.Errorf("read evidence: %w", err)
		}
		encoder := json.NewEncoder(os.Stdout)
		encoder.SetIndent("", "  ")
		return encoder.Encode(record)
	case "openapi":
		return runOpenAPI(args[1:])
	case "active":
		return runActive(args[1:])
	case "findings":
		return runFindings(args[1:])
	case "request":
		fs := flag.NewFlagSet("request", flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		scopePath := fs.String("scope", "", "path to scope YAML")
		method := fs.String("method", "GET", "HTTP method (GET or HEAD)")
		evidenceDir := fs.String("evidence-dir", ".wasp/evidence", "directory for redacted evidence metadata")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *scopePath == "" || fs.NArg() != 1 {
			return fmt.Errorf("expected: wasp request --scope <file> [--method GET|HEAD] [--evidence-dir <dir>] <url>")
		}
		cfg, err := config.LoadScope(*scopePath)
		if err != nil {
			return err
		}
		policy, err := scope.New(cfg)
		if err != nil {
			return err
		}
		client, err := netx.New(policy, cfg.Limits, nil)
		if err != nil {
			return err
		}
		result, err := client.Do(context.Background(), *method, fs.Arg(0))
		if err != nil {
			return err
		}
		record, err := evidence.NewRecordWithTLS(*method, fs.Arg(0), result.StatusCode, result.Header, int64(len(result.Body)), result.TLS, time.Now())
		if err != nil {
			return fmt.Errorf("prepare redacted evidence: %w", err)
		}
		ref, err := (evidence.Store{Directory: *evidenceDir}).Write(record)
		if err != nil {
			return fmt.Errorf("save redacted evidence: %w", err)
		}
		fmt.Printf("%s %d (%d response bytes)\nEvidence: %s\n", *method, result.StatusCode, len(result.Body), ref)
		if cfg.Mode.Passive {
			findings := checks.Analyze(fs.Arg(0), result.Header, ref)
			findings = append(findings, checks.AnalyzeBody(result.Body, result.Header.Get("Content-Type"), ref)...)
			findings = append(findings, checks.AnalyzeTLS(result.TLS, ref)...)
			if len(findings) == 0 {
				fmt.Println("Passive checks: no candidates")
			} else {
				fmt.Printf("Passive candidates: %d\n", len(findings))
				for _, finding := range findings {
					fmt.Printf("- [%s] %s: %s (evidence %s)\n",
						finding.Severity, finding.Title, finding.Description, finding.EvidenceRef)
				}
			}
		}
		return nil
	default:
		return fmt.Errorf("unknown command %q (try --help)", args[0])
	}
}

func runActive(args []string) error {
	if len(args) == 0 || args[0] != "compare-object" {
		return fmt.Errorf("expected: wasp active compare-object --scope <file> --url <url> --owner-token-env <name> --other-token-env <name> --confirm-authorized-lab")
	}
	fs := flag.NewFlagSet("active compare-object", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	scopePath := fs.String("scope", "", "path to active-enabled scope YAML")
	targetURL := fs.String("url", "", "exact object URL supplied by the operator")
	ownerEnv := fs.String("owner-token-env", "", "environment variable containing the owner Bearer token")
	otherEnv := fs.String("other-token-env", "", "environment variable containing the other identity Bearer token")
	evidenceDir := fs.String("evidence-dir", ".wasp/evidence", "directory for redacted response metadata")
	findingsDir := fs.String("findings-dir", ".wasp/findings", "directory for finding snapshots")
	confirmed := fs.Bool("confirm-authorized-lab", false, "acknowledge that this exact target is an authorised lab")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 0 || *scopePath == "" || *targetURL == "" ||
		*ownerEnv == "" || *otherEnv == "" {
		return fmt.Errorf("scope, URL, both token environment-variable names, and --confirm-authorized-lab are required")
	}
	if !*confirmed {
		return fmt.Errorf("active lab acknowledgement required: pass --confirm-authorized-lab")
	}
	if !validEnvironmentName(*ownerEnv) || !validEnvironmentName(*otherEnv) || *ownerEnv == *otherEnv {
		return fmt.Errorf("two distinct valid token environment-variable names are required")
	}
	cfg, err := config.LoadScope(*scopePath)
	if err != nil {
		return err
	}
	if !cfg.Mode.Active {
		return fmt.Errorf("active comparison refused: scope must set mode.active=true")
	}
	policy, err := scope.New(cfg)
	if err != nil {
		return err
	}
	if _, err := policy.AuthorizeURL(*targetURL, "GET"); err != nil {
		return fmt.Errorf("object URL is outside the configured GET scope: %w", err)
	}
	ownerToken, ownerOK := os.LookupEnv(*ownerEnv)
	otherToken, otherOK := os.LookupEnv(*otherEnv)
	// Remove the credentials from this process environment immediately after
	// reading them; the values are used only for the two in-memory requests.
	_ = os.Unsetenv(*ownerEnv)
	_ = os.Unsetenv(*otherEnv)
	if !ownerOK || !otherOK || ownerToken == "" || otherToken == "" {
		return fmt.Errorf("both named identity environment variables must contain non-empty credentials")
	}
	if ownerToken == otherToken {
		return active.ErrIdenticalCredentials
	}
	client, err := netx.New(policy, cfg.Limits, nil)
	if err != nil {
		return err
	}
	comparison, err := active.CompareObject(context.Background(), client, *targetURL, ownerToken, otherToken)
	if err != nil {
		return err
	}

	store := evidence.Store{Directory: *evidenceDir}
	ownerRecord, err := evidence.NewRecordWithTLS("GET", *targetURL, comparison.Owner.StatusCode,
		comparison.Owner.Header, comparison.Owner.BodySize, comparison.Owner.TLS, time.Now())
	if err != nil {
		return fmt.Errorf("prepare owner evidence: %w", err)
	}
	ownerRef, err := store.Write(ownerRecord)
	if err != nil {
		return fmt.Errorf("save owner evidence: %w", err)
	}
	fmt.Printf("Owner identity: HTTP %d (%d response bytes)\n", comparison.Owner.StatusCode, comparison.Owner.BodySize)
	fmt.Printf("Owner evidence: %s\n", ownerRef)
	var otherRef string
	if comparison.Other.StatusCode > 0 {
		otherRecord, err := evidence.NewRecordWithTLS("GET", *targetURL, comparison.Other.StatusCode,
			comparison.Other.Header, comparison.Other.BodySize, comparison.Other.TLS, time.Now())
		if err != nil {
			return fmt.Errorf("prepare other-identity evidence: %w", err)
		}
		otherRef, err = store.Write(otherRecord)
		if err != nil {
			return fmt.Errorf("save other-identity evidence: %w", err)
		}
		fmt.Printf("Other identity: HTTP %d (%d response bytes)\n", comparison.Other.StatusCode, comparison.Other.BodySize)
		fmt.Printf("Other evidence: %s\n", otherRef)
	}
	fmt.Printf("Outcome: %s\n%s\n", comparison.Outcome, comparison.Explanation)
	if comparison.Candidate {
		candidate, err := findings.NewCandidate(
			"api.authz.object_access",
			"Potential cross-identity object access",
			"medium",
			"low",
			"Both identities received matching successful, non-empty representations for the supplied object URL. Confirm that the object belongs exclusively to the owner identity and is not intentionally shared. This is a review candidate, not a confirmed vulnerability.",
			"GET",
			*targetURL,
			ownerRef,
			time.Now(),
		)
		if err != nil {
			return fmt.Errorf("prepare finding candidate: %w", err)
		}
		stored, err := (findings.Store{Directory: *findingsDir}).Observe(candidate)
		if err != nil {
			return fmt.Errorf("store finding candidate: %w", err)
		}
		otherCandidate, err := findings.NewCandidate(
			"api.authz.object_access",
			"Potential cross-identity object access",
			"medium",
			"low",
			"Both identities received matching successful, non-empty representations for the supplied object URL. Confirm that the object belongs exclusively to the owner identity and is not intentionally shared. This is a review candidate, not a confirmed vulnerability.",
			"GET",
			*targetURL,
			otherRef,
			time.Now(),
		)
		if err != nil {
			return fmt.Errorf("prepare second finding observation: %w", err)
		}
		stored, err = (findings.Store{Directory: *findingsDir}).Observe(otherCandidate)
		if err != nil {
			return fmt.Errorf("merge second finding observation: %w", err)
		}
		fmt.Printf("Finding: %s (%s)\n", stored.ID, stored.Status)
		fmt.Println("Finding status: candidate (manual validation required; not a confirmed vulnerability)")
	}
	return nil
}

func runFindings(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("expected: wasp findings list|show|transition|report")
	}
	switch args[0] {
	case "list":
		fs := flag.NewFlagSet("findings list", flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		directory := fs.String("dir", ".wasp/findings", "finding store directory")
		status := fs.String("status", "", "optional status filter")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 0 {
			return fmt.Errorf("findings list accepts no positional arguments")
		}
		if *status != "" && *status != string(findings.StatusCandidate) &&
			*status != string(findings.StatusValidated) && *status != string(findings.StatusFalsePositive) {
			return fmt.Errorf("invalid finding status filter")
		}
		items, err := (findings.Store{Directory: *directory}).List()
		if err != nil {
			return fmt.Errorf("list findings: %w", err)
		}
		if *status != "" {
			filtered := items[:0]
			for _, item := range items {
				if string(item.Status) == *status {
					filtered = append(filtered, item)
				}
			}
			items = filtered
		}
		encoder := json.NewEncoder(os.Stdout)
		encoder.SetIndent("", "  ")
		return encoder.Encode(items)
	case "show":
		fs := flag.NewFlagSet("findings show", flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		directory := fs.String("dir", ".wasp/findings", "finding store directory")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 1 {
			return fmt.Errorf("expected: wasp findings show [--dir <directory>] <finding-id>")
		}
		item, err := (findings.Store{Directory: *directory}).Read(fs.Arg(0))
		if err != nil {
			return fmt.Errorf("read finding: %w", err)
		}
		encoder := json.NewEncoder(os.Stdout)
		encoder.SetIndent("", "  ")
		return encoder.Encode(item)
	case "report":
		fs := flag.NewFlagSet("findings report", flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		directory := fs.String("dir", ".wasp/findings", "finding store directory")
		format := fs.String("format", "markdown", "report format: markdown or json")
		outputPath := fs.String("out", "", "optional output file (must not already exist)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 0 {
			return fmt.Errorf("findings report accepts no positional arguments")
		}
		items, err := (findings.Store{Directory: *directory}).List()
		if err != nil {
			return fmt.Errorf("list findings for report: %w", err)
		}
		var output []byte
		switch *format {
		case "markdown":
			output, err = findings.RenderMarkdown(items)
		case "json":
			output, err = findings.RenderJSON(items)
		default:
			return fmt.Errorf("report format must be markdown or json")
		}
		if err != nil {
			return fmt.Errorf("render findings report: %w", err)
		}
		if *outputPath == "" {
			_, err = os.Stdout.Write(output)
			return err
		}
		file, err := os.OpenFile(*outputPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return fmt.Errorf("create report file: %w", err)
		}
		writeErr := func() error {
			if _, err := file.Write(output); err != nil {
				return err
			}
			return file.Sync()
		}()
		closeErr := file.Close()
		if writeErr != nil || closeErr != nil {
			_ = os.Remove(*outputPath)
			if writeErr != nil {
				return fmt.Errorf("write report file: %w", writeErr)
			}
			return fmt.Errorf("close report file: %w", closeErr)
		}
		fmt.Printf("Findings report: %s (%d finding(s), %s)\n", *outputPath, len(items), *format)
		return nil
	case "transition":
		fs := flag.NewFlagSet("findings transition", flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		directory := fs.String("dir", ".wasp/findings", "finding store directory")
		evidenceDir := fs.String("evidence-dir", ".wasp/evidence", "evidence store directory")
		id := fs.String("id", "", "finding ID")
		status := fs.String("status", "", "validated or false_positive")
		evidenceRef := fs.String("evidence-ref", "", "independent evidence reference")
		confirmed := fs.Bool("confirm-manual-review", false, "confirm manual review of the evidence and finding")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 0 || *id == "" || *evidenceRef == "" || !*confirmed {
			return fmt.Errorf("finding ID, evidence reference, and --confirm-manual-review are required")
		}
		var next findings.Status
		switch *status {
		case string(findings.StatusValidated):
			next = findings.StatusValidated
		case string(findings.StatusFalsePositive):
			next = findings.StatusFalsePositive
		default:
			return fmt.Errorf("status must be validated or false_positive")
		}
		if _, err := (evidence.Store{Directory: *evidenceDir}).Read(*evidenceRef); err != nil {
			return fmt.Errorf("validation evidence reference is unavailable or invalid")
		}
		store := findings.Store{Directory: *directory}
		current, err := store.Read(*id)
		if err != nil {
			return fmt.Errorf("read finding: %w", err)
		}
		updated, err := findings.Transition(current, next, *evidenceRef, time.Now())
		if err != nil {
			return err
		}
		if _, err := store.Write(updated); err != nil {
			return fmt.Errorf("save finding transition: %w", err)
		}
		fmt.Printf("Finding %s status: %s\n", updated.ID, updated.Status)
		return nil
	default:
		return fmt.Errorf("expected: wasp findings list|show|transition")
	}
}

func validEnvironmentName(value string) bool {
	if value == "" {
		return false
	}
	for i, r := range value {
		if !((r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') ||
			(r == '_') || (i > 0 && r >= '0' && r <= '9')) {
			return false
		}
	}
	return true
}

func runOpenAPI(args []string) error {
	if len(args) == 0 || args[0] != "inventory" {
		return fmt.Errorf("expected: wasp openapi inventory --file <spec.yaml> [--out <inventory.json>]")
	}
	fs := flag.NewFlagSet("openapi inventory", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	specPath := fs.String("file", "", "path to a local OpenAPI 3.x YAML/JSON file")
	outputPath := fs.String("out", "", "optional output JSON path (must not already exist)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *specPath == "" || fs.NArg() != 0 {
		return fmt.Errorf("expected: wasp openapi inventory --file <spec.yaml> [--out <inventory.json>]")
	}
	data, err := os.ReadFile(*specPath)
	if err != nil {
		return fmt.Errorf("read OpenAPI specification: %w", err)
	}
	inventory, err := openapi.Parse(data)
	if err != nil {
		return err
	}
	encoded, err := json.MarshalIndent(inventory, "", "  ")
	if err != nil {
		return fmt.Errorf("encode OpenAPI inventory: %w", err)
	}
	encoded = append(encoded, '\n')
	if *outputPath == "" {
		_, err = os.Stdout.Write(encoded)
		return err
	}

	directory := filepath.Dir(*outputPath)
	if directory != "." {
		if err := os.MkdirAll(directory, 0700); err != nil {
			return fmt.Errorf("create inventory directory: %w", err)
		}
	}
	file, err := os.OpenFile(*outputPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return fmt.Errorf("create inventory file: %w", err)
	}
	writeErr := func() error {
		if _, err := file.Write(encoded); err != nil {
			return err
		}
		return file.Sync()
	}()
	closeErr := file.Close()
	if writeErr != nil || closeErr != nil {
		_ = os.Remove(*outputPath)
		if writeErr != nil {
			return fmt.Errorf("write inventory file: %w", writeErr)
		}
		return fmt.Errorf("close inventory file: %w", closeErr)
	}
	fmt.Printf("OpenAPI inventory: %d operations, %d candidates\nOutput: %s\n",
		inventory.EndpointCount, len(inventory.Findings), *outputPath)
	return nil
}

func printUsage() {
	fmt.Println(`wasp — Web & API Security Toolkit

Usage:
  wasp version
  wasp scope validate --scope <file>
  wasp evidence show [--dir <directory>] <reference>
  wasp request --scope <file> [--method GET|HEAD] [--evidence-dir <dir>] <url>
  wasp openapi inventory --file <spec.yaml> [--out <inventory.json>]
  wasp active compare-object --scope <file> --url <url> --owner-token-env <name> --other-token-env <name> --confirm-authorized-lab
  wasp findings list|show|transition|report [--format markdown|json] [--out <file>]
  wasp --help

Scope validation is offline and sends no network traffic.
The request command sends one bounded GET or HEAD request through the
scope-enforcing client, saves redacted metadata (never the body), and runs passive response-header, body-signature, and TLS metadata checks when enabled. It performs no active probes.
The OpenAPI inventory command parses a local 3.x specification offline, records
endpoint/security metadata, and emits conservative candidates without resolving external references.
The active compare-object command requires active-enabled scope, explicit lab acknowledgement,
two distinct Bearer-token environment variables, and one operator-supplied object URL.
It performs at most two sequential GET requests through the scope-enforcing client; it never
persists credentials, response bodies, or body fingerprints.
Finding candidates are stored as redacted, append-only snapshots. Use findings list/show to inspect them;\nUse findings report to export metadata-only Markdown or JSON reports.
manual status transitions require a separate evidence reference and explicit confirmation.`)
}
