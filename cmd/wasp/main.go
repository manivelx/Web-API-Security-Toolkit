package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/manivelx/Web-API-Security-Toolkit/internal/checks"
	"github.com/manivelx/Web-API-Security-Toolkit/internal/config"
	"github.com/manivelx/Web-API-Security-Toolkit/internal/evidence"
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

func run(args []string) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		printUsage()
		return nil
	}

	switch args[0] {
	case "version":
		fmt.Printf("wasp %s (commit %s)\n", version, commit)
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
  wasp --help

Scope validation is offline and sends no network traffic.
The request command sends one bounded GET or HEAD request through the
scope-enforcing client, saves redacted metadata (never the body), and runs passive response-header, body-signature, and TLS metadata checks when enabled. It performs no active probes.
The OpenAPI inventory command parses a local 3.x specification offline, records
endpoint/security metadata, and emits conservative candidates without resolving external references.`)
}
