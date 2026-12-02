package main

import (
	"context"
	"flag"
	"fmt"
	"os"

	"github.com/manivelx/Web-API-Security-Toolkit/internal/config"
	"github.com/manivelx/Web-API-Security-Toolkit/internal/netx"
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
	case "request":
		fs := flag.NewFlagSet("request", flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		scopePath := fs.String("scope", "", "path to scope YAML")
		method := fs.String("method", "GET", "HTTP method (GET or HEAD)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *scopePath == "" || fs.NArg() != 1 {
			return fmt.Errorf("expected: wasp request --scope <file> [--method GET|HEAD] <url>")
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
		fmt.Printf("%s %d (%d response bytes)\n", *method, result.StatusCode, len(result.Body))
		return nil
	default:
		return fmt.Errorf("unknown command %q (try --help)", args[0])
	}
}

func printUsage() {
	fmt.Println(`wasp — Web & API Security Toolkit

Usage:
  wasp version
  wasp scope validate --scope <file>
  wasp request --scope <file> [--method GET|HEAD] <url>
  wasp --help

Scope validation is offline and sends no network traffic.
The request command sends one bounded GET or HEAD request through the
scope-enforcing client. It is a transport smoke test, not a scanner.`)
}
