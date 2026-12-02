package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/manivelx/Web-API-Security-Toolkit/internal/config"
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
		scope, err := config.LoadScope(*scopePath)
		if err != nil {
			return err
		}
		fmt.Printf("Scope valid: %s (%d host(s), %d request(s) max)\n",
			scope.Assessment.ID, len(scope.Targets.Hosts), scope.Limits.MaxRequests)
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
  wasp --help

Scope validation is offline and sends no network traffic.
The request command and assessment engine are not implemented yet.`)
}
