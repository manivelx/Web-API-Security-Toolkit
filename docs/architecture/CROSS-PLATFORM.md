# Cross-platform support policy

**Decision:** The core toolkit is cross-platform from the first implementation phase.

## Supported platform targets

| OS | Architectures | Status |
|---|---|---|
| Linux (glibc) | amd64, arm64 | Primary |
| Windows | amd64, arm64 | Primary |
| macOS | amd64, arm64 (Apple Silicon) | Primary |
| FreeBSD | amd64, arm64 where Go supports it | Experimental / later validation |

The initial release CI should build and run unit tests on Linux, Windows, and macOS. FreeBSD is a later CI target after the core platform matrix is stable.

## Portability rules

- Keep the scanner engine, scope policy, DNS/IP checks, HTTP transport, evidence model, and report generation in portable Go.
- Use `path` only for URL paths and `filepath` only for local filesystem paths.
- Never assume `/bin/sh`, Bash, PowerShell, system package managers, or external Unix utilities exist.
- Do not depend on Linux-only procfs, netlink, namespaces, capabilities, or raw sockets in the core.
- Use Go's `os`, `os/exec` (only for optional integrations), `net`, `net/http`, `crypto/tls`, and `runtime` abstractions.
- Isolate OS-specific integrations behind small interfaces and files with Go build constraints.
- Do not weaken security policy to accommodate an OS-specific transport difference.
- Use platform-neutral config paths via `os.UserConfigDir` and data paths via `os.UserConfigDir` / `os.UserCacheDir`.
- Keep CLI output plain-text compatible; add terminal colour only as an optional presentation layer.

## Build and test matrix

Required release checks:
- `go test ./...` on Linux, Windows, and macOS.
- `go vet ./...` on Linux.
- Cross-compilation for Linux, Windows, and macOS amd64/arm64 where supported by the Go toolchain.
- Unit tests must not depend on public internet access, shell utilities, or a particular filesystem layout.

## Optional integrations

Burp Suite, OWASP ZAP, Nuclei, Docker/Podman lab orchestration, and browser tooling are optional adapters. Their absence must not prevent the core CLI from starting or running its built-in checks. Adapter availability is detected explicitly and must never silently change scope enforcement.

## Release principle

A platform is marked supported only after its CI build and test matrix passes. Cross-compilation alone is not evidence of runtime support.
