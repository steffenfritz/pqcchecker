# Proposal

## Why

The repository has a design (`docs/DESIGN.md`) but no code. Every later change (the individual checkers, report formats, `rulegen`) depends on three foundations: a Go module, a common contract for checkers and their findings, and a loader for the embedded rule database. These need to exist first so later changes can build on them in parallel.

## What Changes

- Add a Go module `github.com/steffenfritz/pqcchecker` with no third-party dependencies.
- Add the checker contract: a `Checker` interface, and `Finding`, `Rating`, `Component` and state types that every checker returns. This includes the `skipped (permission denied)` outcome. A small registry and runner selects checkers by OS and keeps one failing checker from stopping the others.
- Add the rule database package `internal/rules`:
  - an initial `rules.json`, embedded at build time, with a minimal seed of entries,
  - `schema.json` (JSON Schema) describing the format,
  - a loader that decodes, validates and indexes the rules, and looks up ratings by name, context, profile and key size,
  - a fixed set of name contexts by program and role (e.g. `ssh-key` vs. `ssh-sig`), so a name like `ssh-rsa` can mean a key type in one context and a SHA-1 signature in another,
  - profile parsing (`nist`, `bsi`, `cnsa2`) for the later CLI.
- Loading an external rule file is supported at API level (from an `io.Reader`), so `--rules` can use it later.

### Out of scope
- Any concrete checker (OpenSSH, TLS, …).
- The CLI binary, flags, report formats and exit codes.
- Signature verification of external rule files (separate change, required before `--rules` is exposed on the CLI).
- `tools/rulegen` and the rule maintenance pipeline.
- Complete or verified rule content. The seed entries only exercise the loader and are marked as unverified.
- Runtime capability detection and version comparison for the *supported*/*effective* states.

### Platforms
The code in this change is platform-independent (pure Go, no OS calls). It must build for linux, freebsd and openbsd on amd64 and arm64. There are no platform differences.

## Capabilities

### New Capabilities
- `rule-database`: loading, validating and querying the rule database (algorithms, names per context, ratings per profile and key size, hints, sources).
- `checker-framework`: the contract between checkers and the rest of the tool: what a checker declares, and what a finding contains, including skipped checks.

### Modified Capabilities
- None (no existing specs).

## Impact

- New files: `go.mod`, `internal/rules/` (`rules.go`, `rules.json`, `schema.json`, tests), `internal/checks/` (`checker.go`, tests).
- Dependencies: Go standard library only.
- No user-visible behavior yet: there is no binary.
