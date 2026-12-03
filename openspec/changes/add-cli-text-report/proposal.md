# Proposal

## Why

After `add-openssh-checker` the tool can inspect SSH, but there is no program to run. This change adds the `pqcchecker` binary with a readable text report and exit codes, so an admin can run it on a server and a monitoring system or CI job can act on the result. It is the first usable version of the tool.

## What Changes

- Add the command `cmd/pqcchecker` with the options `--profile`, `--only`, `--no-color`, `--verbose` and `--version`.
- Add a text report (`internal/report/text`) with a header (tool version, rules version, profile, OS), the findings grouped by checker, and a summary with the number of findings per rating.
- Add exit codes: `0` all green, `1` at least one yellow, `2` at least one red, `3` runtime error.
- Warn in the report when the rule database is an unverified seed.
- Mark summary findings in `checks.Finding` (new field `Summary`), so reports always show them, also when they are green. The OpenSSH checker marks its key exchange summaries.

### Out of scope
- `--format json|tsv|xml|pdf` and `--output` (later changes). The flag `--format` is not added yet, so no unsupported values can be passed.
- `--rules <file>`, because signature verification of external rule files does not exist yet.
- `--probe-localhost`.
- Checkers other than OpenSSH.

### Platforms
The binary builds for linux, freebsd and openbsd on amd64 and arm64. Terminal detection for color uses only the standard library and works the same on all three. The OS shown in the header is `runtime.GOOS`.

## Capabilities

### New Capabilities
- `cli`: options, the text report, and exit codes of the `pqcchecker` command.

### Modified Capabilities
- `checker-framework`: a finding states whether it is a summary.

## Impact

- New `cmd/pqcchecker/main.go` and `internal/report/text`, with tests.
- `docs/DESIGN.md` "CLI & Output" gets updated to the implemented subset.
- Depends on `add-openssh-checker` (stacked branch).
