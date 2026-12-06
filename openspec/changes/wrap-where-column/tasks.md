# Tasks

## 1. Report

- [ ] 1.1 Wrap the `WHERE` cell in `writeTable` (spec "Wrapped WHERE cells"). Verify with table-driven tests for the wrap function and a golden file with a long reason and a long path, plus the existing equal-width and color-layout checks.

## 2. Checks

- [ ] 2.1 Run `gofmt -l .`, `go vet ./...`, `go test ./...` and the eight cross-builds (linux, freebsd, openbsd, darwin × amd64, arm64). Verify that all pass.
- [ ] 2.2 Run `openspec validate wrap-where-column --strict`. Verify that it passes.
