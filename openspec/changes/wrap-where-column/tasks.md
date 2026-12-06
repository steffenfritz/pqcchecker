# Tasks

## 1. Report

- [x] 1.1 Wrap the `WHERE` cell in `writeTable` (specs "Wrapped cells on a terminal", "Continuation lines", "No wrapping when piped"). Verify with table-driven tests for the wrap function and a golden file with a long reason and a long path, plus the existing equal-width and color-layout checks.
- [x] 1.2 Split long `ALGORITHM` cells before `@`, and wrap only when standard output is a terminal. Verify with tests for the split function, a `wrap` golden file next to the unwrapped ones, and CLI tests for terminal and pipe.

## 2. Checks

- [x] 2.1 Run `gofmt -l .`, `go vet ./...`, `go test ./...` and the eight cross-builds (linux, freebsd, openbsd, darwin × amd64, arm64). Verify that all pass.
- [x] 2.2 Run `openspec validate wrap-where-column --strict`. Verify that it passes.
