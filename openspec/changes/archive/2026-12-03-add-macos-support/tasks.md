# Tasks

## 1. OpenSSH checker on macOS

- [x] 1.1 Rework `locate` to the prefix list from D1, including `opt/homebrew/`. Verify with the `TestLocate` table extended by Apple silicon Homebrew only, system plus Homebrew, and Intel Homebrew (`usr/local/`).
- [x] 1.2 Add `darwin` to the OpenSSH checker's `OS()`. Verify with a registry test that runs it for `darwin`.

## 2. CLI

- [x] 2.1 Build the unsupported-OS message from the selected checkers' `OS()` (D3). Verify with the `run` test for `netbsd`, asserting the sorted list `darwin, freebsd, linux, openbsd`.

## 3. Documentation and builds

- [x] 3.1 Update `docs/DESIGN.md` (intro, Decisions table, platform notes, build loop) and the `context` in `openspec/config.yaml` to include macOS. Verify that `TestDesignExampleLoads` still passes.
- [x] 3.2 Run `gofmt -l .`, `go vet ./...`, `go test ./...` and the eight cross-builds (linux, freebsd, openbsd, darwin × amd64, arm64). Verify that all pass.
- [x] 3.3 Build the binary and run it natively on macOS without root. Verify that it reports the system client, the user keys and a skipped server check, with an exit code matching the worst rating.
- [x] 3.4 Run `openspec validate add-macos-support --strict`. Verify that it passes.
