# Tasks

## 1. Checker

- [ ] 1.1 Collect `IdentityFile` values from all blocks and included files in the config scanner, and report their public keys in the client step (spec "IdentityFile keys"). Verify with table-driven tests and fixtures under `testdata/`: every scenario of "IdentityFile keys" under `nist`, `bsi` and `cnsa2`, and that private key files are never opened.

## 2. Checks and documentation

- [ ] 2.1 Run `gofmt -l .`, `go vet ./...`, `go test ./...`, the eight cross-builds (linux, freebsd, openbsd, darwin × amd64, arm64) and `golangci-lint` if available. Verify that all pass.
- [ ] 2.2 Update README (user keys). Run `openspec validate add-identityfile-keys --strict`. Verify that it passes.
