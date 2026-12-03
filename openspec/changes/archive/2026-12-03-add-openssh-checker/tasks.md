# Tasks

## 1. Rule data for OpenSSH

- [x] 1.1 Add the OpenSSH entries from D8 to `internal/rules/rules.json` (contexts `ssh-kex`, `ssh-cipher`, `ssh-mac`, `ssh-sig`, `ssh-key`), the sources, and the hints, including `ssh-kex-add-pq`. Change `rsa-sha2-sig` to a single `yellow`. Verify with a table-driven test in `internal/rules` that every name printed by `ssh -Q` on OpenSSH 10.6 (fixture `internal/rules/testdata/openssh-10.6-Q.txt`) resolves to a known entry, plus one rating check per table row for all three profiles.

## 2. Environment and program execution

- [x] 2.1 Add `Env` (D2) and the production runner with absolute paths, no shell, a fixed environment and a 5-second timeout. Verify with tests that run a short-lived helper program (the test binary itself via `os.Args[0]`) for success, non-zero exit and timeout.
- [x] 2.2 Implement the binary and config directory lookup (D3) for base and ports locations. Verify with table-driven tests over file trees built in a temp dir (so file modes like `0000` survive) for Linux/OpenBSD base, FreeBSD ports-only, and FreeBSD with both.

## 3. Parsers

- [x] 3.1 Parse `-T`/`-G` output into keyword → list and `-Q` output into a set. Verify with recorded output fixtures from OpenSSH 10.6.
- [x] 3.2 Implement the configured-state scanner (D5): comments, `=` syntax, case-insensitive keywords, recursive `Include` globs with a depth limit, stop at `Match`/non-wildcard `Host`, first value wins, `+`/`-`/`^` modifiers. Verify with table-driven fixture configs, including an include loop and a directive inside a `Match` block.
- [x] 3.3 Implement the public key parser (D6) for `.pub` lines and `authorized_keys` lines with quoted options. Verify with fixtures for RSA 1024/3072, Ed25519, ECDSA P-384, sk-Ed25519, `ssh-mldsa44-ed25519`, a certificate, a line with a mismatching type label, and a line with options containing spaces. Assert that comments and options never appear in the result.

## 4. Checker

- [x] 4.1 Server and client algorithm findings with effective, supported and configured state (spec "Server algorithms", "Client algorithms", "Supported state", "Configured state"). Verify with table-driven tests against fixture trees and recorded tool output, for all three profiles.
- [x] 4.2 Fallback without `sshd -T` (spec "Fallback without effective server configuration"). Verify with tests for a failing `sshd -T`, an explicit directive, a missing directive and a `+` modifier.
- [x] 4.3 Key exchange summary per side (D7). Verify with tests for PQ offered, classical only, only weak, and unknown list.
- [x] 4.4 Host key and user key findings (spec "Host keys", "User keys", "No private key material"). Verify with fixture trees that contain private key files with mode `0000` (the test fails if they are opened), an unreadable `authorized_keys` (skipped when running as root) and a root home.
- [x] 4.5 Missing installation, unreadable files and program failures (spec "Missing installation and unreadable files", "Safe program execution"). Verify with tests for no `sshd`, no `ssh`, a timing-out fake runner, and a permission-denied config file.
- [x] 4.6 Wire up `Checker` (`Name() == "ssh"`, all three OS) with a production `Env` constructor. Verify with a test that `checks.Registry` runs it against a fixture `Env`.

## 5. Integration checks

- [x] 5.1 Run `gofmt -l .`, `go vet ./...`, `go test ./...` and the six cross-builds from `docs/DESIGN.md`. Verify that all pass.
- [x] 5.2 Run the checker against the development machine's real OpenSSH through a temporary test (not committed) and compare its algorithm list with `ssh -G`. Verify that every listed name appears with a non-`info` rating.
- [x] 5.3 Run `openspec validate add-openssh-checker --strict`. Verify that it passes.

## 6. Review fixes

- [x] 6.1 Treat algorithms in an effective list as supported; use `ssh -Q` only in the fallback, with `-Q key` plus `-Q sig` for signature keywords on old OpenSSH. Verify with `TestSupportedOnOldOpenSSH` and the updated fallback test.
- [x] 6.2 Read every file through `readFile` (regular file, at most 1 MiB). Verify with `TestSpecialFiles` (FIFO include, FIFO `authorized_keys`, oversized `.pub`).
- [x] 6.3 Replace `slicesAnyPQ` with `slices.ContainsFunc`. Verify with `go test ./...`.

## Workflow follow-up

- Update `docs/DESIGN.md` "Checks" with the decisions on root fallback and user scope.
- Archive after review.
