# Tasks

## 1. Rule data and foundation

- [x] 1.1 Add `LibtlsGroups` defaults to `libressl` (D7) with verbatim quotes in the design's audit section, including the pre-4.4 value from the `tls_internal.h` history; `rules_version` `2026.12.3`. Verify with lookups for 4.4.0, an older version and a version before every `from_version`.
  Values and quotes from the `tls_internal.h` history via the GitHub mirror (Q-T1 … Q-T4); lower bound `3.0.0` as for libssl `Groups`.
- [x] 1.2 `tlsconf.Rater.LibtlsGroups` (D6, spec delta `tls-foundation`). Verify with table-driven tests for LibreSSL 4.4, an older LibreSSL and OpenSSL.

## 2. Checker

- [x] 2.1 `smtpd.conf` lexer and parser (D1): comments, continuation, quotes, macros, `include`, the four interpreted directives. First check in the `parse.y` lexer whether macros expand inside quotes and record the result in the design. Verify with table-driven tests and fixtures under `testdata/`: the OpenBSD default configuration, the `smtpd.conf(5)` examples, undefined macro, include depth and relative include.
  Macros are not expanded inside quotes (`parse.y` 1.303 lexer, recorded in the design). The lexer review also showed that `smtp ciphers` has no default in the code, so the libtls default applies (design D5 corrected). Option arguments must be STRINGs as in the grammar, so `pki mx` is rejected like by smtpd (`mx` is a keyword).
- [x] 2.2 Locating `smtpd` and the configuration (D2, D9). Verify with fixture trees for OpenBSD, FreeBSD, Debian, Arch and Homebrew, missing `smtpd`, missing and unreadable configuration (skipped when running as root).
- [x] 2.3 Endpoints and TLS mode (D3, D4). Verify with tests for every scenario of "OpenSMTPD endpoints" and "OpenSMTPD TLS mode" under all three profiles.
- [x] 2.4 Protocols, cipher suites, groups and summary per endpoint (D5, D6). Verify with tests for every scenario of "OpenSMTPD protocols and cipher suites" and "OpenSMTPD TLS groups".
- [x] 2.5 Certificates (D8). Verify with fixture trees: RSA and ECDSA certificates, a key file with mode `0000` that must not be opened, two `pki` for SNI, an unreadable certificate, an undefined `pki`.
- [x] 2.6 Register the checker (`Name() == "opensmtpd"`, all four OS) in `cmd/pqcchecker`. Verify with a registry test.

## 3. Checks and documentation

- [x] 3.1 Run `gofmt -l .`, `go vet ./...`, `go test ./...`, the eight cross-builds (linux, freebsd, openbsd, darwin × amd64, arm64) and `golangci-lint` if available. Verify that all pass.
  `golangci-lint` is not installed locally; CI runs it.
- [x] 3.2 Run `pqcchecker --only opensmtpd` on a host with OpenSMTPD (OpenBSD preferred; the development machine has none). Verify that the default configuration shows `listen on lo0` as local only and `action "outbound"` with libtls groups.
  First run on OpenBSD (amd64, custom `smtpd.conf`): the relay was rated with the old libtls groups (`x25519, secp256r1, secp384r1`, no post-quantum key exchange) and DHE suites as a client. Four listeners were rejected because `filter { … }` chains were not parsed, and the group hint advised a group setting OpenSMTPD lacks; both fixed. Second run: all four listeners (ports 25, 465, 587 and `lo0`) rated with their certificate chain, no DHE suites on listeners, DHE kept on the relay, the libtls hint on groups and summaries, and no info findings left.
- [x] 3.3 Update README (status, checker list) and DESIGN.md ("Checks" item 4, checker names). Run `openspec validate add-opensmtpd-checker --strict`. Verify that it passes.
- [x] 3.4 Run `/ponytail-review` on the diff and fix its findings.
  Fixed: relay with `host <table> tls` was labelled opportunistic; pki references were lowercased although smtpd looks them up as written; a pki defined below its listener was accepted although smtpd exits; a listener cipher string with only DHE suites gave no finding; the unused `key` and position fields of `pki` were removed.
