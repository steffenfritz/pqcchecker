# Tasks

## 1. Rule data and foundation

- [x] 1.1 Add the `no-tls` entry (D7) with hint `mail-enable-tls` and a quote for its sources in the design's audit section; `rules_version` `2026.12.2`. Verify with a rating check under all three profiles in `internal/rules`.
- [x] 1.2 Hex bounds in `tlsconf.ParsePostfixProtocols` (D8, spec delta `tls-foundation`). Verify with table-driven cases for every scenario.

## 2. Checker

- [x] 2.1 `postconf` runner and parsers (D1, D2, D9): locate `sbin/postconf`, parse `-h`, `-x`, `-n` and `-P` output, treat `unknown parameter` warnings as absent. Verify with recorded output fixtures from Postfix 3.2.2 (development machine) and a synthetic 3.11 set, plus not-found, failing and timing-out `postconf`, and a test that only the allowed options are used.
- [x] 2.2 Endpoints and security levels (D3, D4, spec "Postfix endpoints", "TLS security level"). Verify with table-driven tests: default without TLS (all profiles), obsolete `smtpd_use_tls`, submission override, wrappermode, client levels, missing certificate.
  `postconf -P` is run with `-x` too, so `$name` in master.cf overrides is expanded. `tlsconf.Rater.NoTLS` reports the "TLS disabled" finding, shared with the later mail checkers. The 3.11 fixtures are synthetic (marked in `3.11-x.txt`); only Postfix 3.2.2 was available for recording.
- [x] 2.3 Protocols, cipher suites and groups per endpoint through `tlsconf` (D5, D6, specs "Protocols and cipher suites by level", "Postfix TLS groups"). Verify with tests for the 3.2 defaults, exclusions, a mandatory client, OpenSSL 3.5 default groups under `bsi`, classical groups under `cnsa2`, and empty group settings.
- [x] 2.4 Certificates (spec "Server certificates"). Verify with fixture trees: RSA and ECDSA certificates, a key file with mode `0000` that must not be opened, an unreadable certificate (skipped when running as root), a duplicate path listed twice.
- [x] 2.5 Register the checker (`Name() == "postfix"`, all four OS) in `cmd/pqcchecker`. Verify with a registry test against a fixture `Env`.

## 3. Integration checks

- [x] 3.1 Run `gofmt -l .`, `go vet ./...`, `go test ./...`, the eight cross-builds, and `golangci-lint` if available. Verify that all pass.
  `golangci-lint` is not installed locally; it runs in CI.
- [x] 3.2 Run `pqcchecker --only postfix` on the development machine (Postfix 3.2.2, TLS off by default). Verify that the report shows the red "TLS disabled" server finding and the submission endpoint from `master.cf`.
  Result (only `postconf` and `/usr/bin/openssl` were run, nothing was started): server and client red "TLS disabled"; `submission/inet` (`encrypt`) with TLS 1.0/1.1 and 35 weak suites red (incl. anonymous ADH suites, which the 3.2 `tls_medium_cipherlist` does not exclude), classical groups, summary "no post-quantum key exchange offered", and the info "no server certificate configured"; exit code 2.
- [x] 3.3 Update README (status, checker list) and DESIGN.md ("Checks" item 4, checker names). Run `openspec validate add-postfix-checker --strict`. Verify that it passes.
- [x] 3.4 Run `/ponytail-review` on the diff and fix its findings.
  Fixed: no summary for a server without certificate (was a false green/yellow); main.cf endpoints labelled "(main.cf defaults)"; unused `endpoint.service` removed; one `info` helper for the checker's own info findings.

## Workflow follow-up

- Archive after review, then start `add-dovecot-checker`.
