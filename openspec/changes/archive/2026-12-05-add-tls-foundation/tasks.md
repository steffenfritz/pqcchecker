# Tasks

## 1. Rule data for TLS and X.509 (reviewed before code depends on it)

- [x] 1.1 Read the sources from D10 in full text and add an "Audit" section to `design.md` with verbatim quotes (IDs `Q-N*`, `Q-S52-*`, `Q-B2-*`, `Q-C*`, `Q-R*`, `Q-L*`), and resolve the open questions on TLS version ratings and non-hybrid ML-KEM. Verify that every rating decision in 1.3 cites at least one quote.
- [x] 1.2 Add component `protocol` and context `tls-version` to `internal/rules` (`rules.go`, `schema.json`) and to the tables in `docs/DESIGN.md`. Verify with table-driven tests in `internal/rules` for a valid lookup and for a protocol name in a wrong context (spec "Protocol component and TLS version context").
- [x] 1.3 Add the TLS group, TLS 1.3 and TLS 1.2 cipher suite, protocol version, `x509-key` and `x509-sig` entries, the sources (`sp800-52r2`, `bsi-tr-02102-2`, `rfc8446`, `rfc8996`, the hybrid ML-KEM TLS document, `openssl`, `libressl`), the hints (`tls-group-add-pq`, `tls-enable-13`, `tls-drop-legacy`, `tls-cipher-*`, `x509-*`), and `software` entries `openssl` and `libressl` with features and default `Groups`. Set `rules_version` to `2026.12.1`. Verify with a table-driven test that every name printed by `openssl list -tls-groups` and `openssl ciphers -v ALL` of OpenSSL 4.1 (fixtures `internal/rules/testdata/openssl-4.1-*.txt`) and LibreSSL 3.3 resolves to an entry, plus one rating check per scenario in `specs/rule-database` for all three profiles.
  Also added (needed by spec "TLS library software data", no helper existed yet): `rules.CompareVersions` (the custom comparator from `docs/DESIGN.md`), `DB.Supports`, `DB.Default`, `DB.Names` and `DB.Canonical` in `internal/rules/software.go`, with `TestCompareVersions` and `TestSoftwareLookup`. The rule data was generated with a one-off script that classifies TLS 1.2 suites by their `Kx/Au/Enc/Mac` columns per D13; the resulting flat lists are in `rules.json`.
- [x] 1.4 Run `openspec validate add-tls-foundation --strict` and ask the user to review the audit and the ratings. Verify that review comments are resolved before task group 3.

## 2. Shared system access

- [x] 2.1 Move `Env`, `Runner`, `execRun`, `timeout`, `readFile`, `prefixes`, `findProg`, `prefixOf` and `confDir` from `internal/checks/openssh` to `internal/sysenv` (D1) and export them; `ConfDir` takes the subdirectory. Verify that `go test ./internal/checks/openssh/...` passes with only import changes in its tests, and that the runner tests (success, non-zero exit, timeout) now live in `internal/sysenv`.

## 3. `internal/tlsconf`

- [x] 3.1 Library detection (D3, spec "TLS library detection", "Safe program execution for TLS"). Verify with table-driven tests over fixture file trees and a fake runner: same prefix, fallback to base, no `openssl`, `openssl` only in a `PATH` directory, failing and timing-out `openssl version`, OpenSSL and LibreSSL version strings.
- [x] 3.2 Supported groups and cipher suites (D4, spec "Supported groups and cipher suites"). Verify with recorded output fixtures from OpenSSL 4.1 and 3.0 and a LibreSSL fallback by version, including an OpenSSL without `-tls-groups`.
  Note: no OpenSSL 3.0 recording was available on the development machine; the 3.0 case uses a synthetic version string with a failing `list -tls-groups`. Groups are compared by true aliases (`groupKey`), not by rule entry, because entries such as `ecdh-p384-p521` group different curves (`TestGroupKey`).
- [x] 3.3 Cipher string expansion (D5, spec "Cipher string expansion"). Verify with tests for an expanded string, a rejected string (the fake runner fails the test if called), an over-long string, a timeout, and a weak suite under all three profiles.
  Also: a leading `-` is rejected (openssl would parse it as an option); TLS 1.3 suites in the expansion are dropped and rated through `Rater.TLS13Suites` (configured list, else the library's default suites from the `ciphers -v ALL` listing). `Where` and `Rater` (`rate.go`) carry endpoint, file, line and configured state for every finding.
- [x] 3.4 Protocol parsers for Postfix, Dovecot and libtls syntax (D6, spec "Protocol versions"). Verify with table-driven tests for every scenario, including `ANY`, `all`, `legacy`, mixed case and an unknown keyword, and ratings under all three profiles.
  Also: explicitly configured versions the library lacks (e.g. `SSLv3`) are kept and reported with supported and effective state `no`; keywords such as `all` expand only to supported versions. libtls `tlsv1` follows the current man page (TLS 1.2 and 1.3); older libtls releases meant TLS 1.0 to 1.2.
- [x] 3.5 Effective groups and aliases (D7, spec "Effective TLS groups"). Verify with tests for configured groups under `nist` and `cnsa2`, an alias, library defaults by version, and an unknown default.
  Also: the OpenSSL 3.5 syntax (`?`, `*`, `/`, `-`, `DEFAULT`) plus Postfix separators (commas, whitespace); duplicates and aliases are reported once.
- [x] 3.6 Post-quantum key exchange summary (D8, spec "Post-quantum key exchange summary"). Verify with tests for hybrid offered, TLS 1.3 disabled, library too old, assumed library match, and unknown groups.
  `Groups` returns every listed group, including unsupported ones, so `Summary` can say that the library is too old.
- [x] 3.7 Certificate inspection (D9, spec "Certificate inspection"). Generate fixtures with Go in a test helper (RSA 2048/3072, ECDSA P-256/P-384, Ed25519, ML-DSA-65 if `crypto/x509` supports it, otherwise a fixed DER fixture with that OID; a SHA-1 signed certificate; a file with a private key block and two certificates). Verify all scenarios, including a test that asserts no finding field contains any substring of the private key block, a missing file, a `0000` file (skipped when running as root), a FIFO and an oversized file.
  Implemented with `encoding/asn1` only (algorithm OIDs, RSA modulus, named curve), not `x509.ParseCertificate`, which rejects curves Go does not implement (Brainpool) and does not need to know ML-DSA. Fixtures for SHA-1, ML-DSA-65, Brainpool and an unknown OID are built in the test from the ASN.1 structure.

## 4. Integration checks

- [x] 4.1 Run `gofmt -l .`, `go vet ./...`, `golangci-lint run`, `go test ./...` and the eight cross-builds from `docs/DESIGN.md`. Verify that all pass.
  `golangci-lint` is not installed on the development machine; it runs in CI on the pull request.
- [x] 4.2 Run library detection and group listing against the development machine's `/usr/bin/openssl` (LibreSSL) and `/opt/homebrew/bin/openssl` (OpenSSL 4.1) through a temporary test (not committed). Verify that every listed group resolves to a non-`info` rating.
  Result: LibreSSL 3.3.6 (`/usr/bin/openssl`, rule database fallback) gives default groups x25519, secp256r1, secp384r1 and the summary "no post-quantum key exchange offered" (yellow); OpenSSL 4.1.1 (`/opt/homebrew/bin/openssl`, runtime listing) gives X25519MLKEM768 first and "post-quantum key exchange offered" (green). Every listed group and cipher suite is rated.
- [x] 4.3 Update `docs/DESIGN.md`: component and context tables, "Checks" item 4 with the mail server decisions (local config only; Postfix, Dovecot, OpenSMTPD first; shared TLS foundation). Run `openspec validate add-tls-foundation --strict`. Verify that it passes.

## Workflow follow-up

- Archive after review, then start `add-postfix-checker`.
