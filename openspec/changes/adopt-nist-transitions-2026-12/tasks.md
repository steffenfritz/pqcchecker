# Tasks

## 1. Sources

- [x] 1.1 Record the maintainer's decision on X448 under `nist` (yellow or red, Q-C8) in design D2 and D7 and in the spec deltas; verify with `openspec validate --all --strict`
- [x] 1.2 Add `nist-transitions` and `usg-pqc-2026-12-30` to `meta.sources` and update the `sources` of the entries named in D9 and D10; verify with `go test ./internal/rules` (`TestEmbedded` checks for a URL, loading checks the references)

## 2. Ratings and hints

- [x] 2.1 Change the `nist` expectations in `TestOpenSSHRatings` and `TestTLSRatings` to the table in D7 and add rows for `brainpoolP256r1`, `id-ecPublicKey` with 383 bits and `ecdsa-sha2-nistp256` as a key; verify that exactly the rows of D7 fail
- [x] 2.2 Set the ratings of D7 in `internal/rules/rules.json`, add the hints of D8, update `tls-cipher-rsa-kt` (D10), correct `x509-ec-small` and raise `rules_version` and `published`; verify that `go test ./internal/rules` passes, including a new test for the spec requirement "Hints for deprecated elliptic curves"
- [x] 2.3 Extend the hint replacement in `internal/checks/opensmtpd/checker.go` to `ec-small-kex` and add a test, with the existing fixtures, that `x25519` carries the libtls hint; verify with `go test ./internal/checks/opensmtpd`

## 3. Checkers

- [x] 3.1 Update the `nist` expectations in `internal/checks/openssh/checker_test.go` (algorithms, classical-only summary, `IdentityFile` keys), using the existing fixtures; verify with `go test ./internal/checks/openssh`
- [x] 3.2 Update the `nist` expectations in `internal/tlsconf` (groups, and the summaries "TLS 1.3 disabled", "library too old" and "classical only") and add a classical-only summary case under `bsi` that stays yellow; verify with `go test ./internal/tlsconf`

## 4. Documentation

- [x] 4.1 Update `docs/DESIGN.md`: rating table (yellow and red examples), rating principle 2, profile basis of `nist` and References; verify that `TestDesignExampleLoads` passes and that no text still calls P-256, X25519 or Ed25519 yellow under `nist`
- [x] 4.2 Update `README.md`: sample report, profile table and rating examples; verify the sample against the output of a real run

## 5. Integration

- [x] 5.1 Run `gofmt -l .`, `go vet ./...`, `go test ./...` and `openspec validate --all --strict`; verify that `gofmt` prints nothing and the others pass
- [x] 5.2 Cross-compile with `CGO_ENABLED=0` for linux, freebsd, openbsd and darwin on amd64 and arm64; verify that all eight builds succeed
- [x] 5.3 Run the built binary with each profile on the development machine; verify that `curve25519-sha256` is red under `nist` and `cnsa2` and yellow under `bsi`

## Workflow follow-up

- Run `/ponytail-review` on the diff before the commit.
- Archive the change after review and merge.
