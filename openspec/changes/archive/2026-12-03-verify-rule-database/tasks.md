# Tasks

## 1. Source check

- [x] 1.1 Check every quote in `design.md` (audit log) against the extracted source texts: the key phrase of each quote must occur in the text (whitespace normalized); fix or mark any quote that does not; verify by a script listing each quote ID with found/not found
- [x] 1.2 Verify the OpenSSH version that added `sntrup761x25519-sha512@openssh.com` (https://www.openssh.org/txt/release-8.5) and correct `software.features` if it is not 8.5 (design D10); add the quote to the audit log

## 2. Rule database

- [x] 2.1 Split entries as in design D6 and set all ratings as in design D7 in `internal/rules/rules.json`, incl. per-profile `rating_by_keysize` ranges for `rsa-key` (0–2047, 2048–2999, 3000–3071, ≥3072); verify `go test ./internal/rules` loads the file (validation passes)
- [x] 2.2 Replace `meta.sources` with the list in design D8, update each entry's `sources`, set `rules_version` to `2026.12.0` and `published`; verify no source text contains "unverified"
- [x] 2.3 Update and add hints as in design D9 and point entries to them; verify no dangling or unused hint (`go test ./internal/rules`)
- [x] 2.4 Update `TestOpenSSHRatings` and `TestEmbedded` in `internal/rules/rules_test.go` with one row per entry and profile from design D7 (table-driven), plus the RSA sizes 1024/2048/3000/3072 and every scenario of `specs/rule-database`; add a test that `rules_version` has no `-seed` suffix and no source says "unverified"; verify `go test ./internal/rules`

## 3. Checker and report

- [x] 3.1 Update `internal/checks/openssh/checker_test.go` expectations (ChaCha20, sntrup761) and add the summary scenario "post-quantum key exchange outside the profile" (sntrup761 + curve25519 under `nist` → summary `yellow`, reason "post-quantum key exchange offered"); verify `go test ./internal/checks/...`
- [x] 3.2 Run `go run ./cmd/pqcchecker` under each profile on this machine and check by eye that the seed warning is gone and ratings match design D7

## 4. Docs and integration

- [x] 4.1 Update `docs/DESIGN.md` "Rating Model": green/yellow/red definitions per design D1 and corrected examples (AES-128 and SHA-256 are green under nist/bsi; chacha20 and sntrup761 yellow), and "References" with the source versions from design D8; verify against the spec
- [x] 4.2 `go vet ./...`, `go test ./...` and the cross-compile check `GOOS={linux,freebsd,openbsd,darwin} GOARCH={amd64,arm64} CGO_ENABLED=0 go build ./...` succeed
- [x] 4.3 Run `/ponytail-review` on the diff and fix its findings

## Workflow follow-up

- Archive the change after the review findings are fixed; check whether `docs/DESIGN.md` needs further updates.
- Commit GPG-signed on branch `verify-rule-database` and open a PR against `main`.
