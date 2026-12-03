# Proposal

## Why

`internal/rules/rules.json` is a hand-derived seed (`rules_version` `0.0.0-seed`). Every source in it is marked "unverified", and every report starts with a warning that ratings may be wrong. The ratings were derived from memory and from a single rule ("256-bit symmetric is green, 128-bit is yellow"), which disagrees with the profile sources: NIST counts AES-128 and SHA-256 as quantum-resistant, BSI does not recommend Curve25519, ChaCha20 or 2048-bit Diffie-Hellman for SSH, and NSA's CNSA 2.0 FAQ deprecates small elliptic curves. New final versions of the main sources appeared in 2026 (NIST IR 8547 final, BSI TR-02102-1/-4 version 2026-01, CNSA 2.0 FAQ version 2.2). The tool is only useful if its ratings match the guidance its profiles name.

## What Changes

- Define what a rating means per profile: **green** = meets the long-term requirement of the profile's sources; **yellow** = acceptable to the profile today but not quantum-resistant or not the profile's long-term choice; **red** = weak, deprecated, or below the profile's classical minimum (key size, curve size, tag length).
- Re-rate all 24 existing entries against the sources, and split entries whose names now need different ratings (e.g. `hmac-sha2-256` vs `umac-128`, `ecdh-sha2-nistp256` vs `-nistp384/521`, `diffie-hellman-group14-sha256` vs `group16/18`, Ed25519/P-256 vs P-384/P-521 signatures and keys).
- Notable rating changes (details in `design.md`):
  - `aes128-*`, `aes192-ctr`, `hmac-sha2-256*`: yellow → green under `nist` and `bsi` (still yellow under `cnsa2`).
  - `chacha20-poly1305@openssh.com`: green → yellow under `nist` and `bsi` (approved by none of the three sources).
  - `sntrup761x25519-sha512`: green → yellow under `nist` and `bsi` (neither component is NIST-approved; BSI does not list it). **Reverses the earlier seed decision.**
  - `diffie-hellman-group14-sha256` and RSA keys below 3000 bits: red under `bsi`; below 3072 bits: red under `cnsa2`.
  - `curve25519-sha256`, `ecdh-sha2-nistp256`, Ed25519 and P-256 ECDSA signatures and keys: red under `cnsa2`.
  - `umac-128*`: stays yellow in all profiles; `hmac-sha1*` and `umac-64*` stay red.
- Replace the source list with exact references (document, version, date, URL), drop sources that were not read, and set `rules_version` to `2026.12.0` so the seed warning disappears.
- Update hint texts that the new ratings make wrong, and add hints where a new rating needs its own advice (ChaCha20, BSI/CNSA minimum sizes).
- Record a verbatim quote for every rating decision in `design.md` (audit log of this change).

### Out of scope
- New algorithms or names (e.g. `mlkem1024nistp384-sha384`, an `ssh-mldsa44-ed25519` software feature entry).
- The exit-code question (red defaults such as `hmac-sha1` in OpenSSH's built-in MAC list) — a separate change.
- A quote field in `rules.json` or any schema change; `schema_version` stays 1.
- `tools/rulegen` and the scheduled LLM maintenance job.
- TLS, X.509 and GnuPG ratings beyond the names that already share an entry with SSH names.

### Platforms
Linux, FreeBSD, OpenBSD and macOS alike: the rule database is embedded data and is evaluated the same way on every platform.

## Capabilities

### New Capabilities
- none

### Modified Capabilities
- `rule-database`: adds the profile rating semantics and the requirement that the embedded database is verified against named source versions.
- `openssh-checker`: the client-algorithm scenario for `sntrup761x25519-sha512` changes from green to yellow, and the key exchange summary gets a scenario for a post-quantum method that does not conform to the profile.

## Impact

- `internal/rules/rules.json` (data only), `internal/rules/rules_test.go` (expected ratings).
- `internal/checks/openssh/checker_test.go` (expected ratings for ChaCha20 and sntrup761).
- `docs/DESIGN.md` "Rating Model" (green/yellow/red definitions and examples) and "References".
- Reports change: more green for AES-128/HMAC-SHA-256 under `nist`/`bsi`, more red under `bsi`/`cnsa2`, and no seed warning. Exit codes follow the new ratings.
