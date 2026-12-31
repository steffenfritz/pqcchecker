# Proposal

## Why

On 2026-12-30 NIST published "Cryptographic Algorithm Transitions", whose statuses and dates supersede the transition guidelines in SP 800-131A and IR 8547, the basis of our default profile `nist`. Elliptic curves smaller than 384 bits, including P-256 and Ed25519, are now deprecated and will be disallowed after 2027. The tool still rates them yellow under `nist`, although its own rating model calls deprecated algorithms red.

## What Changes

- **BREAKING** (ratings): elliptic curves smaller than 384 bits become red under `nist`: X25519, P-256, Ed25519, brainpoolP256r1, SM2, and X.509 EC keys of 256 to 383 bits. This covers key exchange, signatures and keys.
- **BREAKING** (ratings): TLS 1.2 cipher suites with RSA key transport (e.g. `AES256-GCM-SHA384`) become red under `nist`. NIST lists PKCS #1 v1.5 key transport as disallowed.
- **BREAKING** (ratings): X448 key exchange becomes red under `nist`, as elliptic-curve DH outside SP 800-56A. Ed448 signatures stay yellow.
- Summaries "no post-quantum key exchange offered" become red under `nist` when only such curves are offered. This follows from the existing summary rule; no code changes.
- Other curves of 384 bits and more, RSA keys and signatures, and finite-field DH keep their ratings. Hybrids with ML-KEM or ML-DSA keep theirs, even when their classical part is a small curve.
- New hints for the affected entries name the NIST dates and the interim choice P-384.
- `meta.sources` gains the NIST page and the USG Follow-Up Joint Statement of 2026-12-30. The profile description in `docs/DESIGN.md` and `README.md` follows.
- Profiles `bsi` and `cnsa2` keep all ratings.

Out of scope:
- Ratings that change by themselves on a date (e.g. RSA and P-384 after 2028).
- Profile-specific hints and new report fields.
- IKE groups 22 to 24 and pairing-based cryptography: no current checker can encounter them. They belong to the VPN checker.
- Changes to the exit code rules.

Platforms: Linux, FreeBSD, OpenBSD and macOS are affected equally; there are no platform differences.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `rule-database`: ratings of small elliptic curves X448 and RSA key transport under `nist`, and a new requirement for their hints.
- `openssh-checker`: expected ratings under `nist` for `curve25519-sha256`, the classical-only summary and P-256 user keys.
- `opensmtpd-checker`: the hint for small-curve groups must not ask for a group setting OpenSMTPD lacks.
- `tls-foundation`: expected ratings under `nist` for `X25519` and `prime256v1`.

## Impact

- Data: `internal/rules/rules.json` (ratings, hints, sources, `rules_version`).
- Tests: `internal/rules`, `internal/checks/openssh`, `internal/checks/opensmtpd`, `internal/tlsconf`.
- Docs: `docs/DESIGN.md`, `README.md`.
- Users: under the default profile, reports show more red findings, and systems that had only yellow findings now exit with code 2 instead of 1. Any system that still offers X25519 as a fallback next to a hybrid gets a red finding for that fallback, while its key exchange summary stays green.
- Code: one hint comparison in `internal/checks/opensmtpd/checker.go`.
- No new dependencies, no schema change.
