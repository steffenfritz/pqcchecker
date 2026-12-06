# Proposal

## Why

Postfix is the most common MTA on Linux and FreeBSD, and also ships with macOS. Mail between servers travels over opportunistic STARTTLS that anyone on the path can record, which makes SMTP a prime "harvest now, decrypt later" target. Postfix ≥ 3.10 with OpenSSL ≥ 3.5 offers the hybrid group `X25519MLKEM768` by default, older combinations do not, and many servers still run without TLS at all (`smtpd_tls_security_level` empty is the Postfix default). Admins need to see which of these applies to their server. This is the first checker on the TLS foundation from `add-tls-foundation`.

## What Changes

- Add a Postfix checker (`internal/checks/postfix`, checker name `postfix`) that reports, from the local configuration:
  - per **endpoint**: the SMTP server (`smtpd` in `main.cf`), each `master.cf` smtpd service that overrides TLS settings (e.g. `submission`, `smtps`), and the SMTP client (`smtp`),
  - the effective **TLS security level**; with level `none` a red "no TLS" finding instead of TLS ratings,
  - the enabled **protocol versions**, using the opportunistic or mandatory setting that matches the level,
  - the **TLS 1.2 cipher suites** of the effective cipher grade minus the exclusions, expanded through the TLS library,
  - the **TLS 1.3 cipher suites** (library default; Postfix has no setting for them),
  - the **TLS groups** (`tls_eecdh_auto_curves` plus `tls_ffdhe_auto_groups`, or the library default when both are empty),
  - the **server certificates** (`smtpd_tls_cert_file`, `smtpd_tls_eccert_file`, `smtpd_tls_dcert_file`, `smtpd_tls_chain_files`),
  - one **post-quantum key exchange summary** per endpoint.
- All values come from `postconf` (effective values with `-x`, explicit ones with `-n`, `master.cf` overrides with `-P`), so `$name` expansion, defaults and compatibility levels are resolved by Postfix itself. No root needed.
- Extend `tlsconf.ParsePostfixProtocols` with the hexadecimal bounds of Postfix ≥ 3.6 (`>=0x0303`, `<=0305`).
- Add one rule entry for "no TLS" (context `tls-version`, name `none`, red under all profiles).

### Out of scope
- Per-destination client policy (`smtp_tls_policy_maps`), DANE, MTA-STS.
- The contents of `tls_config_file` (OpenSSL configuration). When it can take effect (both group settings empty), the findings say so.
- Whether Postfix is running and which interfaces it listens on.
- `smtpd_tls_wrappermode` details beyond treating the service like any other endpoint.
- Postfix before 3.2 (no `tls_eecdh_auto_curves`): groups fall back to the library default with a note.
- Exim, Dovecot, OpenSMTPD (own changes).

### Platforms
- **Linux, macOS**: `/usr/sbin/postconf`, config in `/etc/postfix`. macOS ships Postfix 3.2 with TLS off by default.
- **FreeBSD**: Postfix from ports in `/usr/local/sbin/postconf`, config in `/usr/local/etc/postfix`.
- **OpenBSD**: Postfix from packages in `/usr/local/sbin/postconf`; the base system uses OpenSMTPD instead.
- The config directory always comes from `postconf -h config_directory`, never from a guess.

## Capabilities

### New Capabilities
- `postfix-checker`: what the Postfix checker inspects, how it resolves security levels, endpoints and settings through `postconf`, and how it handles a missing installation, unreadable files and failing commands.

### Modified Capabilities
- `tls-foundation`: hexadecimal protocol bounds in the Postfix protocol syntax.
- `rule-database`: a rated "no TLS" entry.

## Impact

- New package `internal/checks/postfix` with tests and fixtures; registered in `cmd/pqcchecker`.
- `internal/tlsconf/protocol.go`: hex bounds.
- `internal/rules/rules.json`: one entry, one hint; `rules_version` `2026.12.2`.
- README and DESIGN.md: checker `postfix` listed.
- Runs `/…/postconf` with fixed read-only options (`-h`, `-x`, `-n`, `-P`) and `openssl` through `tlsconf`. No new dependencies.
