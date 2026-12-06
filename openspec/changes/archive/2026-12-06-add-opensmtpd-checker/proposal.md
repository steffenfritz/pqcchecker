# Proposal

## Why

OpenSMTPD is the mail server in the OpenBSD base system and is packaged for Linux, FreeBSD and macOS. Like Postfix it carries mail over STARTTLS that anyone on the path can record, a "harvest now, decrypt later" target. Whether it negotiates a post-quantum key exchange depends on the TLS library: libtls in LibreSSL ≥ 4.4 prefers `X25519MLKEM768`, older versions and other builds do not, and OpenSMTPD has no setting to change the groups. Admins need to see which case applies, and which listeners and relays run without TLS. This is the second mail checker on the TLS foundation, after Postfix.

## What Changes

- Add an OpenSMTPD checker (`internal/checks/opensmtpd`, checker name `opensmtpd`) that reads `smtpd.conf` and its `include` files and reports:
  - per **listener** (`listen on`, except `listen on socket`): whether it offers STARTTLS (`tls`), requires it (`tls-require`) or uses implicit TLS (`smtps`); a listener without TLS gets the red "TLS disabled" finding, or an info finding when it only listens on loopback,
  - per **relay action** (`action … relay`): opportunistic STARTTLS (default), required TLS (`tls`, `smtp+tls://`, `smtps://`) or no TLS (`smtp+notls://`, `lmtp://`), with the same loopback rule,
  - per TLS endpoint: the **protocol versions** (`protocols`, else the libtls default), the **TLS 1.2 cipher suites** (`ciphers`, else the global `smtp ciphers`, else the libtls default `secure`) expanded through the TLS library, the **TLS 1.3 cipher suites** (library default), the **TLS groups** (libtls default; not configurable) and the **certificates** of the `pki` entries it uses,
  - one **post-quantum key exchange summary** per TLS endpoint.
- The checker parses `smtpd.conf` itself and never runs `smtpd`: `smtpd -n` loads the private keys of every `pki` and asks for passphrases.
- `tlsconf` rates the libtls default groups, which differ from the libssl defaults of the same LibreSSL version.
- The rule database gets the libtls default group lists of LibreSSL by version.

### Out of scope
- Runtime state: whether `smtpd` runs, `smtpctl show`, the interfaces behind names like `egress`.
- Tables, filters, authentication, `match` rules (which mail takes which action).
- DANE, MTA-STS, certificate verification settings (`verify`, `no-verify`, `ca`); `ca` certificates are not rated.
- The groups of libtls builds on OpenSSL (libretls, portable OpenSMTPD on Linux): reported as unknown.
- Macros defined on the command line (`smtpd -D`).
- Postfix, Dovecot, Exim (own changes).

### Platforms
- **OpenBSD**: `/usr/sbin/smtpd`, `/etc/mail/smtpd.conf`, libtls from base LibreSSL. The default configuration listens on `socket` and `lo0` only and relays outbound mail with opportunistic STARTTLS.
- **FreeBSD**: `mail/opensmtpd` in `/usr/local/sbin/smtpd`, `/usr/local/etc/mail/smtpd.conf`; libtls from LibreSSL or libretls depending on the build.
- **Linux**: `/usr/sbin/smtpd`; the configuration path differs by distribution (`/etc/smtpd.conf` on Debian, `/etc/smtpd/smtpd.conf` on Arch, `/etc/mail/smtpd.conf` elsewhere); libtls is usually libretls on OpenSSL.
- **macOS**: Homebrew `opensmtpd` under `/opt/homebrew` or `/usr/local`.

## Capabilities

### New Capabilities
- `opensmtpd-checker`: what the OpenSMTPD checker inspects, how it parses `smtpd.conf`, which endpoints and settings it rates, and how it handles a missing installation and unreadable files.

### Modified Capabilities
- `tls-foundation`: libtls default groups.
- `rule-database`: libtls default group lists in the `libressl` software entry.

## Impact

- New package `internal/checks/opensmtpd` with tests and fixtures; registered in `cmd/pqcchecker`.
- `internal/tlsconf`: libtls default groups.
- `internal/rules/rules.json`: `LibtlsGroups` defaults for `libressl`; `rules_version` `2026.12.3`.
- README and DESIGN.md: checker `opensmtpd` listed.
- Runs only `openssl` through `tlsconf`. No new dependencies.
