# Proposal

## Why

The next checkers are mail servers: Postfix, Dovecot and OpenSMTPD (`docs/DESIGN.md` "Checks", priority 4). SMTP between mail servers is mostly opportunistic STARTTLS and easy to record, so mail traffic is a prime target for "harvest now, decrypt later". All three servers delegate the actual cryptography to a TLS library (OpenSSL, or LibreSSL/libtls on OpenBSD and macOS). Whether a hybrid post-quantum key exchange such as `X25519MLKEM768` is negotiated depends on three things that are the same for every TLS-speaking server: the configured TLS groups, the enabled protocol versions (hybrid groups need TLS 1.3), and what the linked library supports and uses by default.

Writing this three times in three checkers would duplicate the hardest part and the rule data. This change builds the shared TLS foundation first. It is also the base for the later TLS library checker (priority 2) and the web server checkers (priority 3), which the user chose to defer.

## What Changes

- Move the system access layer (`Env`, `Runner`, safe file reading, install prefix lookup) from `internal/checks/openssh` into a shared package `internal/sysenv`, unchanged in behavior, so every checker uses the same safe program execution and file limits.
- Add a package `internal/tlsconf` that provides, for any checker:
  - **TLS library detection and capabilities**: which library (OpenSSL or LibreSSL) and version belongs to an install prefix, and which TLS groups and cipher suites it supports, detected at runtime (`openssl version`, `openssl list -tls-groups`, `openssl ciphers -s -v`) with the rule database `software` section as fallback.
  - **Parsers** for the value formats mail and web servers use: OpenSSL cipher strings (expanded through the library, never re-implemented), group lists, and protocol version settings in the Postfix, Dovecot and libtls styles.
  - **Effective group list**: the configured groups, or the library's default groups from the rule database when nothing is configured.
  - **A post-quantum key exchange summary** per TLS endpoint: is a post-quantum group offered, given the effective groups, the enabled protocol versions and library support.
  - **Certificate inspection**: public key type and size and signature algorithm of certificates in PEM files referenced by a config, using `crypto/x509`. Private key blocks are skipped without being kept.
- Extend the rule database:
  - new component `protocol` and new context `tls-version` for SSL/TLS protocol versions,
  - TLS groups, TLS 1.3 and TLS 1.2 cipher suites (OpenSSL names), TLS protocol versions, and X.509 key and signature algorithms, rated by the rating principles and backed by quoted sources (same audit procedure as `verify-rule-database`), including the TLS-specific sources BSI TR-02102-2 and NIST SP 800-52 Rev. 2,
  - `software` entries `openssl` and `libressl` with feature versions and default groups,
  - `rules_version` `2026.12.1`.

This change has no user-visible checker yet. The first user of the foundation is `add-postfix-checker`, followed by `add-dovecot-checker` and `add-opensmtpd-checker`.

### Out of scope
- Checkers for mail servers, web servers or the TLS library itself (separate changes).
- GnuTLS, BoringSSL, wolfSSL, Go's `crypto/tls` and other TLS libraries.
- System crypto policies (`update-crypto-policies`) and `openssl.cnf` as findings of their own. They influence the expansion of cipher strings through the library and are reported by the later TLS library checker.
- Certificate expiry, chain validation, revocation, and certificates not referenced by a checked config (priority 5 "Certificates on disk").
- TLS signature algorithm lists (`tls-sigalg`), which none of the three mail servers configure in common setups.
- Live probing of ports, including `localhost`.

### Platforms
- **Linux**: OpenSSL from the distribution in `/usr/bin/openssl`. Versions range from 1.1.1 to current; only OpenSSL ≥ 3.5 offers ML-KEM groups. Distributions backport, so runtime detection comes first.
- **FreeBSD**: OpenSSL in the base system (`/usr/bin/openssl`) and possibly a newer one from ports (`/usr/local/bin/openssl`). The library belonging to the server's prefix is used.
- **OpenBSD**: LibreSSL in the base system. `openssl list` does not exist; groups and defaults come from the rule database by LibreSSL version.
- **macOS**: `/usr/bin/openssl` is LibreSSL (no ML-KEM), Homebrew installs OpenSSL under `/usr/local` (Intel) or `/opt/homebrew` (Apple silicon). Servers from Homebrew link the Homebrew OpenSSL.

## Capabilities

### New Capabilities
- `tls-foundation`: TLS library detection, capability and default lookup, parsing of cipher strings, groups and protocol settings, the post-quantum key exchange summary, and certificate inspection, shared by all TLS-speaking checkers.

### Modified Capabilities
- `rule-database`: new component `protocol` and context `tls-version`; TLS and X.509 rule data with profile scenarios.

## Impact

- New packages `internal/sysenv` and `internal/tlsconf` with tests and fixtures under `testdata/`.
- `internal/checks/openssh` imports `internal/sysenv`; its behavior and tests stay the same.
- `internal/rules`: `Protocol` component, `TLSVersion` context, `schema.json` mirror, about 80 new names, two `software` entries, new hints.
- `docs/DESIGN.md`: the new component and context in the tables, and the mail server decisions under "Checks".
- No third-party dependencies. The only program run is `openssl`, with the read-only subcommands `version`, `list` and `ciphers`.
