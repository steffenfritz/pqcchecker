# Design

## Context

See `proposal.md`. The TLS foundation (`internal/tlsconf`, spec `tls-foundation`) already detects the TLS library, rates groups, cipher strings, protocols and certificates, and builds the per-endpoint summary. This change adds the Postfix-specific part: where the values come from and which of them apply.

Facts from `postconf(5)` (postfix.org, read 2026-12-05; current stable 3.11.8) and from Postfix 3.2.2 on the development machine (macOS):
- `smtpd_tls_security_level` (default empty) "overrides the obsolete parameters smtpd_use_tls and smtpd_enforce_tls"; levels `none`, `may`, `encrypt`. `smtpd_use_tls` defaults to `no`, so an untouched Postfix offers no TLS.
- `smtp_tls_security_level`: default `may` with `compatibility_level` ≥ 3.11, else empty; empty falls back to `smtp_use_tls`/`smtp_enforce_tls`, else `none`.
- `smtpd_tls_protocols` applies "with opportunistic TLS", `smtpd_tls_mandatory_protocols` "with mandatory TLS encryption"; same split for `*_ciphers` (a grade: `export`, `low`, `medium`, `high`, `null`, selecting `tls_<grade>_cipherlist`). `smtpd_tls_exclude_ciphers` applies "at all TLS security levels", `smtpd_tls_mandatory_exclude_ciphers` additionally at mandatory levels; both are "a simple list separated by whitespace and/or commas", elements may join properties with `+`.
- Protocol bounds since 3.6: `>=version`/`<=version` where version is a name or hex number (`0301` = TLS 1.0 … `0304` = TLS 1.3, with or without `0x`); "Hexadecimal versions unknown to OpenSSL will fail to set the upper or lower bound".
- `tls_eecdh_auto_curves` (default: see `postconf -d`): "Postfix skips curve names that are unknown to OpenSSL". With OpenSSL ≥ 3.5 the default is "a minor adjustment of the OpenSSL compiled-in default". Setting both `tls_eecdh_auto_curves` and `tls_ffdhe_auto_groups` empty enables "algorithm selection through OpenSSL configuration" (`tls_config_file`).
- `postconf -x` expands `$name`; unknown parameter names produce `postconf: warning: <name>: unknown parameter` on stderr and no output line (Postfix 3.2 lacks `tls_ffdhe_auto_groups` and `smtpd_tls_chain_files`). `postconf -P` prints `service/type/parameter = value` for `master.cf` overrides.

## Goals / Non-Goals

**Goals:** rate every TLS endpoint Postfix offers or uses, with values exactly as Postfix resolves them; no root required.

**Non-Goals:** per-destination policies, OpenSSL configuration files, runtime state (see proposal).

## Decisions

### D1: `postconf` is the only source
Run `postconf -h mail_version config_directory`, `postconf -x <names>` for effective values, `postconf -n` for the names set in `main.cf`, and `postconf -P` for `master.cf` overrides. Postfix resolves defaults, compatibility levels and `$name` expansion itself, so the checker never re-implements them. `postconf` reads `main.cf`/`master.cf`, which are world-readable by default; root is not needed. Findings name `<config_directory>/main.cf` or `master.cf` as path; line numbers are not reported (`postconf` does not give them, and scanning the files again would duplicate Postfix's parser).

Alternative considered: parsing `main.cf` directly. Rejected: defaults, `$name` expansion and compatibility levels would have to be re-implemented per Postfix version.

### D2: Locating Postfix
`postconf` is looked up as `sbin/postconf` under `sysenv.Prefixes` (base system first). Not found → one `not_found` finding. Its path is also the server path for `tlsconf.Detect`, so the library is matched by the same prefix rule as everywhere else.

### D3: Endpoints
- **SMTP server** (`smtpd`, values from `main.cf`).
- **One endpoint per `master.cf` smtpd service** that `postconf -P` shows with at least one `smtpd_tls_*`/`tls_*` override, e.g. `submission/inet`. Its values are the `main.cf` values overlaid with the overrides; findings for overridden values name `master.cf`.
- **SMTP client** (`smtp`, values from `main.cf`; `master.cf` overrides of smtp services are applied the same way).
Each endpoint gets the label used as `Where.Endpoint`: "Postfix SMTP server (main.cf defaults)", "Postfix submission/inet", "Postfix SMTP client (main.cf defaults)". The main.cf labels say "defaults" because a `master.cf` override, e.g. on `smtp/inet`, can enable TLS where the main.cf value has none (review finding).

### D4: Security level
Server: `smtpd_tls_security_level`; if empty, `smtpd_enforce_tls = yes` → `encrypt`, `smtpd_use_tls = yes` → `may`, else `none`. Client: `smtp_tls_security_level`; if empty, `smtp_enforce_tls = yes` → `encrypt`, `smtp_use_tls = yes` → `may`, else `none`. Client levels `encrypt`, `dane`, `dane-only`, `fingerprint`, `verify`, `secure` are mandatory; `may` is opportunistic. `smtpd_tls_wrappermode = yes` on a service means TLS is always on and mandatory.
- `none` → one red finding (`tls-version` name `none`, D7) with reason "TLS disabled", and no other TLS findings for that endpoint.
- Server with `may`/`encrypt` but no certificate configured (all certificate parameters empty) → one info finding "no server certificate configured: Postfix cannot offer TLS"; the TLS settings are still rated, because the admin's intent is TLS, but there is no post-quantum summary, since no key exchange can happen (review finding).

### D5: Protocols and cipher suites
Opportunistic levels use `*_tls_protocols` and `*_tls_ciphers` (+ `*_tls_exclude_ciphers`); mandatory levels use `*_tls_mandatory_protocols` and `*_tls_mandatory_ciphers` (+ both exclusion lists). The cipher string passed to `tlsconf.CipherString` is `tls_<grade>_cipherlist` followed by `:!<element>` for each exclusion element. An unknown grade gives one info finding. TLS 1.3 suites: `tlsconf.TLS13Suites(nil)` (library default).

### D6: Groups
The configured group value is `tls_eecdh_auto_curves` followed by `tls_ffdhe_auto_groups` (whichever exist). Configured state is `yes` if either name appears in `postconf -n`. If both are empty, the library default applies (`tlsconf.Groups` with an empty value) and an info finding says that an OpenSSL configuration (`tls_config_file`) may override it. Postfix skips names OpenSSL does not know, which matches `tlsconf.Groups` (unsupported names: supported and effective `no`).

### D7: "No TLS" rule entry
New entry `no-tls`, component `protocol`, context `tls-version`, name `none`, rating `red` under all profiles, hint `mail-enable-tls`. Rationale: without TLS every message is readable on the path, today and not only after a quantum computer exists; DESIGN.md rating principle 3 (classically weak) gives red. Sources: `rfc8314` and `bsi-tr-02102-2` (see Audit).

### D8: Hex protocol bounds in `tlsconf`
`ParsePostfixProtocols` accepts `>=`/`<=` followed by a hex version (`301`, `0301`, `0x301`, `0x0301`; `0300` = SSLv3 … `0304` = TLS 1.3). A hex version above `0304` is unknown to every library the tool knows: like Postfix, that bound is ignored (OpenSSL "will fail to set the upper or lower bound").

### D9: Errors
- `postconf` fails or times out → one `skipped` finding with the reason; no further findings.
- Unknown-parameter warnings on stderr are expected (older Postfix) and only remove that parameter.
- Unreadable certificate files → `skipped (permission denied)` from `tlsconf.Certificates`; missing ones → `not_found`.

## Audit

Sources read on 2026-12-05. Quotes are verbatim.
- Q-R4 (RFC 8314, January 2018, Sec. 1): "MUAs and Mail Service Providers (MSPs) (a) discourage the use of cleartext protocols for mail access and mail submission and (b) deprecate the use of cleartext protocols for these purposes as soon as practicable."; (Sec. 4) "MSPs SHOULD deprecate the use of cleartext Mail Access Servers and Mail Submission Servers as soon as practicable."
- Q-B2-9 (BSI TR-02102-2, Version 2026-01, Sec. 1): TLS "is used for the secure transmission of information in data networks, where in particular the confidentiality, integrity and authenticity of the transmitted information are important."

RFC 8314 covers submission and access; for server-to-server SMTP (port 25) no source requires TLS, but none of the profiles accepts unprotected transmission of confidential data either. Together with DESIGN.md rating principle 3 this gives `red` under all profiles, for servers and clients alike (user decision 2026-12-05). Sources in `rules.json`: `rfc8314`, `bsi-tr-02102-2`.

## Risks / Trade-offs

- **Library match by prefix** (e.g. macOS Postfix vs `/usr/bin/openssl` LibreSSL) can be wrong → `tlsconf` marks fallback matches as assumed; the summary says so.
- **No line numbers** → admins see the file and parameter name, which `postconf -n` makes easy to find.
- **`tls_config_file` can change groups and protocols** → covered only by the info finding in D6; reading OpenSSL configuration is the later TLS library checker's job.

## Migration Plan

New checker, registered next to `ssh`. `--only postfix` selects it. Exit codes unchanged.

## Open Questions

- None. D7 applies to servers and clients (user decision 2026-12-05).
