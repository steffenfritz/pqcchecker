# Design

## Context

See `proposal.md`. The TLS foundation (`internal/tlsconf`, spec `tls-foundation`) detects the TLS library by install prefix, rates protocols (`ParseLibtlsProtocols` already exists for OpenSMTPD), cipher strings, groups and certificates, and builds the per-endpoint summary. The Postfix checker shows the pattern. This change adds the OpenSMTPD part: reading `smtpd.conf`, finding the endpoints and choosing the values that apply.

Facts from `smtpd.conf(5)` (OpenBSD-current, April 4, 2026), `smtpd(8)` (OpenBSD-current, March 2, 2023) and the OpenBSD sources (`usr.sbin/smtpd`: `parse.y` 1.303, `smtpd.c` 1.367, `mta.c` 1.251, `smtp.c` 1.174, `ssl.c` 1.100; `lib/libtls/tls_internal.h` 1.88), read 2026-12-06:
- Syntax: `#` comments to the end of the line; a backslash continues the line; macros `name = value`, expanded as `$name` "within unquoted arguments"; `include "pathname"` with an absolute path; arguments with whitespace or not starting with a letter, digit or underscore are double-quoted.
- `pki name cert file`, `pki name key file`, `pki name dhe none|legacy|auto` (default `none`).
- `listen on interface [family] [options]`: `tls` "Support STARTTLS, by default on port 25"; `tls-require [verify]` forces STARTTLS; `smtps [verify]` "by default on port 465"; `pki name` (repeatable, for SNI); `ciphers`, `protocols`; `port`. `smtp.c`: TLS is set up only for listeners with TLS flags (`if (l->flags & F_SSL) smtp_setup_listener_tls(l)`), so a listener without `tls`, `tls-require` or `smtps` offers no STARTTLS. Without a `pki` it fails: `fatal("no pki defined")`.
- Ciphers: `smtp.c` and `mta.c` use the listener's or relay's `ciphers`, else the global `smtp ciphers` (`env->sc_tls_ciphers`), and call `tls_config_set_ciphers` only if one of them is set (`if (ciphers && tls_config_set_ciphers(config, ciphers) == -1)`). Only `smtp ciphers` assigns `sc_tls_ciphers` (`parse.y`, `smtpd.h` 1.699, `config.c` 1.59), so the documented default `HIGH:!aNULL:!MD5` is stale: without a setting libtls keeps its own default. Protocols are set only when `protocols` is given; otherwise libtls keeps its default.
- libtls defaults (`tls_config.c` 1.75, `tls_config_new_internal()`): `tls_config_set_dheparams(config, "none")`, `tls_config_set_ecdhecurves(config, "default")`, `tls_config_set_ciphers(config, "secure")`, `tls_config_set_protocols(config, TLS_PROTOCOLS_DEFAULT)`; `tls.h` 1.70: `#define TLS_PROTOCOLS_DEFAULT (TLS_PROTOCOL_TLSv1_2|TLS_PROTOCOL_TLSv1_3)`. `tls_config_set_ciphers()` maps `default`/`secure` to `TLS_CIPHERS_DEFAULT`, `compat` to `TLS_CIPHERS_COMPAT` (`"HIGH:!aNULL"`), `legacy` to `TLS_CIPHERS_LEGACY` (`"HIGH:MEDIUM:!aNULL"`), `all`/`insecure` to `TLS_CIPHERS_ALL` (`"ALL:!aNULL:!eNULL"`), case-insensitively.
- Lexer (`parse.y` 1.303, `yylex`, `lgetc`): `$name` is expanded only at the start of an unquoted token (`if (c == '$' && !expanding)`); the value is pushed back and lexed again, so it can form several tokens or join the characters that follow; expanded text is not expanded again. Quoted strings are never expanded. Keywords are recognised only in unquoted words. Backslash-newline is removed outside quotes; inside quotes a backslash escapes the quote character, space and tab, and a newline inside quotes is dropped. `#` at the start of a token comments out the rest of the line. `include` passes the path to `pushfile` unchanged. `host` and `domain` of a relay take a table: a literal string or `<name>`.
- `create_if_listener` (`parse.y`): `fatalx("invalid listen option: pki required for tls/smtps")`; without `port`, `smtps` listens on 465 and `tls` or no TLS on 25. No `tls_config_set_ecdhecurves` call exists in `smtp.c`, `mta.c` or `smtpd.c`; DHE follows `pki … dhe` (`tls_config_set_dheparams`).
- Relays (`mta.c`): delivery starts as `RELAY_TLS_OPPORTUNISTIC`; `relay tls` sets `tls_required` (and `tls_verify` unless `no-verify`); `host` schemes `smtp://` (opportunistic STARTTLS), `smtp+tls://` (mandatory), `smtps://` (implicit TLS, port 465), `smtp+notls://` (no TLS), `lmtp://` (no TLS).
- `smtpd -n` (`smtpd.c`): after `parse_config` it calls `load_pki_tree()` and `load_pki_keys()` before printing "configuration OK"; `ssl_load_key` reads the key with a passphrase callback (`getpass`).
- libtls (`tls_internal.h` 1.88): `TLS_ECDHE_CURVES "X25519MLKEM768,X25519,P-256,P-384"`; `TLS_CIPHERS_DEFAULT "TLSv1.3:TLSv1.2+AEAD+ECDHE:TLSv1.2+AEAD+DHE"`.

## Goals / Non-Goals

**Goals:** rate every TLS endpoint OpenSMTPD offers or uses, with the values it actually passes to libtls; find listeners and relays without TLS; no root needed where `smtpd.conf` is world-readable (the default).

**Non-Goals:** runtime state, mail routing, verification settings (see proposal).

## Decisions

### D1: Parse `smtpd.conf`, never run `smtpd`
`smtpd -n` would validate the configuration exactly, but it loads every private key and may prompt for a passphrase. That violates the rule that key files are never opened. There is no `smtpd` option that prints the parsed configuration. The checker therefore parses the file itself, following the lexer of `parse.y`:
- the character classes, quoting, escapes, comments and continuation of `yylex`/`lgetc` (see Context);
- `name = value` defines a macro; `$name` at the start of an unquoted token is replaced by the value, which is lexed again; quoted strings are not expanded; an undefined macro makes the line an `info` finding;
- `include "path"` reads the file in place, absolute paths only, at most 16 levels, through `sysenv.ReadFile`;
- only `pki`, `listen on`, `action … relay` and `smtp ciphers` are interpreted; every other line is ignored. Their options follow the grammar of `parse.y` 1.303; options with an optional argument (`filter`, `auth`, `auth-optional`, `backup`) use the `parse.y` keyword list to tell an argument from the next option. Single-character tokens such as `{` or `<` are never STRINGs. `filter` also takes a chain `{ a, b }`; newlines inside braces do not end a statement (`'{' optnl filter_list '}'`).

A line the checker cannot interpret (e.g. a `listen on` with an unknown option) gives one `info` finding with file and line, the endpoint is not rated, and the checker continues. Ratings never depend on a guess.

### D2: Locating OpenSMTPD
`smtpd` is searched as `sbin/smtpd` in `sysenv.Prefixes`. The configuration is the first existing file of `<conf>/mail/smtpd.conf`, `<conf>/smtpd.conf` and `<conf>/smtpd/smtpd.conf`, where `<conf>` is the `etc` directory of the install prefix (`sysenv.ConfDir`). This covers OpenBSD, FreeBSD ports, Debian, Arch and Homebrew. `/usr/sbin/smtpd` from Postfix's sendmail-compatible tools does not exist (Postfix installs `smtpd` under `libexec`), so a found `sbin/smtpd` is OpenSMTPD.

### D3: Endpoints
- **Listener**: each `listen on` except `listen on socket`. Name: `listen on <interface>[ port <n>]`, port shown when given. One `listen on` can name several addresses (interface groups); it is one endpoint.
- **Relay**: each `action "<name>" relay …`. Name: `action "<name>"`. Other actions (`mbox`, `maildir`, `mda`, `lmtp`, `forward-only`) deliver locally and are not endpoints.

### D4: TLS mode and missing TLS
- Listener: `tls` → STARTTLS offered; `tls-require` → STARTTLS required; `smtps` → implicit TLS; none of them → no TLS.
- Relay: `host smtp+notls://…` or `lmtp://…` → no TLS; `tls`, `smtp+tls://` or `smtps://` → TLS required; `host <table>` without `tls` → mode unknown (the URL is in the table), TLS settings rated with that note; otherwise opportunistic STARTTLS. The mode is part of each finding's reason.
- No TLS on a non-loopback endpoint → `tlsconf.Rater.NoTLS` (red under all profiles, as for Postfix). No TLS on a loopback endpoint (`lo`, `lo0`, `localhost`, `127.0.0.0/8`, `::1`) → one `info` finding "local only, no TLS". Rationale: the OpenBSD default listens on `lo0` without TLS for local submission; rating it red would flag every default install for traffic that never leaves the host. User decision 2026-12-06.
- TLS listener without `pki` → one `info` finding "no pki: smtpd refuses this configuration" and no TLS ratings.

### D5: Protocols and cipher suites
- Protocols: the endpoint's `protocols` value, else empty (libtls default), through `tlsconf.ParseLibtlsProtocols`.
- TLS 1.2 cipher suites: the endpoint's `ciphers`, else `smtp ciphers`, else the libtls default `secure`. The libtls keywords (`secure`, `default`, `compat`, `legacy`, `all`, `insecure`) are replaced by the strings `tls_config_set_ciphers()` uses before `Rater.CipherString` expands them; this mapping is library behaviour, not a rating, and lives in `tlsconf` next to `ParseLibtlsProtocols`. DHE suites are dropped unless one of the endpoint's `pki` entries sets `dhe auto` or `dhe legacy` (libtls default `none` disables them).
- TLS 1.3 cipher suites: the library default (`Rater.TLS13Suites` without a list). LibreSSL enables all TLS 1.3 suites when the cipher list names none; OpenSMTPD has no TLS 1.3 suite setting.

### D6: Groups are the libtls default
OpenSMTPD never sets groups, so the libtls default applies. In LibreSSL it is `TLS_ECDHE_CURVES`, which is not the libssl default list the rule database holds today (D7 of `add-tls-foundation`). `tlsconf` gets `Rater.LibtlsGroups(w)`: it rates the `LibtlsGroups` default of the detected `libressl` version with configured state `no`. For OpenSSL (libtls on OpenSSL, i.e. libretls) or an unknown version it reports one `info` finding "libtls default groups unknown" and the summary says the key exchange list is unknown. The generic hint `tls-group-add-pq` advises changing the group setting, which OpenSMTPD lacks; the checker replaces it with the hint `libtls-group-add-pq` (upgrade to LibreSSL ≥ 4.4, Q-T1, Q-L6).

### D7: Rule data `LibtlsGroups`
`software` entry `libressl` gets defaults `LibtlsGroups`, spelled like the existing `Groups` entries (`P-256`/`P-384` as `secp256r1`/`secp384r1`):
- from `4.4.0`: `X25519MLKEM768, x25519, secp256r1, secp384r1` (Q-T1, Q-T3, Q-L6). The change landed on 2026-06-06 while the tree was LibreSSL 4.3.0 (Q-T4); 4.4.0 is the first release with it, as its ChangeLog says.
- from `3.0.0`: `x25519, secp256r1, secp384r1` (Q-T2). The value is unchanged since `tls_config_set_ecdhecurves` was added in 2017 (LibreSSL 2.6.0 development); `3.0.0` is the same conservative lower bound as for the libssl `Groups` entry.

`rules_version` `2026.12.3`.

### D8: Certificates
Every `pki` named by a TLS listener or relay contributes its `cert` file to that endpoint through `Rater.Certificates`. The parser does not even record `key` paths, so they cannot be opened. A pki reference is looked up as written among the lowercased pki names, as `smtpd` does (`config_listener` while parsing, `mta.c` `fatalx("client pki \"%s\" not found")` after it): a listener naming a pki that is not defined above it, or a relay naming an undefined pki, gets one `info` finding and is not rated. `ca` files are not rated.

### D9: Errors
- No `smtpd` → `not_found` "OpenSMTPD (smtpd) not found".
- `smtpd` found, no configuration file → `not_found` with the paths tried.
- Unreadable `smtpd.conf` or include → `skipped (permission denied)` with the path; the rest of the readable configuration is still reported.
- Include deeper than 16 levels or not absolute → `info` finding, include ignored.

## Audit

Sources read on 2026-12-06. Quotes are verbatim.
- Q-T1 (`lib/libtls/tls_internal.h` 1.87, 2026/06/06, commit `03010b9869`, "add X25519MLKEM768 to the start of the default ECDHE curves list"; unchanged in 1.88): `#define TLS_ECDHE_CURVES	"X25519MLKEM768,X25519,P-256,P-384"`.
- Q-T2 (`lib/libtls/tls_internal.h` 1.64, 2017/08/10, commit `4896de1e4b`, "Add a tls_config_set_ecdhecurves() function to libtls"; same line in 1.86, 2024/12/10): `#define TLS_ECDHE_CURVES	"X25519,P-256,P-384"`.
- Q-T3 (`lib/libtls/tls_config.c` 1.75, 2026/09/19): in `tls_config_new_internal()` under `/* Default configuration. */`: `if (tls_config_set_ecdhecurves(config, "default") != 0)`; in `tls_config_set_ecdhecurves()`: `if (curves == NULL || strcasecmp(curves, "default") == 0) curves = TLS_ECDHE_CURVES;`.
- Q-T4 (`lib/libcrypto/opensslv.h`): 1.82 (2026/04/08) `#define LIBRESSL_VERSION_TEXT   "LibreSSL 4.3.0"`, the version in the tree when Q-T1 landed; 1.83 (2026/09/21) `"LibreSSL 4.4.0"`; 1.40 (2017/04/06) `"LibreSSL 2.6.0"`, the version when Q-T2 landed.
- Q-L6 (LibreSSL portable ChangeLog, quoted in `add-tls-foundation`): "Use X25519MLKEM768 as the preferred group for TLSv1.3 connections in libtls." (4.4.0).
- Q-S1 (`smtpd.conf(5)`): `smtp ciphers control` "The default is 'HIGH:!aNULL:!MD5'." Stale: the code sets no default (see Context); kept to document the discrepancy.
- Q-S2 (`usr.sbin/smtpd/smtpd.c` 1.367): under `SMTPD_OPT_NOACTION`: `load_pki_tree(); load_pki_keys(); fprintf(stderr, "configuration OK\n");`.

No new ratings. The missing-TLS rating reuses the `none` entry of `tls-version` (sources `rfc8314`, `bsi-tr-02102-2`).

## Risks / Trade-offs

- **Own parser can drift from `parse.y`** → only four directives are interpreted; unknown syntax becomes an `info` finding instead of a wrong rating; fixtures follow the OpenBSD default configuration and `smtpd.conf(5)` examples.
- **Configuration path guessed per distribution** → three candidates; when none exists the finding lists them.
- **libretls groups unknown** → reported as unknown rather than assumed from OpenSSL's libssl defaults, which libtls does not use.
- **No development machine with OpenSMTPD** → fixtures are synthetic; the real run (task 3.2) needs an OpenBSD or Linux host.

## Migration Plan

New checker, registered next to `ssh` and `postfix`. `--only opensmtpd` selects it. Exit codes unchanged.

## Open Questions

- None. Loopback endpoints without TLS are `info` (D4, user decision 2026-12-06).
