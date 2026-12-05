# Design

## Context

See `proposal.md` for the motivation. The user decided on 2026-12-05:
- mail servers are checked from their **local configuration**, not over the network (consistent with the non-goals in `docs/DESIGN.md`),
- the first mail servers are **Postfix, Dovecot and OpenSMTPD**,
- a **shared TLS foundation** comes first, instead of either rating only config text or implementing the full TLS library checker (priority 2) up front.

Today, `internal/checks/openssh` contains the only system access layer (`Env`, `Runner`, `readFile`, `locate`/prefixes). The rule database already defines the contexts `tls-group`, `tls-cipher`, `tls-sigalg`, `x509-sig` and `x509-key`, but only one name uses them (`X25519MLKEM768` in `mlkem768-x25519`).

On the development machine (macOS, Apple silicon), `/usr/bin/openssl` is LibreSSL 3.3.6 and `/opt/homebrew/bin/openssl` is OpenSSL 4.1.1, which offers `openssl list -tls-groups`, `-all-tls-groups`, `-tls1_2`, `-tls1_3` and `-kem-algorithms`.

## Goals / Non-Goals

**Goals:**
- One implementation of TLS library detection, value parsing, default groups, PQ summary and certificate inspection, used by every TLS-speaking checker.
- Every TLS and X.509 rating in `rules.json` follows from a quoted source, as for SSH.
- The three states (configured / supported / effective) are available for TLS groups, cipher suites and protocol versions.

**Non-Goals:**
- A checker of its own (see proposal, out of scope).
- Re-implementing OpenSSL cipher string semantics.
- Determining with certainty which library a binary is linked against (D3).

## Decisions

### D1: Shared `internal/sysenv`
`Env`, `Runner`, `execRun`, the timeout, `readFile` (regular file, at most 1 MiB), the prefix list (`usr/`, `usr/local/`, `opt/homebrew/`), `findProg`, `prefixOf` and `confDir` move from `internal/checks/openssh` to `internal/sysenv` and become exported. `confDir` takes the subdirectory name (`ssh`, `postfix`, `dovecot`, `mail`). The OpenSSH checker keeps its tests; they must pass unchanged apart from imports. The fixed program environment (`LC_ALL=C`, `PATH=/usr/bin:/bin`) and "never search `$PATH`" stay.

Alternative considered: copying the code into each checker. Rejected: the safe-execution rules would drift.

### D2: Package `internal/tlsconf`, data in, findings out
`tlsconf` does not implement `checks.Checker`. It offers functions that a checker calls with its parsed config values and gets `checks.Finding`s back, with `Checker`, `Path` and `Line` filled from the caller's arguments. Ratings are always looked up through `rules.DB.Lookup`; `tlsconf` never hard-codes a rating. Contexts: `tls-group`, `tls-cipher`, `tls-version`, `x509-key`, `x509-sig`.

### D3: Library belonging to a server
The library is identified by the server binary's install prefix: the `openssl` program under the same prefix as the server (`sysenv.PrefixOf`), else the base system's `usr/bin/openssl`. `openssl version` distinguishes `OpenSSL x.y.z` from `LibreSSL x.y.z`. The result records whether the match is by prefix (`exact`) or by fallback to the base system (`assumed`). With `assumed`, supported states derived from the library are reported, but the summary finding says that the library could not be matched to the server. No `ldd`/`otool` parsing: not available on every platform and runs a loader-related tool on a system binary.

Alternative considered: asking the server for its library (`postconf -a`, `doveconf` variables). Not uniform and not available for OpenSMTPD; mail changes may refine D3 where a server reports it.

### D4: Capabilities at runtime first, rule database second
- **OpenSSL ≥ 3.0**: supported groups from `openssl list -tls-groups -tls1_3` and `-tls1_2` (names as the library prints them). If the subcommand fails (older 3.x without `-tls-groups`), fall back to the rule database.
- **Cipher suites**: `openssl ciphers -s -v ALL` (OpenSSL) or `openssl ciphers -v ALL` (LibreSSL), parsed by the first column.
- **LibreSSL and OpenSSL < 3.0**: groups from `software[libressl|openssl].features` by version.
- Supported state is `unknown` when neither works. Every program run uses `sysenv.Runner` with the 5-second timeout.

### D5: Cipher strings are expanded by the library
Postfix, Dovecot and OpenSMTPD accept OpenSSL cipher strings such as `HIGH:!aNULL:!MD5`. Their meaning depends on the library version and on `openssl.cnf`/crypto policies, so `tlsconf` runs `openssl ciphers -s -v <string>` with the string as a **single argument without a shell**. Before running, the string must match `^[A-Za-z0-9!+\-:,@=._ ]{1,1024}$`; otherwise the value is reported as `info` ("unparsable cipher string") and not passed on. The output's first column gives the TLS 1.2 suite names that are rated in context `tls-cipher`. TLS 1.3 suites are configured separately (`-ciphersuites`, Postfix `tls_*_ciphers` does not affect them) and come from the library default unless a checker passes a TLS 1.3 suite list.

Alternative considered: own expansion of cipher strings. Rejected: hundreds of aliases, library-specific and policy-dependent.

### D6: Protocol versions as rated findings
New component `protocol` and context `tls-version` with names `SSLv2`, `SSLv3`, `TLSv1`, `TLSv1.1`, `TLSv1.2`, `TLSv1.3`. Protocol versions matter for PQ readiness because the hybrid ML-KEM groups are defined only for TLS 1.3. Parsers normalize three syntaxes to a set of enabled versions:
- Postfix: `>=TLSv1.2`, `<=TLSv1.3`, `!SSLv2, !SSLv3` and plain lists,
- Dovecot: `ssl_min_protocol = TLSv1.2` (and `ANY`),
- libtls (OpenSMTPD `protocols`): `tlsv1.2,tlsv1.3`, `all`, `secure`, `default`, `legacy` with the meaning documented by `tls_config_parse_protocols(3)` for the LibreSSL version.
Versions the library does not support (e.g. SSLv2 in any current library) get supported state `no`.

Alternative considered: a fixed check outside the rule database. Rejected: ratings must come only from `rules.json` (project rule), and BSI and NIST differ in detail.

### D7: Effective groups
If a checker reports no configured group list, the effective list is the library default from `software[<lib>].defaults` with setting `Groups` for the detected version, and the findings have configured state `no`. If no default is known for the version, one `info` finding says that the default groups are unknown. Configured lists keep their order; names are matched case-insensitively against `tls-group` names and aliases (`prime256v1` = `secp256r1` = `P-256`), the configured spelling is kept in the finding.

### D8: Post-quantum key exchange summary
One summary finding per TLS endpoint (e.g. "Postfix SMTP server"), analogous to the SSH summary:
- `green`/`yellow` taken from the best PQ group (the entry's rating under the profile) if TLS 1.3 is enabled, at least one effective group has `pq: true`, and the library supports it,
- the rating of the best classical group otherwise, with hint `tls-group-add-pq`, and the reason (no PQ group / TLS 1.3 disabled / library too old),
- `info` if groups or protocols are unknown.
Like SSH, key exchange findings carry the higher weight in the summary.

### D9: Certificates
`tlsconf.Certificates(env, path)` reads the file through `sysenv.ReadFile` (1 MiB limit), decodes PEM blocks and parses each `CERTIFICATE` block with `crypto/x509`. Any block whose type contains `PRIVATE KEY` is skipped and its bytes are not kept or passed on (Postfix `smtpd_tls_chain_files` may mix key and certificates in one file). Per certificate: one `x509-key` finding (name from the public key algorithm OID, key size in bits, curve size for EC) and one `x509-sig` finding (name from the signature algorithm OID). Names follow the OID descriptors of RFC 3279/5480/8410/9881 (`rsaEncryption`, `id-ecPublicKey`, `id-Ed25519`, `id-ml-dsa-65`, `sha256WithRSAEncryption`, `ecdsa-with-SHA384`, …). An unknown OID is reported with its dotted form and rating `info`. The finding's path names the file and the certificate's position (`#1` leaf, `#2` first intermediate). Subject and issuer are not reported (not needed for the rating and may identify people).

### D9a: Same rating semantics as SSH
Decided by the user on 2026-12-05: TLS and X.509 ratings use exactly the profile rating semantics of `verify-rule-database` D1 (spec `rule-database` "Profile rating semantics"). A classical, quantum-vulnerable key exchange such as `X25519` is `yellow` (red only where the profile's classical minimum is not met, e.g. under `cnsa2`), not `red`. Whether a post-quantum key exchange is in use is stated by the summary finding (D8), which takes the best rating offered, exactly like the SSH summary; it does not become `red` merely because no post-quantum group is offered.

Alternative considered: rate the summary `red` when no post-quantum key exchange is offered, for SSH and TLS alike. Rejected by the user: it would contradict the source-based semantics.

### D10: Rule data and audit
As in `verify-rule-database`, every new rating gets a verbatim quote in this change's audit section, read from the full text of:
- NIST IR 8547 (final), SP 800-131A Rev. 2, SP 800-52 Rev. 2 (TLS),
- BSI TR-02102-1 and TR-02102-2 (TLS), version 2026-01,
- CNSA 2.0 advisory and FAQ,
- RFC 8446 (TLS 1.3), RFC 8996 (deprecating TLS 1.0/1.1), the IETF hybrid ML-KEM TLS drafts/RFCs for the group code points, OpenSSL and LibreSSL release notes for feature versions and default groups.
TLS 1.2 cipher suites are flat entries; their rating is the worst of their parts (key exchange, authentication, cipher, MAC), as for SSH composites. The audit records the parts per suite. `rules_version` becomes `2026.12.1`.

The audit section is filled in during task 1 and reviewed before the rule data is merged.

## Risks / Trade-offs

- **Library match by prefix can be wrong** (a server linked against a private OpenSSL, distribution packages with a vendored library) → D3 marks fallback matches as `assumed` and says so in the summary.
- **Running `openssl ciphers` with a value from a config file** → strict character allow-list, single argv element, no shell, fixed environment, timeout. The value is only a selector string; `openssl ciphers` has no file or network side effects.
- **Default groups by version can lag behind backports** → runtime detection gives supported groups; only the default list comes from data, and an unknown version yields `info`, not a guess.
- **Protocol keyword semantics differ between LibreSSL versions** (`secure`, `default`) → resolved by version in the parser, with fixtures per version; unknown keywords give `info`.
- **Large rule data addition** → the audit is reviewed separately from the code (task order), so wrong ratings are found before checkers depend on them.

## Migration Plan

Pure addition apart from the `sysenv` move. The OpenSSH checker's tests guard the move. No change to the CLI, the report or the exit codes.

## Open Questions

- Rating of `TLSv1.2` and `TLSv1.3` per profile under the semantics of D9a (proposed: TLS 1.3 `green` as the profile's long-term choice, TLS 1.2 `yellow` because it is accepted today but cannot carry a hybrid ML-KEM group; TLS ≤ 1.1 and SSL `red`). To be confirmed against BSI TR-02102-2 and SP 800-52 Rev. 2 in the audit. A `green` TLS 1.3 finding does not mean that a post-quantum key exchange is in use; only the summary (D8) says that.
- Whether pure `MLKEM1024` (non-hybrid) is `green` under `cnsa2` and how `bsi` rates non-hybrid ML-KEM (BSI recommends hybrids). To be settled in the audit.
