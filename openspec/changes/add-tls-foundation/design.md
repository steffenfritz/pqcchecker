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
Postfix, Dovecot and OpenSMTPD accept OpenSSL cipher strings such as `HIGH:!aNULL:!MD5`. Their meaning depends on the library version and on `openssl.cnf`/crypto policies, so `tlsconf` runs `openssl ciphers -s -v <string>` with the string as a **single argument without a shell**. Before running, the string must match `^[A-Za-z0-9!+\-:,@=._ ]{1,1024}$` and must not start with `-` (openssl would parse it as an option); otherwise the value is reported as `info` ("unparsable cipher string") and not passed on. The output's first column gives the TLS 1.2 suite names that are rated in context `tls-cipher`. TLS 1.3 suites are configured separately (`-ciphersuites`, Postfix `tls_*_ciphers` does not affect them) and come from the library default unless a checker passes a TLS 1.3 suite list.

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

Since OpenSSL 3.5 a group list is more than a colon list (Q-L3, Q-L4): `/` separates preference tuples, a `?` prefix ignores unknown groups, `*` requests a key share, a `-` prefix removes a group, and the pseudo group `DEFAULT` expands to the built-in default list. The parser strips `?` and `*`, treats `/` like `:`, expands `DEFAULT` from the rule database (if unknown for the version: one `info` finding, the other listed groups are still reported) and applies `-` removals. A `?`-prefixed group the library does not support is reported with supported state `no` and effective state `no` instead of being dropped.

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

### D11: ML-KEM hybrids in TLS are green under `bsi` although TR-02102-2 lists none yet
TR-02102-2 (2026-01) recommends no post-quantum TLS group yet and says BSI "intends to recommend" `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` "as soon as the corresponding RFC has been adopted" (Q-B2-5). That RFC now exists: RFC 10024 (August 2026) defines `X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` (Q-R3). TR-02102-1 recommends ML-KEM-768/1024 in hybrid use (Q-B1-1, Q-B1-2), and the hybrid stays secure as long as one component is (Q-B1-3). Same judgement as `verify-rule-database` D5: all three hybrids are green under `bsi`, including `X25519MLKEM768`, whose classical half is not on BSI's curve list. `curveSM2MLKEM768` follows rating principle 1 the same way (contains ML-KEM-768). A reviewer can overturn this here.

### D12: Pure ML-KEM groups
NIST approves ML-KEM-512/768/1024 (Q-N9, Q-N3), so `MLKEM512`, `MLKEM768` and `MLKEM1024` are green under `nist`. BSI recommends quantum-safe methods only in hybrid use (Q-B1-2) and only the parameter sets of categories 3 and 5 (Q-B1-1): all pure groups are yellow under `bsi`. CNSA 2.0 requires ML-KEM-1024 and does not require hybrids (Q-C1, Q-C2): `MLKEM1024` is green under `cnsa2`, `MLKEM512` and `MLKEM768` yellow.

### D13: TLS 1.2 cipher suites, worst part wins
Every TLS 1.2 suite carries a classical key exchange, and no PQ key exchange will be standardized for TLS 1.2 (Q-B2-2). A TLS 1.2 suite is therefore at best yellow. The parts and their ratings (N/B/C):
- **Key exchange**: ECDHE, DHE = Y/Y/Y (the curve or FFDHE group is rated separately as a `tls-group` finding, so the suite does not repeat the curve size check). RSA key transport = Y/R/Y: NIST deprecates it but allows a listed set during a transition (Q-S52-4); TR-02102-2 lists no `TLS_RSA_WITH_*` suite at all, only (EC)DHE, static (EC)DH and PSK suites (Q-B2-3), and RSA key transport offers no forward secrecy, which matters most for "harvest now, decrypt later"; CNSA treats RSA ≥ 3072 like other classical key establishment (Q-C3). Anonymous (`ADH`, `AECDH`) = R/R/R (no authentication). GOST = R/R/R (not covered by any profile, and LibreSSL-only).
- **Authentication**: RSA, ECDSA = Y/Y/Y (key and certificate rated separately). DSS = R/R/R (DSA is red in every profile, DESIGN.md; no longer approved in FIPS 186-5, Q-B2-4).
- **Cipher**: AES-GCM/CCM = Y at worst (the suite is never better than its key exchange); AES-CBC with SHA-256/384 = Y/Y/Y (BSI recommends it only with Encrypt-then-MAC, Q-B2-3; NIST prefers GCM/CCM, Q-S52-3); Camellia, ARIA, ChaCha20-Poly1305 = Y/Y/Y (approved by no profile, as `cipher-chacha` for SSH); 3DES = R/R/R (Q-S2, Q-S52-2); RC4, NULL, export = R/R/R.
- **MAC**: SHA-1 (`…-SHA` suites) = R/R/R (Q-N6, Q-B1-6, as `hmac-sha1` for SSH); MD5 = R/R/R.

### D14: Ratings
`N/B/C` = `nist`/`bsi`/`cnsa2`. Existing entries gain names where the algorithm is the same; otherwise new IDs.

| Entry (new unless noted) | Context: names | N/B/C | Quotes |
|---|---|---|---|
| mlkem768-x25519 (existing) | tls-group: `X25519MLKEM768` | G/G/Y | Q-N3, Q-N4, Q-B2-5, Q-R3, Q-C1 |
| mlkem768-nistp256 (existing, + name) | tls-group: `SecP256r1MLKEM768` | G/G/Y | as above |
| mlkem1024-p384 | tls-group: `SecP384r1MLKEM1024` | G/G/G | Q-N3, Q-B2-5, Q-R3, Q-C1, Q-C2 |
| mlkem768-sm2 | tls-group: `curveSM2MLKEM768` | G/G/Y | Q-N4, Q-B1-3 (D11) |
| mlkem512 | tls-group: `MLKEM512` | G/Y/Y | Q-N9, Q-B1-1, Q-C1 |
| mlkem768 | tls-group: `MLKEM768` | G/Y/Y | Q-N3, Q-B1-2, Q-C1 |
| mlkem1024 | tls-group: `MLKEM1024` | G/Y/G | Q-N3, Q-B1-2, Q-C1, Q-C2 |
| curve25519 (existing, + name) | tls-group: `x25519` | Y/Y/R | Q-N1, Q-B2-1, Q-C3 |
| x448 | tls-group: `x448` | Y/Y/Y | Q-N1, Q-B1-5, curve ≥ P-384 rule |
| ecdh-p256 (existing, + names) | tls-group: `secp256r1`, `prime256v1`, `P-256` | Y/Y/R | Q-N1, Q-B2-1, Q-C3 |
| ecdh-p384-p521 (existing, + names) | tls-group: `secp384r1`, `P-384`, `secp521r1`, `P-521` | Y/Y/Y | Q-N1, Q-B2-1, Q-C3 |
| ecdh-brainpool256 | tls-group: `brainpoolP256r1`, `brainpoolP256r1tls13` | Y/Y/R | Q-B2-1, Q-B2-6, Q-C3 |
| ecdh-brainpool384-512 | tls-group: `brainpoolP384r1[tls13]`, `brainpoolP512r1[tls13]` | Y/Y/Y | Q-B2-1, Q-B2-6 |
| ecdh-sm2 | tls-group: `curveSM2` | Y/Y/R | Q-B1-5, Q-C3 (approved by no profile) |
| ffdhe2048 | tls-group: `ffdhe2048` | Y/R/R | Q-N1, Q-B2-1, Q-B1-5, Q-C3 |
| ffdhe3072-plus | tls-group: `ffdhe3072` … `ffdhe8192` | Y/Y/Y | Q-N1, Q-B2-1, Q-C3 |
| tls13-aes256-gcm | tls-cipher: `TLS_AES_256_GCM_SHA384`, `AEAD-AES256-GCM-SHA384` | G/G/G | Q-S52-1, Q-B2-7, Q-C1 |
| tls13-aes128 | tls-cipher: `TLS_AES_128_GCM_SHA256`, `TLS_AES_128_CCM_SHA256`, `AEAD-AES128-GCM-SHA256` | G/G/Y | Q-S52-1, Q-B2-7, Q-C1 |
| tls13-aes128-ccm8 | tls-cipher: `TLS_AES_128_CCM_8_SHA256` | Y/R/R | Q-S52-1, Q-S52-3, Q-B1-7, Q-C1 |
| tls13-chacha20 | tls-cipher: `TLS_CHACHA20_POLY1305_SHA256`, `AEAD-CHACHA20-POLY1305-SHA256` | Y/Y/Y | Q-S52-1 (not listed), Q-B2-7 (not listed) |
| tls12-ecdhe-dhe | tls-cipher: `ECDHE-{RSA,ECDSA}-AES{128,256}-{GCM-SHA256,GCM-SHA384,CCM,SHA256,SHA384}`, `DHE-RSA-AES…` (GCM, CCM, SHA256), Camellia/ARIA/ChaCha variants | Y/Y/Y | D13 |
| tls12-rsa-kt | tls-cipher: `AES{128,256}-{GCM-SHA256,GCM-SHA384,CCM,SHA256}`, `ARIA…`, `CAMELLIA…-SHA256` | Y/R/Y | D13, Q-S52-4, Q-B2-3 |
| tls12-weak | tls-cipher: all `…-SHA` (SHA-1 MAC), `DHE-DSS-*`, `ADH-*`, `AECDH-*`, `*RC4*`, `*DES-CBC3*`, `GOST*`, `NULL` suites | R/R/R | D13 |
| tls13 | tls-version: `TLSv1.3` | G/G/G | Q-B2-1, Q-S52-5 |
| tls12 | tls-version: `TLSv1.2` | Y/Y/Y | Q-B2-1, Q-B2-2, Q-S52-5 |
| tls-legacy | tls-version: `TLSv1`, `TLSv1.1`, `SSLv3`, `SSLv2` | R/R/R | Q-B2-1, Q-R1, Q-R2, Q-S52-5 |
| rsa-key (existing) | x509-key: `rsaEncryption` (by key size) | as SSH | as SSH |
| ec-key-x509 | x509-key: `id-ecPublicKey` by curve size: < 256 R/R/R, 256–383 Y/Y/R, ≥ 384 Y/Y/Y | | Q-N2, Q-B1-5, Q-C3 |
| ed25519-p256-key (existing, + name) | x509-key: `id-Ed25519` | Y/Y/R | Q-N2, Q-C3 |
| ed448-key | x509-key: `id-Ed448` | Y/Y/Y | Q-N2 |
| dss-key (existing, + name) | x509-key: `id-dsa` | R | Q-S4 |
| mldsa44 | x509-key/x509-sig: `id-ml-dsa-44` | G/Y/Y | Q-N7, Q-B1-8, Q-C1 |
| mldsa65 | x509-key/x509-sig: `id-ml-dsa-65` | G/G/Y | Q-N7, Q-B1-8, Q-C1 |
| mldsa87 | x509-key/x509-sig: `id-ml-dsa-87` | G/G/G | Q-N7, Q-B1-8, Q-C1 |
| rsa-sha2-sig (existing, + names) | x509-sig: `sha{256,384,512}WithRSAEncryption`, `rsassaPss` | Y | Q-N2, Q-B2-8 |
| ecdsa-sha2-x509 | x509-sig: `ecdsa-with-SHA{256,384,512}` | Y/Y/Y (curve rated on the key) | Q-N2, Q-B2-8 |
| ed25519-p256-sig (existing, + name) | x509-sig: `id-Ed25519` | Y/Y/R | Q-N2, Q-C3 |
| ed448-sig | x509-sig: `id-Ed448` | Y/Y/Y | Q-N2 |
| rsa-sha1-sig (existing) | x509-sig: `sha1WithRSAEncryption` (+ `ecdsa-with-SHA1`, `dsaWithSHA1`, `md5WithRSAEncryption` in a new `x509-sig-weak` entry) | R | Q-S1, Q-N6 |

`software` entries (Q-L1 … Q-L8):
- `openssl`: features `mlkem768-x25519`, `mlkem768-nistp256`, `mlkem1024-p384`, `mlkem512`, `mlkem768`, `mlkem1024` from `3.5.0`; defaults `Groups` from `3.5.0`: `X25519MLKEM768, X25519, secp256r1, X448, secp384r1, secp521r1, ffdhe2048, ffdhe3072`; from `4.0.0`: `X25519MLKEM768, SecP256r1MLKEM768, curveSM2MLKEM768, X25519, secp256r1, X448, secp384r1, secp521r1, curveSM2, ffdhe2048, ffdhe3072`. No default before 3.5.0 (versions 1.1.1–3.4 → `info` "default groups unknown"; their runtime listing still gives supported groups).
- `libressl`: feature `mlkem768-x25519` from `4.3.0`; defaults `Groups` (TLS 1.3, server) from `4.3.0`: `X25519MLKEM768, X25519, secp256r1, secp384r1`; from `3.0.0`: `X25519, secp256r1, secp384r1` (list unchanged in libssl since 2017 per Q-L7; 3.0.0 is chosen as a conservative lower bound).

## Audit

Sources read in full text on 2026-12-05 (PDFs extracted with `pypdf`; HTML/plain text otherwise). Quotes are verbatim; `[...]` marks an omission. Quotes `Q-N1`…`Q-N8`, `Q-S1`…`Q-S4`, `Q-B1-*`, `Q-C1`…`Q-C4` are the ones recorded in the archived change `verify-rule-database` and are not repeated here.

**NIST IR 8547 (Final), October 2026**
- Q-N9 (Sec. 4.1.2, Table 5): "ML-KEM-512 128 bits 1 / ML-KEM-768 192 bits 3 / ML-KEM-1024 256 bits 5"; "At this time, ML-KEM is the only approved post-quantum key-establishment scheme based on public-key cryptography. NIST recommends using ML-KEM-768 as the default parameter set [...] In cases where this is impractical or when higher security is required, other parameter sets may be used."

**NIST SP 800-52 Rev. 2, August 2019**
- Q-S52-1 (Sec. 3.3.1.2): "TLS 1.3 servers may be configured to support the following cipher suites: • TLS_AES_128_GCM_SHA256 (0x13, 0x01) • TLS_AES_256_GCM_SHA384 (0x13, 0x02) • TLS_AES_128_CCM_SHA256 (0x13, 0x04) • TLS_AES_128_CCM_8_SHA256 (0x13, 0x05)".
- Q-S52-2 (Sec. 3.3.1.1): "Cipher suites that use the Triple Data Encryption Aglorithm (TDEA, also written as 3DES) are no longer allowed due to the limited amounts of data that can be processed under a single key."
- Q-S52-3 (Sec. 3.3.1.1): "1. Prefer ephemeral keys over static keys [...] 2. Prefer GCM or CCM modes over CBC mode. [...] 3. Prefer CCM over CCM_8. The latter contains a shorter authentication tag, which provides a lower authentication strength."
- Q-S52-4 (Sec. 3.3.1 and App. D): "NIST is deprecating the use of RSA key transport as used in TLS. Some applications or environments may require the use of RSA key transport during a transition period."; "this guideline does not recommend cipher suites that use RSA key transport for key exchange".
- Q-S52-5 (Sec. 3.1): "Servers that support government-only applications shall be configured to use TLS 1.2 and should be configured to use TLS 1.3 as well. These servers should not be configured to use TLS 1.1 and shall not use TLS 1.0, SSL 3.0, or SSL 2.0."; "Agencies shall support TLS 1.3 by January 1, 2024."

**BSI TR-02102-2, Version 2026-01**
- Q-B2-1 (Sec. 3.2, Table 2): "TLS 1.3 [RFC 8446] 2032+ / TLS 1.2 [RFC 5246] 2031"; "TLS 1.0 and TLS 1.1 are not recommended (see also [RFC 8996])."; "SSL v2 ([SSLv2]) and SSL v3 ([SSLv3]) are not recommended". Table 10 (TLS 1.3 groups): "secp256r1 [...] secp384r1 [...] secp521r1 [...] brainpoolP256r1tls13 [...] brainpoolP384r1tls13 [...] brainpoolP512r1tls13 [...] ffdhe3072 [...] ffdhe4096" each "2031".
- Q-B2-2 (Sec. 3.2): "TLS 1.2 is only recommended until the end of 2031, since, based on current knowledge, no quantum-safe key agreement mechanisms will be standardized for TLS 1.2."
- Q-B2-3 (Sec. 3.3.1, Tables 3–5): recommended TLS 1.2 suites are `TLS_ECDHE_*`, `TLS_DHE_*` (until 2029), static `TLS_ECDH_*`/`TLS_DH_*` (until 2026) and PSK suites; "The use of cipher suites with CBC mode is only recommended in conjunction with the TLS extension “Encrypt-then-MAC”". No `TLS_RSA_WITH_*` suite is listed.
- Q-B2-4 (Sec. 3.3.3): "The use of the signature algorithm dsa (IANA no. 2) is recommended only up to 2029, because it is not widely employed and no longer approved in [FIPS 186-5]".
- Q-B2-5 (Sec. 3.4.2, note): "(EC)DHE are classical key agreement mechanisms that are not quantum-safe. Therefore, the sole use of the Diffie-Hellman groups in Table 10 is only recommended until the end of 2031. The BSI intends to recommend the quantum-safe hybrid key agreement mechanisms SecP256r1MLKEM768 and SecP384r1MLKEM1024 from the Internet-Draft at https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/ as soon as the corresponding RFC has been adopted."
- Q-B2-6 (Sec. 3.6.2): "The following named curves are recommended: • brainpoolP256r1, brainpoolP384r1, brainpoolP512r1 [...] If these curves are not available, the following curves can also be used: • secp256r1, secp384r1, secp521r1".
- Q-B2-7 (Sec. 3.4.4, Table 13): "TLS_AES_128_GCM_SHA256 [...] 2032+ / TLS_AES_256_GCM_SHA384 [...] 2032+ / TLS_AES_128_CCM_SHA256 [...] 2032+".
- Q-B2-8 (Sec. 3.4.3, Table 12): "rsa_pkcs1_sha256 0x0401 [RFC 8446] 2025 [...] rsa_pss_rsae_sha256 0x0804 [RFC 8446] 2032+ [...] ecdsa_secp256r1_sha256 0x0403 [RFC 8446] 2032+"; Table 14: "ECDSA 250 Bit [...] RSA 3000 Bit [...] ECDH 250 Bit [...] DH 3000 Bit".

**RFCs**
- Q-R1 (RFC 8996, Sec. 4 and 5): "TLS 1.0 MUST NOT be used."; "TLS 1.1 MUST NOT be used."
- Q-R2: not read separately. SSL 2.0 and 3.0 rest on TR-02102-2 (Q-B2-1, which cites RFC 6176 and RFC 7568) and SP 800-52r2 (Q-S52-5).
- Q-R3 (RFC 10024, August 2026, Sec. 2): "This document introduces three new supported groups for Post-Quantum Traditional (PQ/T) hybrid key agreements [RFC9794] in TLS 1.3 -- X25519MLKEM768, SecP256r1MLKEM768, and SecP384r1MLKEM1024 -- that combine ML-KEM with Ephemeral Elliptic Curve Diffie-Hellman (ECDHE)". IANA TLS Supported Groups registry: `4587 SecP256r1MLKEM768`, `4588 X25519MLKEM768` (Recommended: Y), `4589 SecP384r1MLKEM1024`, `512–514 MLKEM512/768/1024` (Recommended: N).

**OpenSSL**
- Q-L1 (CHANGES.md, "Changes between 3.4 and 3.5.0 [8 Apr 2025]"): "ML-KEM as specified in FIPS 203. [...] Including also the X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024 TLS hybrid key post-quantum/classical key agreement schemes."
- Q-L2 (same section): "The default TLS group list setting is now set to: `?*X25519MLKEM768 / ?*X25519:?secp256r1 / ?X448:?secp384r1:?secp521r1 / ?ffdhe2048:?ffdhe3072` [...] The group names in the group list setting are now also case insensitive."
- Q-L3 (CHANGES.md, "Changes between 3.6 and 4.0.0 [14 Apr 2026]"): "Updated the default group list to append `SecP256r1MKEM768` and `curveSM2MLKEM768` to the first tuple in that order after `*X25519MLKEM768`. Also inserted a penultimate tuple with `curveSM2` (just before the `FFDHE` groups)." Confirmed by `TLS_DEFAULT_GROUP_LIST` in `ssl/t1_lib.c` on branches `openssl-4.0` and `openssl-4.1`.
- Q-L4 (SSL_CTX_set1_curves(3), 3.5): "The pseudo group name C<DEFAULT> can be used to select the OpenSSL built-in default list of groups."; "If a group name is preceded by C<*>, a key share will be sent for this group."; "The specified list elements can optionally be ignored if not implemented".
- Q-L5 (`openssl list -tls-groups -tls1_3`, OpenSSL 4.1.1 on the development machine): includes `MLKEM512:MLKEM768:MLKEM1024:SecP256r1MLKEM768:X25519MLKEM768:SecP384r1MLKEM1024:curveSM2MLKEM768`; `-tls1_2` lists no ML-KEM group. (Fixtures for task 1.3.)

**LibreSSL / libtls**
- Q-L6 (portable ChangeLog, "4.3.0 - Development Release"): "Support for MLKEM768_X25519 keyshare in TLS."; ("4.4.0 - Stable release"): "Use X25519MLKEM768 as the preferred group for TLSv1.3 connections in libtls."
- Q-L7 (OpenBSD commit 11445a2c10, 2025-12-04, `lib/libssl/t1_lib.c`): "Adds X25519MLKEM768 (4588) to our list of supported groups. We add this to our preferred client and server key shares for TLS 1.3 and we now have a separate list for TLS 1.2 which does not do this". Server default after the commit: `4588 X25519MLKEM768, 29 X25519, 23 secp256r1, 24 secp384r1`; before: `29, 23, 24`.
- Q-L8 (tls_config_set_protocols(3)): "tlsv1.2 [...] tlsv1.3 [...] all (all supported protocols) default (an alias for secure) legacy (an alias for all) secure (currently TLSv1.2 and TLSv1.3)"; "TLS_PROTOCOL_TLSv1 (TLSv1.2, TLSv1.3)".

### Resolved open questions
- TLS versions: TLS 1.3 G/G/G, TLS 1.2 Y/Y/Y, older R/R/R (Q-B2-1, Q-B2-2, Q-S52-5, Q-R1).
- Pure ML-KEM: D12.

### Points for the reviewer
1. D11: hybrids green under `bsi` before TR-02102-2 lists them (RFC 10024 now exists).
2. D13: RSA key transport red under `bsi` only (no `TLS_RSA_WITH_*` suite in TR-02102-2), yellow under `nist` and `cnsa2`.
3. `TLS_AES_128_CCM_8_SHA256` yellow under `nist` (listed by SP 800-52r2), red under `bsi`/`cnsa2` (64-bit tag below BSI's 96 bits; not AES-256).
4. Brainpool curves yellow under `nist` although NIST does not list them for TLS; consistent with "accepted classical, quantum-vulnerable" rather than red, because they meet the 112-bit minimum.
5. LibreSSL default `Groups` from `3.0.0` is a conservative lower bound (Q-L7).

## Risks / Trade-offs

- **Library match by prefix can be wrong** (a server linked against a private OpenSSL, distribution packages with a vendored library) → D3 marks fallback matches as `assumed` and says so in the summary.
- **Running `openssl ciphers` with a value from a config file** → strict character allow-list, single argv element, no shell, fixed environment, timeout. The value is only a selector string; `openssl ciphers` has no file or network side effects.
- **Default groups by version can lag behind backports** → runtime detection gives supported groups; only the default list comes from data, and an unknown version yields `info`, not a guess.
- **Protocol keyword semantics differ between LibreSSL versions** (`secure`, `default`) → resolved by version in the parser, with fixtures per version; unknown keywords give `info`.
- **Large rule data addition** → the audit is reviewed separately from the code (task order), so wrong ratings are found before checkers depend on them.

## Migration Plan

Pure addition apart from the `sysenv` move. The OpenSSH checker's tests guard the move. No change to the CLI, the report or the exit codes.

## Open Questions

- None left; both former questions are resolved in the audit ("Resolved open questions"). A `green` TLS 1.3 finding does not mean that a post-quantum key exchange is in use; only the summary (D8) says that.
