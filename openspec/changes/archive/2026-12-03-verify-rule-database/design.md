# Design

## Context

See `proposal.md` for the motivation. The seed `rules.json` has 24 algorithm entries, a `software` section for OpenSSH and 13 hints. Ratings are either a single value or per profile (`nist`, `bsi`, `cnsa2`); `rating_by_keysize` ranges already accept a per-profile rating per range (`KeySizeRange.Rating` is a `ProfileRating`), so profile-dependent key-size limits need no schema change. A name can only belong to one entry per context, so names that need different ratings must move to separate entries.

The sources were read in full text on 2026-12-03 (PDFs converted with `pdftotext -layout`). The quotes below are verbatim; `[...]` marks an omission inside a quote, and table rows are reproduced as cell text.

## Goals / Non-Goals

**Goals:**
- Every rating in `rules.json` follows from a quoted source passage or from a rating principle in `docs/DESIGN.md` applied to a quoted fact.
- One consistent meaning of green / yellow / red across profiles (proposal, `specs/rule-database`).
- `rules_version` leaves the seed state.

**Non-Goals:**
- Storing quotes in `rules.json` (decided: quotes live in this audit log).
- Rating names that are not in the seed.
- Changing how checkers or reports use ratings, or the exit codes.

## Decisions

### D1: Rating semantics per profile
Chosen by the user: a rating says whether the algorithm conforms to the profile's sources, not a profile-independent "quantum strength".
- **green**: meets the profile's long-term requirement (NIST: approved and at least security category 1 / quantum-resistant; BSI: recommended without an end year before the post-quantum transition, or quantum-safe hybrid; CNSA 2.0: in the CNSA 2.0 table).
- **yellow**: the profile accepts it today, but it is quantum-vulnerable or not the profile's long-term choice; also used for quantum-resistant methods the profile does not cover (sntrup761).
- **red**: weak or deprecated (DESIGN.md principle 3), or below the profile's classical minimum: BSI RSA/DH < 3000 bits; CNSA RSA/DH < 3072 bits and curves smaller than P-384 (user decision, applied to both `bsi` and `cnsa2`).

Alternative considered: one quantum-strength scale for all profiles (256-bit symmetric = green). Rejected by the user because it makes `nist` stricter than NIST itself (Q-N5).

### D2: Newer source wins on conflict
NIST SP 800-131A Rev. 2 (2019) still calls SHA-1 "acceptable" for non-signature uses (Q-S3), but NIST IR 8547 final (October 2026) states SHA-1 "is currently deprecated for all remaining technical applications" (Q-N6). IR 8547 is newer and final; SP 800-131A Rev. 3 is still an initial public draft (October 2024) and is not used as a source. `hmac-sha1*` therefore stays red under `nist`.

### D3: SSH CBC is red in every profile
NIST approves the CBC mode in general but has no SSH-specific guidance; BSI TR-02102-4 recommends only GCM and CTR for SSH (Q-B4-3); OpenSSH disabled CBC ciphers as "unsafe algorithms" (Q-O1). By DESIGN.md principle 3 (classically weak) red wins over generic mode approval (user decision). `3des-cbc` is additionally disallowed by Q-S2 and Q-O2.

### D4: sntrup761 is yellow in every profile
Neither component of `sntrup761x25519-sha512` is NIST-approved, and IR 8547 requires at least one approved input for an approved hybrid (Q-N4). BSI TR-02102-1 recommends ML-KEM, FrodoKEM and Classic McEliece and does not mention NTRU Prime; CNSA 2.0 requires ML-KEM-1024 (Q-C1). The user reversed the seed decision (green under nist/bsi). The entry keeps `pq: true`, so the key exchange summary still says that a post-quantum method is offered while its rating is yellow (spec `openssh-checker`).

### D5: ML-KEM-768 hybrids are green under `bsi` although BSI TR-02102-4 lists no hybrid yet
TR-02102-4 recommends no post-quantum SSH method yet and says BSI "intends to recommend" `mlkem768nistp256-sha256` and `mlkem1024nistp384-sha384` (Q-B4-2). TR-02102-1 recommends ML-KEM-768 in hybrid use for long-term confidentiality (Q-B1-1, Q-B1-2). A hybrid with ML-KEM-768 therefore meets BSI's long-term requirement, even where the classical half (X25519) is not on BSI's curve list: the hybrid stays secure as long as one component is (Q-B1-3). `mlkem768x25519-sha256` and `mlkem768nistp256-sha256` are green under `bsi`. This is a judgement on BSI's intent, recorded here so a reviewer can overturn it.

### D6: Entry splits
Names that now need different ratings move to their own entries (new IDs in parentheses):
- `ecdh-nist` → `ecdh-p256` (`ecdh-sha2-nistp256`) and `ecdh-p384-p521`.
- `dh-sha2` → `dh-2048-sha256` (`diffie-hellman-group14-sha256`) and `dh-large-sha2` (`group16-sha512`, `group18-sha512`, `group-exchange-sha256`).
- `mac-sha256-umac128` → `hmac-sha2-256` and `umac-128`.
- `classical-sig` → `ed25519-p256-sig` (Ed25519, P-256 ECDSA incl. `sk-`, `webauthn-` and certificate variants) and `ecdsa-p384-p521-sig`.
- `classical-key` → `ed25519-p256-key` and `ecdsa-p384-p521-key`.
The IDs of all other entries stay, so `software.features` references remain valid.

### D7: Ratings
`N/B/C` = `nist`/`bsi`/`cnsa2`; G = green, Y = yellow, R = red. "Quotes" refers to the audit log below.

| Entry | Names (abridged) | Seed N/B/C | New N/B/C | Quotes |
|---|---|---|---|---|
| mlkem768-x25519 | `mlkem768x25519-sha256`, TLS `X25519MLKEM768` | G/G/Y | G/G/Y | Q-N3, Q-N4, Q-B1-1, Q-B1-2, Q-C1, Q-C2 |
| mlkem768-nistp256 | `mlkem768nistp256-sha256` | G/G/Y | G/G/Y | Q-N3, Q-N4, Q-B4-2, Q-C1 |
| sntrup761-x25519 | `sntrup761x25519-sha512[@openssh.com]` | G/G/Y | **Y/Y/Y** | Q-N3, Q-N4, Q-B1-1, Q-C1 |
| curve25519 | `curve25519-sha256[@libssh.org]` | Y | **Y/Y/R** | Q-N1, Q-B1-4, Q-C3 |
| ecdh-p256 (new) | `ecdh-sha2-nistp256` | Y | **Y/Y/R** | Q-N1, Q-B4-1, Q-C3 |
| ecdh-p384-p521 (new) | `ecdh-sha2-nistp384/521` | Y | Y/Y/Y | Q-N1, Q-B4-1, Q-C3 |
| dh-2048-sha256 (new) | `diffie-hellman-group14-sha256` | Y | **Y/R/R** | Q-N1, Q-S4, Q-B1-5, Q-C3 |
| dh-large-sha2 (new) | `group16-sha512`, `group18-sha512`, `group-exchange-sha256` | Y | Y/Y/Y | Q-N1, Q-B4-1, Q-C3 |
| dh-sha1 | `group1-sha1`, `group14-sha1`, `group-exchange-sha1` | R | R | Q-N6, Q-B1-6, Q-R1 |
| aes256 | `aes256-gcm@openssh.com`, `aes256-ctr` | G | G | Q-N5, Q-B4-3, Q-C1 |
| aes128-192 | `aes128-ctr`, `aes192-ctr`, `aes128-gcm@openssh.com` | Y | **G/G/Y** | Q-N5, Q-B4-3, Q-C1 |
| chacha20-poly1305 | `chacha20-poly1305@openssh.com` | G/G/Y | **Y/Y/Y** | Q-N5 (not listed), Q-B4-3, Q-C1 |
| ssh-cbc | `aes{128,192,256}-cbc`, `3des-cbc` | R | R | Q-O1, Q-O2, Q-S2, Q-B4-3 |
| hmac-sha2-512 | `hmac-sha2-512[-etm@openssh.com]` | G | G | Q-N5, Q-B4-4, Q-C1 |
| hmac-sha2-256 (new) | `hmac-sha2-256[-etm@openssh.com]` | Y | **G/G/Y** | Q-N5, Q-B4-4, Q-C1, Q-C4 |
| umac-128 (new) | `umac-128[-etm]@openssh.com` | Y | Y/Y/Y | Q-B4-4, Q-C4 |
| hmac-sha1 | `hmac-sha1[-96][-etm@openssh.com]` | R | R | Q-N6, Q-B1-6 |
| mac-md5-umac64 | `hmac-md5*`, `umac-64[-etm]@openssh.com` | R | R | Q-O3, Q-B1-7 |
| mldsa44-ed25519-sig | `ssh-mldsa44-ed25519[-cert]` | G/Y/Y | G/Y/Y | Q-N7, Q-N8, Q-B1-8, Q-C1, Q-O6 |
| ed25519-p256-sig (new) | `ssh-ed25519`, `ecdsa-sha2-nistp256`, `sk-…`, `webauthn-…`, certs | Y | **Y/Y/R** | Q-N2, Q-B4-5, Q-C3 |
| ecdsa-p384-p521-sig (new) | `ecdsa-sha2-nistp384/521[-cert]` | Y | Y/Y/Y | Q-N2, Q-B4-5, Q-C3 |
| rsa-sha2-sig | `rsa-sha2-256/512[-cert]` | Y | Y | Q-N2 |
| rsa-sha1-sig | `ssh-rsa`, `ssh-rsa-cert-v01@openssh.com`, `sha1WithRSAEncryption` | R | R | Q-S1, Q-O4 |
| dss-sig | `ssh-dss[-cert]` | R | R | Q-S4, Q-O5 |
| rsa-key 0–2047 | `ssh-rsa`, `rsaEncryption`, `rsa` | R | R | Q-S4 |
| rsa-key 2048–2999 | | Y | **Y/R/R** | Q-N2, Q-B1-5, Q-C3 |
| rsa-key 3000–3071 | | Y | **Y/Y/R** | Q-N2, Q-B1-5, Q-C3 |
| rsa-key ≥ 3072 | | Y | Y | Q-N2, Q-B1-5, Q-C3 |
| mldsa44-ed25519-key | `ssh-mldsa44-ed25519[-cert]` | G/Y/Y | G/Y/Y | as the signature entry |
| ed25519-p256-key (new) | as the signature entry, key context | Y | **Y/Y/R** | Q-N2, Q-C3 |
| ecdsa-p384-p521-key (new) | | Y | Y/Y/Y | Q-N2, Q-C3 |
| dss-key | `ssh-dss[-cert]` | R | R | Q-S4, Q-O5 |

Notes on yellow under `bsi`: Ed25519 and `rsa-sha2-*` signatures are not in TR-02102-4 Table 5, and Curve25519 is not in TR-02102-1 Table B.3; they meet BSI's classical size minimum (ECDH/ECDSA 250 bits, Q-B1-5) and stay yellow, not red. `diffie-hellman-group-exchange-sha256` is recommended by BSI only with a modulus of at least 3000 bits, which the tool cannot see; it stays yellow.

### D8: Sources (`meta.sources`)
Replace the seed sources with:
- `ir8547`: NIST IR 8547 (Final), Transition to Post-Quantum Cryptography Standards, October 2026, https://doi.org/10.6028/NIST.IR.8547
- `sp800-131a`: NIST SP 800-131A Rev. 2, Transitioning the Use of Cryptographic Algorithms and Key Lengths, March 2019, https://doi.org/10.6028/NIST.SP.800-131Ar2
- `bsi-tr-02102-1`: BSI TR-02102-1, Cryptographic Mechanisms: Recommendations and Key Lengths, Version 2026-01, https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-1.pdf
- `bsi-tr-02102-4`: BSI TR-02102-4, Use of Secure Shell (SSH), Version 2026-01, https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-4.pdf
- `cnsa2`: NSA, Announcing the Commercial National Security Algorithm Suite 2.0, PP-22-1338, September 2022 Ver. 1.0, https://media.defense.gov/2022/Sep/07/2003071834/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF
- `cnsa2-faq`: NSA, CNSA Suite 2.0 and Quantum Computing FAQ, PP-26-3194, October 2026 Ver. 2.2 (U/OO/6072712-26), https://www.nsa.gov/Cybersecurity/
- `rfc9142`: RFC 9142, Key Exchange (KEX) Method Updates and Recommendations for SSH, January 2022, https://www.rfc-editor.org/rfc/rfc9142
- `openssh`: OpenSSH release notes 6.7, 7.2, 7.4, 8.8, 9.9, 10.0, 10.6, https://www.openssh.org/releasenotes.html

`fips203` and `fips204` are dropped: the approval status and parameter sets come from IR 8547 Tables 3 and 5; the FIPS texts themselves were not read. `rules_version` becomes `2026.12.0`, `published` the archive date.

### D9: Hints
- `kex-prefer-mlkem`: "sntrup761 is a post-quantum hybrid, but neither NIST, BSI nor CNSA 2.0 approves it. Prefer mlkem768x25519-sha256 (OpenSSH >= 9.9)."
- new `cipher-chacha`: "ChaCha20-Poly1305 is approved by neither NIST, BSI nor CNSA 2.0. Prefer aes256-gcm@openssh.com." (replaces `cipher-aes256` on the ChaCha20 entry)
- new `kex-dh-min`: "BSI requires Diffie-Hellman moduli of at least 3000 bits and CNSA at least 3072 bits. Use diffie-hellman-group16-sha512 or a hybrid ML-KEM method." (on `dh-2048-sha256`)
- new `small-curve`: "CNSA 2.0 deprecates curves smaller than P-384 and requires ML-KEM-1024 / ML-DSA-87; plan the migration." — not used: the existing `ssh-kex-add-pq` and `ssh-sig-migrate-pq` hints already give the action, and a hint is per entry, not per profile. shortcut: hints are not profile-specific, so cnsa2 red on P-256/Ed25519 shows the generic PQ migration hint; add per-profile hints if users find it unclear.
- `rsa-small`: "Use at least 3072-bit keys (BSI: 3000, CNSA: 3072) and plan the migration to ML-DSA."
- `mac-sha512` stays on `hmac-sha2-256` and `umac-128`; `ssh-kex-drop-weak`, `drop-sha1`, `drop-dsa`, `cipher-drop-cbc`, `mldsa-level`, `kex-mlkem1024`, `cipher-aes256`, `ssh-kex-add-pq`, `ssh-sig-migrate-pq`, `sig-migrate-mldsa` stay; their texts were checked against the quotes (OpenSSH versions in `ssh-kex-add-pq`: Q-O7).

### D10: Software features
`openssh` feature `mlkem768-x25519` min 9.9 is confirmed by Q-O7. `sntrup761-x25519` min 8.5 is confirmed by Q-O8 (supported, but off by default until 9.0).

## Audit log (verbatim quotes)

Checked on 2026-12-03 with a script against the `pdftotext` output of each source (whitespace normalized): every PDF quote below was found. Q-N1 and Q-B1-6 span a hyphenated line break in the PDF ("quantum-/vulnerable", "cryp-/tographic"). The OpenSSH and RFC quotes come from the HTML/plain-text pages named in D8.

**NIST IR 8547 (Final), October 2026**
- Q-N1 (Sec. 4.1.2, Table 4): Finite Field DH and MQV / Elliptic Curve DH and MQV / RSA: "≥ 112 bits of classical security strength" — "Deprecated after 2030 Disallowed after 2035". "NIST will deprecate all quantum-vulnerable cryptography after 2030 and disallow its use under NIST standards and guidelines after 2035."
- Q-N2 (Sec. 4.1.1, Table 2): "ECDSA [...] ≥ 112 bits of classical security strength [...] Deprecated after 2030 Disallowed after 2035"; "EdDSA [...] ≥ 128 bits of classical security strength"; "RSA [...] ≥ 112 bits of classical security strength".
- Q-N3 (Sec. 4.1.2): "At this time, ML-KEM is the only approved post-quantum key-establishment scheme based on public-key cryptography. NIST recommends using ML-KEM-768 as the default parameter set".
- Q-N4 (Sec. 4.1.2): "as long as at least one of the inputs to an approved composite (i.e., hybrid) key-establishment technique comes from an approved key-establishment scheme, the combination can be FIPS 140-validated, even if other inputs are disallowed."
- Q-N5 (Sec. 4.1.3): "all NIST-approved symmetric primitives that provide at least 128 bits of classical security are believed to meet the requirements of at least Category 1 security"; Table 6: "AES-128 128 bits 1", "AES-256 256 bits 5"; Table 8: "SHA-256 128 bits 2".
- Q-N6 (Table 8, footnote 4): "The SHA-1 hash function is currently deprecated for all remaining technical applications and will be disallowed for use in FIPS-validated cryptographic modules after 2030."
- Q-N7 (Table 3): "ML-DSA-44 128 bits 2"; "ML-DSA-65 192 bits 3"; "ML-DSA-87 256 bits 5".
- Q-N8 (Sec. 3.2): "NIST will accommodate the use of a hybrid key-establishment mode and dual signatures in FIPS 140 validation when suitably combined with a NIST-approved scheme."

**NIST SP 800-131A Rev. 2, March 2019**
- Q-S1 (Sec. 9): "SHA-1 may only be used for digital signature generation where specifically allowed by NIST protocol-specific guidance. For all other applications, SHA-1 is disallowed for digital signature generation."
- Q-S2 (Sec. 2): "After December 31, 2023, three-key TDEA is disallowed for encryption unless specifically allowed by other NIST guidance."
- Q-S3 (Sec. 9): "For non-digital-signature applications, the use of SHA-1 is acceptable for applications that do not require collision resistance." (superseded by Q-N6, see D2)
- Q-S4 (Table 2 and Table 4): "< 112 bits of security strength: DSA: (L, N) ≠ (2048, 224), (2048, 256) or (3072, 256) [...] RSA: len(n) < 2048 Disallowed"; "len(p) < 2048 OR len(q) < 224 Disallowed".

**BSI TR-02102-1, Version 2026-01**
- Q-B1-1 (Sec. 2.4.3): "ML-KEM with the parameter sets corresponding to NIST Security Strength Categories 3 and 5 (see Table 2.7) from [110] is considered cryptographically suitable for the long-term protection of confidential information [...] ML-KEM-768 [...] ML-KEM-1024".
- Q-B1-2 (Sec. 2.1): "this Technical Guideline currently only recommends the hybrid use (see Section 2.2) of quantum-safe methods in combination with classical methods."
- Q-B1-3 (Sec. 2.2): "The hybrid key agreement should remain secure as long as one of the methods used is secure."
- Q-B1-4 (Sec. 2.3): "the sole use of the mechanisms in this section is only recommended until the end of 2031."
- Q-B1-5 (Table 1.2): "Block Cipher MAC RSA DH Fp ECDH ECDSA — 128 128 3000 3000 250 250"; (Sec. 5.3.1) "The length of the modulus n should be at least 3000 bits."
- Q-B1-6 (Remark 4.2): "SHA1 should therefore never be used as a secure cryptographic hash function. This does not rule out its use in other cryptographic applications, for example as part of an HMAC construction, but this should also be avoided."
- Q-B1-7 (Sec. 1.1): "In many applications, n = 96 can be considered acceptable in such a situation, that is a tag length of n = 96 bits." (64-bit `umac-64` tags fall below)
- Q-B1-8 (Sec. 5.3.4.2): "This Technical Guideline recommends the “hedged”-variant of ML-DSA and all parameter sets according to NIST Security Strength Categories 3 and 5 from [111], i.e. ML-DSA-65 [...] ML-DSA-87".
- Q-B1-9 (Sec. 3, symmetric): "especially for applications with high or long-term protection requirements or long-living systems it is advisable to use a key length of 256 bits"; Table 3.1: "AES-128, AES-192, AES-256".

**BSI TR-02102-4, Version 2026-01**
- Q-B4-1 (Table 2): "diffie-hellman-group-exchange-sha256 [...] 2031; diffie-hellman-group15-sha512 2031; diffie-hellman-group16-sha512 2031; ecdh-sha2-nistp256 2031; ecdh-sha2-nistp384 2031; ecdh-sha2-nistp521 2031". Remark: "The length of the prime number p should be at least 3000 bits".
- Q-B4-2 (Sec. 3.3, note): "The BSI intends to recommend the quantum-safe hybrid key agreement mechanisms mlkem768nistp256-sha256 and mlkem1024nistp384-sha384 [...] as soon as the corresponding RFC has been adopted."
- Q-B4-3 (Table 3): "AEAD_AES_128_GCM 2032+; AEAD_AES_256_GCM 2032+; aes128-ctr 2032+; aes192-ctr 2032+; aes256-ctr 2032+".
- Q-B4-4 (Table 4): "hmac-sha2-256 2032+; hmac-sha2-512 2032+".
- Q-B4-5 (Table 5): "pgp-sign-dss 2029; ecdsa-sha2-* 2032+; x509v3-ecdsa-sha2-* 2032+"; "The following elliptic curves are currently recommended: nistp256, nistp384, nistp521".

**NSA CNSA 2.0**
- Q-C1 (FAQ Ver. 2.2, table): "AES [...] Use 256-bit keys for all classification levels."; "ML-KEM-1024 for all classification levels."; "ML-DSA-87 for all classification levels."; "Use SHA-384 or SHA-512 for all classification levels."
- Q-C2 (FAQ, hybrids): "NSA has confidence in CNSA 2.0 algorithms and will not require NSS developers to use hybrid certified products for security purposes."
- Q-C3 (FAQ): "Since 2016, small elliptic curves have been deprecated in NSS. With the signing of CNSSP 15 in 2025, exemptions to this were revoked. Currently, compliant devices should be using either Curve P-384, RSA with at least a 3072-bit modulus, or an NSA-approved alternative."; advisory 2022, Table V: Diffie-Hellman "Minimum 3072-bit modulus".
- Q-C4 (FAQ, SHA-256 for non-hash purposes): "No. Unlike other algorithms in CNSA 2.0, no explicit carve outs say a specific DRBG is allowed, hence these higher-level primitives should be composed of CNSA 2.0 hashes or block ciphers."

**RFC 9142**
- Q-R1 (Sec. 4, Table 12): `diffie-hellman-group1-sha1` SHOULD NOT; `diffie-hellman-group-exchange-sha1` SHOULD NOT; `diffie-hellman-group14-sha1` MAY; `diffie-hellman-group14-sha256` MUST.

**OpenSSH release notes**
- Q-O1 (6.7, sshd): "The default set of ciphers and MACs has been altered to remove unsafe algorithms. In particular, CBC ciphers and arcfour* are disabled by default."
- Q-O2 (7.4): "ssh(1): Remove 3des-cbc from the client's default proposal. 64-bit block ciphers are not safe in 2016".
- Q-O3 (7.2): "This release disables a number of legacy cryptographic algorithms by default in ssh" — listing "MD5-based and truncated HMAC algorithms".
- Q-O4 (8.8): "This release disables RSA signatures using the SHA-1 hash algorithm by default."
- Q-O5 (10.0): "This release removes support for the weak DSA signature algorithm".
- Q-O6 (10.6): "enable hybrid post-quantum ssh-mldsa44-ed25519 signature algorithm."
- Q-O7 (9.9): mlkem768x25519-sha256 "is available by default"; (10.0) "the hybrid post-quantum algorithm mlkem768x25519-sha256 is now used by default for key agreement."
- Q-O8 (8.5): "The previous sntrup4591761x25519-sha512@tinyssh.org method is replaced with sntrup761x25519-sha512@openssh.com." — "(note this both the updated method and the one that it replaced are disabled by default)"; (9.0) "use the hybrid Streamlined NTRU Prime + x25519 key exchange method by default".

## Risks / Trade-offs

- [More red under `bsi` and `cnsa2` raises exit code 2 on most systems] → Accepted; it reflects the profiles. The exit-code weighting of non-preferred list entries is its own change.
- [D5 reads BSI's intent rather than a recommendation] → Recorded with quotes so a reviewer can switch it to yellow by changing one entry.
- [The text of quotes was extracted from PDFs; line breaks may hide a word] → Quotes were copied from the extracted text; the tasks include a check that each quote's key phrase occurs in the extracted source text.
- [Hints are not profile-specific] → `shortcut:` noted in D9.
- [`umac-64` under `nist`/`cnsa2` is red by principle 3 with the BSI tag-length statement, not by a NIST quote] → Stated here; UMAC is approved by none of the profiles, so it could at most be yellow.

## Migration Plan

None beyond regenerating expectations in tests. Rollback is reverting the commit; the seed warning returns with the old `rules_version`.
