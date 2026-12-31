# Design

## Context

See `proposal.md` for the motivation. Ratings are data: each entry has one rating or one per profile, and `rating_by_keysize` ranges accept per-profile ratings. All affected names already sit in entries separate from P-384/P-521, because `cnsa2` rates them differently. No entry split and no schema change is needed.

A hint belongs to an entry (or key-size range), not to a profile. Summary findings take the best rating among the offered algorithms (`internal/tlsconf/groups.go`, `internal/checks/openssh/checker.go`), so they follow the data.

The maintainer supplied the text of both sources and NIST's status table (`crypto-status.csv`, 196 rows, SHA-256 `01880a6b94a11955788d942008b0f152f69a79276e163a4a0eace7ea6c47ff5f`). The table was compared with the decisions below on 2026-12-31. It is not kept in the repository.

## Goals / Non-Goals

**Goals:**
- Every changed rating follows from a quote below.
- The meaning of green, yellow and red stays as defined in `rule-database`, "Profile rating semantics".

**Non-Goals:**
- Re-auditing entries that the quoted text does not touch.
- Date-dependent ratings. The tool rates the status at the publication date of its rules.

## Decisions

### D1: Curves smaller than 384 bits are red under `nist`
NIST calls them deprecated now (Q-T2) and recommends migrating now. The rating semantics define red as "weak, deprecated, or below the profile's classical minimum".

Alternative: yellow until they are disallowed after 2027. Rejected: it contradicts the semantics and hides the difference to P-384, which NIST deprecates only after 2028.

### D2: Curves of 384 bits and more stay yellow
NIST deprecates "elliptic-curve cryptography on P-384 and larger curves" only after 2028 (Q-T4). The joint statement asks to migrate from prime-field curves "other than P-384 or P-521" (Q-J1), which by its wording includes Ed448 and Brainpool-384/512. The table confirms this for P-384/P-521 (Q-C5) and Ed448 (Q-C3). The statement sets a priority, not an approval status, and refers to NIST's guidelines for what remains approved (Q-J2). The NIST page draws the line at 384 bits, so these curves stay yellow under `nist`. `cnsa2` also stays: its rating rests on the CNSA documents, and the statement points to CNSA without changing it.

Alternative: red for every curve except P-384/P-521. Rejected for now, because no quoted source gives those curves a deprecated status.

X448 key exchange is the exception: it becomes red under `nist` (maintainer decision, 2026-12-31). NIST disallows elliptic-curve DH "not conforming to SP 800-56A" (Q-C8). The table does not name X448; that SP 800-56A does not specify it is our reading and was not checked against the document. Its hint is a new `x448-kex`: "NIST disallows elliptic-curve Diffie-Hellman outside SP 800-56A, which does not specify X448." followed by the `tls-group` advice of `ec-small-kex`.

### D3: Hybrids keep their ratings
The table says that a disallowed scheme "can still be one input to an approved composite (hybrid) key-establishment technique" (Q-C2) and one component of a dual signature (Q-C1). This matches IR 8547 (Q-N4 in the audit log of `verify-rule-database`). `X25519MLKEM768`, `SecP256r1MLKEM768`, `curveSM2MLKEM768` and `ssh-mldsa44-ed25519` therefore keep their ratings.

### D4: RSA and Diffie-Hellman stay unchanged
RSA keys and signatures of at least 2048 bits are acceptable until the end of 2028 and deprecated afterwards (Q-T4, Q-C4). RSA key transport is different, see D10. The page disallows finite-field DH "with FIPS 186-type parameters" (Q-T2). The groups in our database (`group14`, `group16`, `group18`, `ffdhe*`) are safe-prime groups, which are acceptable from 2048 bits until the end of 2028 (Q-C6). IKE groups 22 to 24 (Q-J1) are not in the database.

### D5: ECDSA certificate signatures stay yellow
`ecdsa-with-SHA256` and its siblings do not name the issuer's curve. The rating cannot depend on information the name does not carry. The subject key is rated by its size in `x509-key`.

### D6: `bsi` stays unchanged
The profile follows TR-02102, which the two US texts do not change.

### D7: Changed ratings

| Entry | Names (abridged) | Old nist/bsi/cnsa2 | New | Quotes |
|---|---|---|---|---|
| curve25519 | `curve25519-sha256`, `X25519` | Y/Y/R | **R**/Y/R | Q-T2, Q-T3 |
| ecdh-p256 | `ecdh-sha2-nistp256`, `secp256r1` | Y/Y/R | **R**/Y/R | Q-T2, Q-T3, Q-J1 |
| ecdh-brainpool256 | `brainpoolP256r1[tls13]` | Y/Y/R | **R**/Y/R | Q-T2 |
| ecdh-sm2 | `curveSM2` | Y/Y/R | **R**/Y/R | Q-T2 |
| ed25519-p256-sig | `ssh-ed25519`, `ecdsa-sha2-nistp256`, `id-Ed25519` | Y/Y/R | **R**/Y/R | Q-T2, Q-T3, Q-J1 |
| ed25519-p256-key | the same names as keys | Y/Y/R | **R**/Y/R | Q-T2, Q-T3, Q-J1 |
| ec-key-x509, 256 to 383 bits | `id-ecPublicKey` | Y/Y/R | **R**/Y/R | Q-T2, Q-T3 |

| x448 | `x448`, `X448` | Y/Y/Y | **R**/Y/Y | Q-C8 |
| tls12-rsa-kt | `AES256-GCM-SHA384`, `AES128-SHA256`, … | Y/R/Y | **R**/R/Y | Q-C7 |

X25519, Brainpool and SM2 are not named in the texts; they fall under "curves smaller than 384 bits".

### D8: Hints
The current hints say "plan the migration", which is too weak for a red finding, and `ssh-kex-add-pq` suggests the OpenSSH default, which still contains `curve25519-sha256`. Two new hints replace them on the entries in D7. Because hints are not profile-specific, the texts name NIST explicitly and stay correct when shown under `bsi` or `cnsa2`.

- `ec-small-kex` on `curve25519`, `ecdh-p256`, `ecdh-brainpool256`, `ecdh-sm2`:
  - `default`: "NIST: curves smaller than 384 bits are deprecated since 2026-12-30 and disallowed after 2027. Offer a hybrid ML-KEM key exchange first and remove this one once all peers support the hybrid; P-384 is the interim fallback."
  - `ssh-kex`: the same status sentence, then "Put mlkem768x25519-sha256 first in KexAlgorithms (OpenSSH >= 9.9) and remove this method once all peers support it; ecdh-sha2-nistp384 is the interim fallback."
  - `tls-group`: the same status sentence, then "Put X25519MLKEM768 first in the TLS groups (OpenSSL >= 3.5, LibreSSL >= 4.3; needs TLS 1.3) and remove this group once all peers support it; secp384r1 is the interim fallback."
- `ec-small-sig` on `ed25519-p256-sig`, `ed25519-p256-key` and the 256 to 383 range of `ec-key-x509`:
  - `default`: "NIST: curves smaller than 384 bits are deprecated since 2026-12-30 and disallowed after 2027. Migrate to ML-DSA; use P-384 where that is not possible yet."
  - `ssh-sig` and `ssh-key`: the same status sentence, then "Use ssh-mldsa44-ed25519 where all peers support it, otherwise ecdsa-sha2-nistp384 as an interim step. Keep hardware-backed sk- keys until a post-quantum hardware key is available; do not replace them with a key file."

`x509-ec-small` (curves below 256 bits) changes "at least 256 bits (CNSA 2.0: P-384)" to "at least 384 bits (P-384)". OpenSMTPD replaces only the text of `tls-group-add-pq` with its libtls hint (`internal/checks/opensmtpd/checker.go:80`). Its users cannot set groups, so the new `tls-group` text would mislead them. The comparison is by hint text, so it must also cover `ec-small-kex`. The libtls defaults never contain X448, so `x448-kex` needs no replacement. `tls-group-drop-unapproved` was used only by `ecdh-sm2` and is deleted. This is the only code change.

### D9: Sources
- `nist-transitions`: "NIST, Cryptographic Algorithm Transitions, last updated 2026-12-30, https://csrc.nist.gov/csrc/media/Projects/crypto-transitions/data/crypto-status.csv". The URL is that of the status table the ratings were checked against: https://csrc.nist.gov/csrc/media/Projects/crypto-transitions/data/crypto-status.csv.
- `usg-pqc-2026-12-30`: "ODNI, ONCD, NSA, CISA and NIST, USG Follow-Up Joint Statement on Post-Quantum Cryptography, 2026-12-30, https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4687735/usg-follow-up-joint-statement-on-post-quantum-cryptography/".

Entries in D7 cite `nist-transitions` in place of `ir8547` for their `nist` rating; those the joint statement names (P-256, Ed25519) also cite `usg-pqc-2026-12-30`. P-384/P-521, X448, Ed448, Brainpool-384/512, RSA and finite-field DH entries add `nist-transitions`, since their yellow now rests on Q-T4 and Q-T5. `ir8547` and `sp800-131a` stay in `meta.sources` for entries that rest on parts the page does not replace, such as approved parameter sets and hybrids. `rules_version` becomes `2026.12.4`, or the next free version at release.

### D10: TLS 1.2 suites with RSA key transport are red under `nist`
These suites encrypt the premaster secret with RSAES-PKCS1-v1_5. NIST lists "RSA key establishment not conforming to SP 800-56B" as disallowed and names this scheme as "the common case" (Q-C7). Disallowed is stronger than deprecated, so red follows from the rating semantics. The hint `tls-cipher-rsa-kt` becomes "RSA key transport has no forward secrecy. NIST disallows it and BSI does not recommend it. Use ECDHE cipher suites." The entry adds the source `nist-transitions`. `cnsa2` stays yellow, because its sources did not change.

### D11: Differences the tool cannot show
The table deprecates the binary and Koblitz curves K-409, K-571, B-409 and B-571 now. `ec-key-x509` rates by size only and keeps them yellow. They are practically absent from server certificates, so no curve-specific rating is added.

## Audit log (verbatim quotes)

From the text and the table supplied by the maintainer.

**NIST, Cryptographic Algorithm Transitions, last updated December 30, 2026 (overview)**
- Q-T1: "The statuses and dates on this page supersede the transition guidelines in SP 800-131A and NIST IR 8547."
- Q-T2: "Now: elliptic-curve cryptography on curves smaller than 384 bits, including P-256 and Ed25519, is deprecated. NIST recommends migrating off these curves now. Finite-field Diffie-Hellman and MQV with FIPS 186-type parameters are disallowed."
- Q-T3: "After December 31, 2027: those elliptic curves are disallowed. The only exception is legacy use: verifying signatures and recomputing keys for information that is already protected."
- Q-T4: "After December 31, 2028: other quantum-vulnerable public-key algorithms, such as RSA and elliptic-curve cryptography on P-384 and larger curves, are deprecated."
- Q-T5: "After December 31, 2032: quantum-vulnerable public-key algorithms are planned to be generally disallowed."

**NIST status table `crypto-status.csv`** (columns "Through 2027" / "2028–2032" / "2033 and later")
- Q-C1 (ECDSA P-224, P-256 and EdDSA Ed25519, signing): "Deprecated" / "Disallowed" / "Disallowed"; note: "After signature generation is disallowed, the algorithm can still be one component of a dual signature, as long as at least one other component algorithm is approved for signature generation."
- Q-C2 (ECDH "P-224, P-256, K-233, K-283, B-233, B-283", new key establishment): "Deprecated" / "Disallowed" / "Disallowed"; note: "After initiation is disallowed, the scheme can still be one input to an approved composite (hybrid) key-establishment technique, such as one that combines it with ML-KEM, as long as another input comes from an approved key-establishment scheme."
- Q-C3 (EdDSA Ed448, signing): "Acceptable" / "Acceptable through Dec. 31, 2028; Deprecated after Dec. 31, 2028" / "Disallowed"
- Q-C4 (RSASSA-PKCS1-v1_5 and RSASSA-PSS, "Modulus: ≥ 2048 bits", signing): as Q-C3
- Q-C5 (ECDSA and ECDH, "Curve: P-384, P-521"): as Q-C3
- Q-C6 (Finite-field DH, "Prime p: ≥ 2048 bits; Domain parameters: Safe-prime group", new key establishment): as Q-C3
- Q-C7 ("RSA key establishment not conforming to SP 800-56B", new key establishment): "Disallowed" / "Disallowed" / "Disallowed"; note: "RSAES-PKCS1-v1_5 key transport (PKCS #1 v1.5 encryption) is the common case: SP 800-56B does not specify it, so its identifiers are listed here."
- Q-C8 ("Elliptic-curve DH and MQV not conforming to SP 800-56A", new key establishment): "Disallowed" / "Disallowed" / "Disallowed"; no note, no scheme named

**USG Follow-Up Joint Statement on Post-Quantum Cryptography, December 30, 2026**
- Q-J1: "DSA (Digital Signature Algorithm)"; "Deprecated Diffie-Hellman groups (such as IKE groups 22, 23 and 24)"; "Elliptic Curve Pairing-based cryptography"; "Cryptography based on Prime Field Elliptic Curves other than P-384 or P-521 (such as EC DH P-256, EC DSA P-256, or Ed25519)"
- Q-J2: "Where needed as an interim step, industry should migrate to algorithms that remain approved in NIST’s revised cryptographic algorithm guidelines."

## Risks / Trade-offs

- [X448 is red by inference, not by name (Q-C8)] → D2 records the reasoning, so a reviewer can overturn it.
- [Many systems turn red under the default profile] → This is what the source says. The green summary still shows that a hybrid is offered, and the hints say when the fallback can go.
- [Removing X25519 too early locks out peers] → The hints make removal conditional on peer support.
- [Yellow for RSA and P-384 becomes outdated after 2028] → The quarterly rule maintenance job covers this.

## Migration Plan

The new ratings ship with the embedded rule database in the next release. The release notes name the changed ratings and the effect on the exit code. Rollback is reverting the commit.
