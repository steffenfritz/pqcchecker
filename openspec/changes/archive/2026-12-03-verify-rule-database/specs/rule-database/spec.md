# Spec Delta

## ADDED Requirements

### Requirement: Profile rating semantics
Each rating SHALL be assigned per profile from that profile's sources: `green` when the algorithm meets the profile's long-term requirement, `yellow` when the profile accepts it today but it is not quantum-resistant or not the profile's long-term choice, and `red` when it is weak, deprecated, or below the profile's classical minimum for key size, curve size or tag length.

#### Scenario: AES-128 under each profile
- **WHEN** `aes128-ctr` is looked up in context `ssh-cipher`
- **THEN** the rating is `green` under `nist` and `bsi`, and `yellow` under `cnsa2`

#### Scenario: HMAC-SHA-256 under each profile
- **WHEN** `hmac-sha2-256-etm@openssh.com` is looked up in context `ssh-mac`
- **THEN** the rating is `green` under `nist` and `bsi`, and `yellow` under `cnsa2`

#### Scenario: Algorithm no profile approves
- **WHEN** `chacha20-poly1305@openssh.com` is looked up in context `ssh-cipher`
- **THEN** the rating is `yellow` under `nist`, `bsi` and `cnsa2`

#### Scenario: Post-quantum method outside the profile sources
- **WHEN** `sntrup761x25519-sha512` is looked up in context `ssh-kex`
- **THEN** the rating is `yellow` under `nist`, `bsi` and `cnsa2`, and the result is marked post-quantum

#### Scenario: Hybrid ML-KEM-768
- **WHEN** `mlkem768x25519-sha256` is looked up in context `ssh-kex`
- **THEN** the rating is `green` under `nist` and `bsi`, and `yellow` under `cnsa2`

#### Scenario: ML-DSA-44 composite
- **WHEN** `ssh-mldsa44-ed25519` is looked up in context `ssh-sig`
- **THEN** the rating is `green` under `nist`, and `yellow` under `bsi` and `cnsa2`

#### Scenario: Below the BSI minimum
- **WHEN** `diffie-hellman-group14-sha256` is looked up in context `ssh-kex`
- **THEN** the rating is `yellow` under `nist`, and `red` under `bsi` and `cnsa2`

#### Scenario: Small elliptic curve under CNSA 2.0
- **WHEN** `curve25519-sha256` is looked up in context `ssh-kex`, and `ssh-ed25519` in context `ssh-sig`
- **THEN** both are `yellow` under `nist` and `bsi`, and `red` under `cnsa2`

#### Scenario: P-384 under CNSA 2.0
- **WHEN** `ecdh-sha2-nistp384` is looked up in context `ssh-kex`
- **THEN** the rating is `yellow` under `nist`, `bsi` and `cnsa2`

#### Scenario: RSA key sizes per profile
- **WHEN** `ssh-rsa` is looked up in context `ssh-key` with key sizes 1024, 2048, 3000 and 3072
- **THEN** 1024 is `red` under every profile; 2048 is `yellow` under `nist` and `red` under `bsi` and `cnsa2`; 3000 is `yellow` under `nist` and `bsi` and `red` under `cnsa2`; 3072 is `yellow` under every profile

#### Scenario: SHA-1 MAC
- **WHEN** `hmac-sha1` is looked up in context `ssh-mac`
- **THEN** the rating is `red` under `nist`, `bsi` and `cnsa2`

#### Scenario: CBC in SSH
- **WHEN** `aes256-cbc` is looked up in context `ssh-cipher`
- **THEN** the rating is `red` under `nist`, `bsi` and `cnsa2`

### Requirement: Verified embedded rules
The embedded rule database SHALL name for every source the document, its version or date, and where to get it, and SHALL NOT mark any source as unverified. Its `rules_version` SHALL NOT end in `-seed`.

#### Scenario: No seed marker
- **WHEN** the embedded rule database is loaded
- **THEN** its `rules_version` does not end in `-seed`, and the text report shows no seed warning

#### Scenario: Sources are named precisely
- **WHEN** the sources of the embedded rule database are listed
- **THEN** each source text names a version or publication date and a URL, and none contains the word "unverified"
