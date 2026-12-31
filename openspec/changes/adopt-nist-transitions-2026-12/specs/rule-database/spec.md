# Spec Delta

## ADDED Requirements

### Requirement: Hints for deprecated elliptic curves
The embedded rule database SHALL give every elliptic-curve entry or key-size range that NIST deprecates for being smaller than 384 bits a hint that states this NIST status and the end of 2027 as its limit, and names a post-quantum replacement and P-384 as the interim choice.

#### Scenario: Key exchange hint
- **WHEN** `curve25519-sha256` is looked up in context `ssh-kex` under profile `nist`
- **THEN** the hint says that NIST disallows the curve after 2027, and names `mlkem768x25519-sha256` and `ecdh-sha2-nistp384`

#### Scenario: Signature key hint
- **WHEN** `ssh-ed25519` is looked up in context `ssh-key` under profile `nist`
- **THEN** the hint says that NIST disallows the curve after 2027, and names `ssh-mldsa44-ed25519` and `ecdsa-sha2-nistp384`

#### Scenario: Hardware-backed key hint
- **WHEN** `sk-ssh-ed25519@openssh.com` is looked up in context `ssh-key` under profile `nist`
- **THEN** the hint says to keep hardware-backed `sk-` keys until a post-quantum hardware key is available

#### Scenario: Hint under another profile
- **WHEN** `curve25519-sha256` is looked up in context `ssh-kex` under profile `bsi` or `cnsa2`
- **THEN** the hint attributes the deprecation to NIST

## MODIFIED Requirements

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
- **THEN** both are `red` under `nist` and `cnsa2`, and `yellow` under `bsi`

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

### Requirement: TLS and X.509 rule data
The embedded rule database SHALL rate TLS groups, TLS 1.3 and TLS 1.2 cipher suites in OpenSSL naming, SSL/TLS protocol versions, and X.509 public key and signature algorithms, with sources and hints, following the profile rating semantics.

#### Scenario: Hybrid ML-KEM TLS group per profile
- **WHEN** `X25519MLKEM768` is looked up in context `tls-group`
- **THEN** the rating is `green` under `nist` and `bsi`, and `yellow` under `cnsa2`, and the result is marked post-quantum

#### Scenario: ML-KEM-1024 hybrid under cnsa2
- **WHEN** `SecP384r1MLKEM1024` is looked up in context `tls-group` under profile `cnsa2`
- **THEN** the result is marked post-quantum and its rating is `green`

#### Scenario: Pure ML-KEM per profile
- **WHEN** `MLKEM1024` is looked up in context `tls-group`
- **THEN** the rating is `green` under `nist` and `cnsa2`, and `yellow` under `bsi`

#### Scenario: Classical TLS group per profile
- **WHEN** `X25519`, `secp256r1`, `brainpoolP256r1` and `curveSM2` are looked up in context `tls-group`
- **THEN** each is `red` under `nist` and `cnsa2`, and `yellow` under `bsi`

#### Scenario: Larger classical TLS group per profile
- **WHEN** `secp384r1`, `secp521r1` and `brainpoolP384r1` are looked up in context `tls-group`
- **THEN** each is `yellow` under `nist`, `bsi` and `cnsa2`

#### Scenario: X448 key exchange per profile
- **WHEN** `x448` is looked up in context `tls-group`
- **THEN** the rating is `red` under `nist`, and `yellow` under `bsi` and `cnsa2`

#### Scenario: Group alias
- **WHEN** `prime256v1` and `secp256r1` are looked up in context `tls-group`
- **THEN** both resolve to the same entry

#### Scenario: TLS 1.3 suite per profile
- **WHEN** `TLS_AES_128_GCM_SHA256` is looked up in context `tls-cipher`
- **THEN** the rating is `green` under `nist` and `bsi`, and `yellow` under `cnsa2`

#### Scenario: TLS 1.2 suite without forward secrecy
- **WHEN** `AES256-GCM-SHA384` (RSA key transport) is looked up in context `tls-cipher`
- **THEN** the rating is `red` under `nist` and `bsi`, and `yellow` under `cnsa2`

#### Scenario: TLS 1.2 suite with forward secrecy
- **WHEN** `ECDHE-RSA-AES256-GCM-SHA384` is looked up in context `tls-cipher`
- **THEN** the rating is `yellow` under `nist`, `bsi` and `cnsa2`

#### Scenario: TLS 1.2 suite with SHA-1 MAC
- **WHEN** `ECDHE-RSA-AES128-SHA` is looked up in context `tls-cipher`
- **THEN** the rating is `red` under `nist`, `bsi` and `cnsa2`

#### Scenario: TLS 1.3 suite in LibreSSL naming
- **WHEN** `AEAD-AES256-GCM-SHA384` and `TLS_AES_256_GCM_SHA384` are looked up in context `tls-cipher`
- **THEN** both resolve to the same entry, rated `green` under all profiles

#### Scenario: TLS 1.2 per profile
- **WHEN** `TLSv1.2` and `TLSv1.3` are looked up in context `tls-version`
- **THEN** `TLSv1.2` is `yellow` and `TLSv1.3` is `green` under `nist`, `bsi` and `cnsa2`

#### Scenario: Certificate signature with SHA-1
- **WHEN** `sha1WithRSAEncryption` is looked up in context `x509-sig`
- **THEN** the rating is `red` under all profiles

#### Scenario: Certificate RSA key by size and profile
- **WHEN** `rsaEncryption` with key size 2048 is looked up in context `x509-key`
- **THEN** the rating is `yellow` under `nist`, and `red` under `bsi` and `cnsa2`

#### Scenario: Certificate EC key by size and profile
- **WHEN** `id-ecPublicKey` is looked up in context `x509-key` with key sizes 256 and 384
- **THEN** 256 is `red` under `nist` and `cnsa2` and `yellow` under `bsi`, and 384 is `yellow` under every profile
