# Spec Delta

## ADDED Requirements

### Requirement: Protocol component and TLS version context
The rule database SHALL support the component `protocol` and the context `tls-version`, which belongs to component `protocol` and holds SSL/TLS protocol version names.

#### Scenario: Protocol version lookup
- **WHEN** `TLSv1.1` is looked up in context `tls-version` under profile `nist`
- **THEN** the result has component `protocol` and rating `red`

#### Scenario: Protocol name in a wrong context
- **WHEN** an entry with component `protocol` lists a name under context `tls-cipher`
- **THEN** loading fails with an error naming the entry, the context and both components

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
- **WHEN** `X25519` is looked up in context `tls-group`
- **THEN** the rating is `yellow` under `nist` and `bsi`, and `red` under `cnsa2`

#### Scenario: Group alias
- **WHEN** `prime256v1` and `secp256r1` are looked up in context `tls-group`
- **THEN** both resolve to the same entry

#### Scenario: TLS 1.3 suite per profile
- **WHEN** `TLS_AES_128_GCM_SHA256` is looked up in context `tls-cipher`
- **THEN** the rating is `green` under `nist` and `bsi`, and `yellow` under `cnsa2`

#### Scenario: TLS 1.2 suite without forward secrecy
- **WHEN** `AES256-GCM-SHA384` (RSA key transport) is looked up in context `tls-cipher`
- **THEN** the rating is `yellow` under `nist` and `cnsa2`, and `red` under `bsi`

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

### Requirement: TLS library software data
The rule database SHALL contain `software` entries `openssl` and `libressl` with the minimum versions of their post-quantum groups and, where documented, their default TLS group lists by version.

#### Scenario: OpenSSL default groups
- **WHEN** the default `Groups` of `openssl` version `3.5.0` are looked up
- **THEN** the list is the one documented for OpenSSL 3.5 and starts with a hybrid ML-KEM group

#### Scenario: Version without documented defaults
- **WHEN** the default `Groups` of a library version older than every `from_version` are looked up
- **THEN** the lookup reports that no default is known
