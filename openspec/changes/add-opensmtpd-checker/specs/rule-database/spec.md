# Spec Delta

## ADDED Requirements

### Requirement: libtls default groups data
The `libressl` software entry SHALL contain the libtls default group lists by version under the key `LibtlsGroups`, using canonical group names.

#### Scenario: LibreSSL 4.4 libtls defaults
- **WHEN** the default `LibtlsGroups` of `libressl` version `4.4.0` are looked up
- **THEN** the list is `X25519MLKEM768`, `x25519`, `secp256r1`, `secp384r1`

#### Scenario: Version without documented libtls defaults
- **WHEN** the default `LibtlsGroups` of a version older than every `from_version` are looked up
- **THEN** the lookup reports that no default is known
