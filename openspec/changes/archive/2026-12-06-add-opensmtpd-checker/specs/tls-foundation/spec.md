# Spec Delta

## ADDED Requirements

### Requirement: libtls default groups
The foundation SHALL rate the libtls default groups of the detected LibreSSL version from the rule database with configured state `no`, and SHALL report one `info` finding when they are unknown, including for libtls on OpenSSL.

#### Scenario: LibreSSL with libtls defaults
- **GIVEN** LibreSSL 4.4.0
- **WHEN** the libtls default groups are rated
- **THEN** the findings list `X25519MLKEM768`, `x25519`, `secp256r1` and `secp384r1` in that order with configured state `no`

#### Scenario: libtls on OpenSSL
- **GIVEN** OpenSSL as the detected library
- **WHEN** the libtls default groups are rated
- **THEN** one `info` finding states that the libtls default groups are unknown
