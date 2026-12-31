# Spec Delta

## MODIFIED Requirements

### Requirement: Effective TLS groups
The foundation SHALL report one `kex` finding per effective TLS group: the configured groups in their configured order with configured state `yes`, or, when no groups are configured, the library's default groups from the rule database with configured state `no`.

#### Scenario: Configured groups
- **GIVEN** the configured groups `X25519MLKEM768:X25519:prime256v1`
- **WHEN** they are rated under profile `nist`
- **THEN** `X25519MLKEM768` is `green` and `X25519` and `prime256v1` are `red`, all with configured state `yes`

#### Scenario: Configured groups under cnsa2
- **GIVEN** the configured groups `X25519MLKEM768:X25519`
- **WHEN** they are rated under profile `cnsa2`
- **THEN** `X25519MLKEM768` is `yellow` and `X25519` is `red`

#### Scenario: Configured groups under bsi
- **GIVEN** the configured groups `X25519MLKEM768:X25519`
- **WHEN** they are rated under profile `bsi`
- **THEN** `X25519MLKEM768` is `green` and `X25519` is `yellow`

#### Scenario: Library default groups
- **GIVEN** no configured groups and an OpenSSL version for which the rule database lists default groups starting with `X25519MLKEM768`
- **WHEN** the effective groups are rated
- **THEN** the findings list the default groups with configured state `no` and effective state `yes`

#### Scenario: OpenSSL 3.5 group list syntax
- **GIVEN** OpenSSL 4.1 and the configured groups `?*SecP384r1MLKEM1024 / DEFAULT:-ffdhe2048`
- **WHEN** the effective groups are rated
- **THEN** the findings list `SecP384r1MLKEM1024` followed by the OpenSSL 4.x default groups without `ffdhe2048`, and no finding contains `?`, `*`, `/` or `DEFAULT` as a group name

#### Scenario: Ignorable group not supported
- **GIVEN** the configured groups `?X25519MLKEM768:X25519` and a library that does not support `X25519MLKEM768`
- **WHEN** the effective groups are rated
- **THEN** `X25519MLKEM768` is reported with supported state `no` and effective state `no`, and `X25519` with effective state `yes`

#### Scenario: Unknown default groups
- **GIVEN** no configured groups and a library version for which the rule database lists no default groups
- **WHEN** the effective groups are rated
- **THEN** one `info` finding states that the default groups are unknown
