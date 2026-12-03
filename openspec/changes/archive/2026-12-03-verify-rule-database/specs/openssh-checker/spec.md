# Spec Delta

## MODIFIED Requirements

### Requirement: Client algorithms
The checker SHALL report the client's effective algorithms in the same way as the server's, for connections that match no host-specific configuration.

#### Scenario: Client defaults
- **GIVEN** the effective client configuration lists `sntrup761x25519-sha512` as key exchange
- **WHEN** the checker runs under profile `bsi`
- **THEN** it reports `sntrup761x25519-sha512` for the client side as `yellow`

### Requirement: Key exchange summary
For the server and for the client, the checker SHALL report one summary finding stating whether a post-quantum key exchange is offered. Its rating SHALL be the best rating among the offered key exchange algorithms.

#### Scenario: Post-quantum key exchange offered
- **GIVEN** the server offers `mlkem768x25519-sha256` and `curve25519-sha256`
- **WHEN** the checker runs under profile `nist`
- **THEN** the server summary is `green` and states that a post-quantum key exchange is offered

#### Scenario: Post-quantum key exchange outside the profile
- **GIVEN** the server offers only `sntrup761x25519-sha512` and `curve25519-sha256`
- **WHEN** the checker runs under profile `nist`
- **THEN** the server summary is `yellow` and states that a post-quantum key exchange is offered

#### Scenario: Only classical key exchange
- **GIVEN** the server offers only `curve25519-sha256` and `ecdh-sha2-nistp256`
- **WHEN** the checker runs
- **THEN** the server summary is `yellow`, states that no post-quantum key exchange is offered, and its hint names the algorithm to add

#### Scenario: Effective list unknown
- **GIVEN** the effective server configuration is unavailable and `KexAlgorithms` is not set explicitly
- **WHEN** the checker runs
- **THEN** the server summary is `info` with a reason that the key exchange list is unknown
