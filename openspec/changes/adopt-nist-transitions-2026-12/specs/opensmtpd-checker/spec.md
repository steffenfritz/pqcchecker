# Spec Delta

## MODIFIED Requirements

### Requirement: OpenSMTPD TLS groups
The checker SHALL rate the libtls default groups for each TLS endpoint, since OpenSMTPD has no group setting, and SHALL report one post-quantum key exchange summary per TLS endpoint.

#### Scenario: LibreSSL 4.4 under each profile
- **GIVEN** a TLS listener and LibreSSL 4.4.0
- **WHEN** the checker runs under profile `nist`, `bsi` or `cnsa2`
- **THEN** it reports `X25519MLKEM768` first with configured state `no`, rated `green` under `nist` and `bsi` and `yellow` under `cnsa2`, and the summary says post-quantum key exchange is offered

#### Scenario: Older LibreSSL
- **GIVEN** a TLS listener and a LibreSSL version whose libtls default has no ML-KEM group
- **WHEN** the checker runs
- **THEN** the summary says no post-quantum key exchange is offered

#### Scenario: libtls on OpenSSL
- **GIVEN** a TLS listener and OpenSSL as the detected library
- **WHEN** the checker runs
- **THEN** it reports one `info` finding that the libtls default groups are unknown and the summary says the key exchange list is unknown

#### Scenario: Hint for a small-curve group
- **GIVEN** a TLS listener and LibreSSL 4.4.0, whose libtls default contains `x25519`
- **WHEN** the checker runs under profile `nist`
- **THEN** `x25519` is `red`, and its hint says that the groups are the libtls default and cannot be set in OpenSMTPD
