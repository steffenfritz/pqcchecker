# Spec Delta

## ADDED Requirements

### Requirement: Hexadecimal Postfix protocol bounds
The Postfix protocol parser SHALL accept hexadecimal versions in `>=` and `<=` bounds, with or without leading `0` or `0x`, and SHALL ignore a bound whose hexadecimal version is newer than TLS 1.3, as Postfix does when OpenSSL cannot set it.

#### Scenario: Hexadecimal lower bound
- **GIVEN** the Postfix setting `>=0x0303`
- **WHEN** the protocols are parsed for a library that supports TLS 1.0 to 1.3
- **THEN** the enabled versions are `TLSv1.2` and `TLSv1.3`

#### Scenario: Short hexadecimal form
- **GIVEN** the Postfix setting `>=301, <=0302`
- **WHEN** the protocols are parsed
- **THEN** the enabled versions are `TLSv1` and `TLSv1.1`

#### Scenario: Future version bound
- **GIVEN** the Postfix setting `>=TLSv1.2, <=0305`
- **WHEN** the protocols are parsed for a library that supports TLS 1.0 to 1.3
- **THEN** the enabled versions are `TLSv1.2` and `TLSv1.3`
