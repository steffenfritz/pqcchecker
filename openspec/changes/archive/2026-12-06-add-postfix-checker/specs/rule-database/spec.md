# Spec Delta

## ADDED Requirements

### Requirement: Rated absence of TLS
The rule database SHALL contain the name `none` in context `tls-version` for an endpoint that does not use TLS at all, rated `red` under all profiles, with a hint to enable TLS.

#### Scenario: No TLS under each profile
- **WHEN** `none` is looked up in context `tls-version`
- **THEN** the result has component `protocol`, rating `red` under `nist`, `bsi` and `cnsa2`, and a non-empty hint
