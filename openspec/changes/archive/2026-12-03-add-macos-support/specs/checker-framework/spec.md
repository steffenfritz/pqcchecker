# Spec Delta

## MODIFIED Requirements

### Requirement: Checker declaration
Every checker SHALL declare a unique short name (e.g. `ssh`) and the operating systems it applies to, out of `linux`, `freebsd`, `openbsd` and `darwin`.

#### Scenario: Checker not applicable to the current OS
- **GIVEN** a checker that declares only `linux`
- **WHEN** the tool decides which checkers to run on OpenBSD
- **THEN** that checker is not run

#### Scenario: Checker for macOS
- **GIVEN** a checker that declares `darwin`
- **WHEN** the tool decides which checkers to run on macOS
- **THEN** that checker is run

#### Scenario: Duplicate checker name
- **WHEN** two checkers with the same name are registered
- **THEN** registration fails with an error naming the duplicate
