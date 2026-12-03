# checker-framework Specification

## Purpose

Defines the contract between individual checkers and the rest of the tool: what a checker declares about itself, and what every finding it reports must contain, so that reports, ratings and exit codes can be built uniformly.

## Requirements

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

### Requirement: Finding contents
Every finding SHALL contain: the checker name, the file path (and line, if known), the component (`kex`, `signature`, `cipher`, `mac`, `hash` or `key`), the algorithm name as found, the key size if applicable, the rating, the hint text, the rule source IDs, and whether it is a summary finding (an overview of several findings, such as "post-quantum key exchange offered").

#### Scenario: Complete finding
- **WHEN** a checker reports an algorithm found at a known line of a config file
- **THEN** the finding contains every field listed above, with the line number set

#### Scenario: Summary finding
- **WHEN** a checker reports an overview of several findings
- **THEN** that finding is marked as a summary

### Requirement: Configured, supported and effective state
A finding SHALL state for which of the states *configured*, *supported* and *effective* it holds. Each state SHALL be true, false or unknown.

#### Scenario: State not yet determinable
- **WHEN** a checker cannot determine whether the installed software supports an algorithm
- **THEN** the finding's *supported* state is unknown, not false

### Requirement: Skipped checks are reported
When a checker cannot read a path, it SHALL report a finding with the outcome `skipped`, the path and the reason. Checks SHALL never be dropped silently.

#### Scenario: Permission denied
- **WHEN** a checker cannot read a file because of missing permissions
- **THEN** it reports a `skipped` finding with that path and the reason `permission denied`, and continues with its other paths

#### Scenario: File does not exist
- **WHEN** none of a checker's candidate paths for a file exists
- **THEN** it reports a finding stating that the application or file was not found, rated `info`, and it is not treated as an error

### Requirement: Findings never contain secrets
A finding SHALL NOT contain private key material, passphrases, preshared keys or other secret values. For keys it MAY contain type, size, fingerprint and path.

#### Scenario: Private key inspected
- **WHEN** a checker inspects a private key file
- **THEN** the finding contains at most the key type, size, public fingerprint and path, and no key bytes

### Requirement: Checker failures are contained
A checker that fails unexpectedly SHALL NOT stop other checkers. Its failure SHALL be reported as a finding with the outcome `error` and the checker name.

#### Scenario: One checker fails
- **GIVEN** two checkers, one of which fails with an error
- **WHEN** both are run
- **THEN** the findings of the other checker are reported, plus an `error` finding for the failing one
