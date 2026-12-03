# cli Specification

## Purpose

Defines how `pqcchecker` is invoked, what its text report shows, and which exit codes it returns, so that people can read the result and scripts can act on it.

## Requirements

### Requirement: Profile option
The command SHALL accept `--profile nist|bsi|cnsa2`, default to `nist`, and exit with code 3 and a message listing the valid profiles for any other value.

#### Scenario: Default profile
- **WHEN** `pqcchecker` runs without `--profile`
- **THEN** the findings are rated under `nist` and the report header says `profile: nist`

#### Scenario: Profile cnsa2
- **WHEN** `pqcchecker --profile cnsa2` runs on a server that offers `mlkem768x25519-sha256`
- **THEN** that algorithm is shown as `yellow`

#### Scenario: Invalid profile
- **WHEN** `pqcchecker --profile fips` runs
- **THEN** it prints an error listing `nist`, `bsi` and `cnsa2` to stderr and exits with code 3, without running any checker

### Requirement: Checker selection
The command SHALL accept `--only <name>[,<name>…]` to run only the named checkers, and exit with code 3 and a message listing the available checkers for an unknown name.

#### Scenario: Only SSH
- **WHEN** `pqcchecker --only ssh` runs
- **THEN** only the OpenSSH checker runs

#### Scenario: No checker applies to the operating system
- **WHEN** `pqcchecker` runs on an operating system that none of the selected checkers supports, e.g. NetBSD
- **THEN** it prints an error naming the operating system and the systems the selected checkers support to stderr and exits with code 3, instead of an empty report

#### Scenario: Unknown checker
- **WHEN** `pqcchecker --only tls` runs and no checker named `tls` exists
- **THEN** it prints an error listing the available checkers and exits with code 3

### Requirement: Report header
The text report SHALL start with the tool version, the rules version, the profile and the operating system. When the rules version marks an unverified seed, the header SHALL say that the ratings are unverified.

#### Scenario: Seed rules
- **GIVEN** the embedded rules version ends in `-seed`
- **WHEN** the report is printed
- **THEN** the header contains a warning that the rule database is unverified

### Requirement: Findings in the report
The report SHALL list findings grouped by checker. Each line SHALL show the rating, component, algorithm, key size if known, path and line if known, and the hint; a hint identical to the previous listed finding's hint MAY be omitted. Findings with outcome `skipped`, `not_found` or `error` SHALL show their reason. Findings rated `green` SHALL be listed only with `--verbose`, except summary findings; all others SHALL always be listed.

#### Scenario: Default output
- **GIVEN** findings rated green, yellow, red and a skipped finding
- **WHEN** the report is printed without `--verbose`
- **THEN** it shows the yellow, red and skipped findings, and the summary counts all four

#### Scenario: Green summary
- **GIVEN** a green summary finding "server: post-quantum key exchange offered"
- **WHEN** the report is printed without `--verbose`
- **THEN** the summary finding is shown

#### Scenario: Verbose output
- **WHEN** the report is printed with `--verbose`
- **THEN** the green findings are shown as well

### Requirement: Summary
The report SHALL end with the number of findings per rating and the number of skipped, not-found and failed checks.

#### Scenario: Summary line
- **GIVEN** 3 green, 5 yellow, 1 red and 2 skipped findings
- **WHEN** the report is printed
- **THEN** the summary states those counts

### Requirement: Color
The report SHALL color ratings only when standard output is a terminal, and never with `--no-color` or when the `NO_COLOR` environment variable is set.

#### Scenario: Output to a pipe
- **WHEN** the output is redirected to a file or pipe
- **THEN** the report contains no terminal escape sequences

#### Scenario: NO_COLOR set
- **GIVEN** `NO_COLOR` is set to any non-empty value and standard output is a terminal
- **WHEN** the report is printed
- **THEN** it contains no terminal escape sequences

### Requirement: Exit codes
The command SHALL exit with 2 if any finding with outcome `ok` is red, else 1 if any is yellow, else 0. It SHALL exit with 3 on invalid options, when the rule database cannot be loaded, or when a checker failed. `skipped` and `not_found` findings SHALL NOT change the exit code.

#### Scenario: Red finding
- **GIVEN** the findings contain one red and several yellow findings
- **WHEN** the command finishes
- **THEN** it exits with code 2

#### Scenario: Only skipped and green
- **GIVEN** all `ok` findings are green and one check was skipped for missing permissions
- **WHEN** the command finishes
- **THEN** it exits with code 0, and the report shows the skipped check

#### Scenario: Checker failed
- **GIVEN** a checker failed with an `error` finding
- **WHEN** the command finishes
- **THEN** it exits with code 3

### Requirement: Version option
`--version` SHALL print the tool version and the rules version and exit with code 0 without running any checker.

#### Scenario: Print version
- **WHEN** `pqcchecker --version` runs
- **THEN** it prints both versions and exits with code 0
