# Spec Delta

## MODIFIED Requirements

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
