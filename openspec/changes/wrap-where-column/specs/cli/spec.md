# Spec Delta

## ADDED Requirements

### Requirement: Wrapped cells on a terminal
When standard output is a terminal, the findings table SHALL wrap a `WHERE` cell longer than 60 characters onto continuation lines of the same row, breaking at spaces and cutting a single word longer than 60 characters, and SHALL split an `ALGORITHM` cell longer than 32 characters before its last `@`. Continuation lines SHALL leave the other cells empty, SHALL NOT be separated by a separator line, and SHALL have the same width as every other table line. When standard output is not a terminal, no cell SHALL be wrapped.

#### Scenario: Long reason on a terminal
- **GIVEN** a finding whose `WHERE` text is 95 characters long with spaces in it, and standard output is a terminal
- **WHEN** the report is printed
- **THEN** the row spans two lines, the `WHERE` part of each is at most 60 characters, only the first line shows the rating, component, algorithm and hint, and all table lines have the same length

#### Scenario: Long path without spaces
- **GIVEN** a finding whose path alone is 80 characters long, and standard output is a terminal
- **WHEN** the report is printed
- **THEN** the path is cut after 60 characters and continues on the next line of the same row

#### Scenario: Long algorithm name
- **GIVEN** a finding for `sk-ecdsa-sha2-nistp256-cert-v01@openssh.com`, and standard output is a terminal
- **WHEN** the report is printed
- **THEN** the `ALGORITHM` cell shows `sk-ecdsa-sha2-nistp256-cert-v01` and on the next line `@openssh.com`

#### Scenario: Short cells unchanged
- **GIVEN** a finding whose `WHERE` text is at most 60 characters and whose algorithm is at most 32 characters long
- **WHEN** the report is printed
- **THEN** its row is a single line as before

#### Scenario: Piped output
- **GIVEN** the same long finding, and standard output is a pipe
- **WHEN** the report is printed
- **THEN** its row is a single line containing the whole `WHERE` text and the whole algorithm name
