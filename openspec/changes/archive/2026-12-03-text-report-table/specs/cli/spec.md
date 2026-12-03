# Spec Delta

## MODIFIED Requirements

### Requirement: Findings in the report
The report SHALL list findings grouped by checker. Each finding SHALL show the rating, component, algorithm, key size if known, path and line if known, and a reference to its hint if it has one. Findings with outcome `skipped`, `not_found` or `error` SHALL show their reason. Findings rated `green` SHALL be listed only with `--verbose`, except summary findings; all others SHALL always be listed.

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

## ADDED Requirements

### Requirement: Findings table
The findings of each checker SHALL be printed as a table under the checker's name, using only the ASCII characters `+`, `-` and `|` as separators. The table SHALL have a header row with the columns `RATING`, `COMPONENT`, `ALGORITHM`, `WHERE` and `HINT`, a separator line above and below the header, and a separator line closing the table. All rows of a table SHALL have the same width.

#### Scenario: Table layout
- **GIVEN** an `ssh` finding rated red for `ssh-rsa`, 1024 bit, in `/home/u/.ssh/authorized_keys` line 3, reason "user authorized key"
- **WHEN** the report is printed
- **THEN** below the line `ssh` a table with the header `RATING | COMPONENT | ALGORITHM | WHERE | HINT` shows a row with `RED`, `key`, `ssh-rsa 1024 bit` and `/home/u/.ssh/authorized_keys:3 user authorized key`, and every line of the table has the same length

#### Scenario: Skipped for missing permissions
- **GIVEN** a finding with outcome `skipped`, path `/usr/sbin/sshd` and reason "sshd -T: permission denied"
- **WHEN** the report is printed
- **THEN** its row shows `SKIPPED`, an empty algorithm cell and `/usr/sbin/sshd sshd -T: permission denied` in the `WHERE` column

#### Scenario: Application not found
- **GIVEN** a `tls` finding with outcome `not_found` and reason "no TLS server found"
- **WHEN** the report is printed
- **THEN** the `tls` table shows a row with `NOT FOUND` and the reason in the `WHERE` column

#### Scenario: Plain ASCII
- **WHEN** the report is printed without color
- **THEN** it contains no character outside printable ASCII, newline excepted, unless a finding's own text contains one

### Requirement: Rows grouped by rating
Inside each checker's table, rows SHALL be ordered by group: red, yellow, green, info, skipped, not found, error. Inside a group the order in which the checker reported the findings SHALL be kept. A separator line SHALL divide two adjacent groups.

#### Scenario: Red before yellow
- **GIVEN** a checker reports, in this order, yellow `curve25519-sha256`, red `hmac-sha1`, yellow `aes128-ctr`
- **WHEN** the report is printed
- **THEN** the table shows `hmac-sha1` first, then a separator line, then `curve25519-sha256` and `aes128-ctr` in that order

#### Scenario: Status rows last
- **GIVEN** a checker reports a skipped finding, an info finding and a red finding, in this order
- **WHEN** the report is printed
- **THEN** the table shows the red row, the info row and the skipped row in that order, each separated by a separator line

### Requirement: Hints as footnotes
Each distinct hint text of a checker SHALL be printed once, as a numbered footnote `[n] <hint>` directly below that checker's table. The `HINT` cell of every finding with that hint SHALL contain `[n]`; findings without a hint SHALL have an empty `HINT` cell. Numbers SHALL start at 1 for each checker and follow the order of first appearance in the table.

#### Scenario: Shared hint
- **GIVEN** two yellow key exchange findings with the same hint and a red finding with a different hint
- **WHEN** the report is printed
- **THEN** the red row shows `[1]`, both yellow rows show `[2]`, and below the table the footnotes `[1]` and `[2]` each appear exactly once

#### Scenario: Numbering per checker
- **GIVEN** two checkers whose findings each have one hint
- **WHEN** the report is printed
- **THEN** each checker's table refers to `[1]` and has its own footnote `[1]`

### Requirement: Colored table alignment
When ratings are colored, only the text in the `RATING` cell SHALL be colored, and the table SHALL have the same layout as without color once the escape sequences are removed.

#### Scenario: Color does not shift columns
- **GIVEN** the same findings
- **WHEN** the report is printed once with color and once without
- **THEN** the colored output with all escape sequences removed equals the uncolored output
