# Spec Delta

## ADDED Requirements

### Requirement: Wrapped WHERE cells
The findings table SHALL wrap a `WHERE` cell longer than 60 characters onto continuation lines of the same row, breaking at spaces and cutting a single word longer than 60 characters. Continuation lines SHALL leave the other cells empty, SHALL NOT be separated by a separator line, and SHALL have the same width as every other table line.

#### Scenario: Long reason
- **GIVEN** a finding whose `WHERE` text is 95 characters long with spaces in it
- **WHEN** the report is printed
- **THEN** the row spans two lines, the `WHERE` part of each is at most 60 characters, only the first line shows the rating, component, algorithm and hint, and all table lines have the same length

#### Scenario: Long path without spaces
- **GIVEN** a finding whose path alone is 80 characters long
- **WHEN** the report is printed
- **THEN** the path is cut after 60 characters and continues on the next line of the same row

#### Scenario: Short cells unchanged
- **GIVEN** a finding whose `WHERE` text is at most 60 characters long
- **WHEN** the report is printed
- **THEN** its row is a single line as before
