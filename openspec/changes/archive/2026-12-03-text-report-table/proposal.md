# Proposal

## Why

The text report prints one free-form line per finding in the order the checker produced them. On a typical system the SSH checker alone lists 50+ lines in which red, yellow and info findings alternate, columns do not line up once an algorithm name is longer than nine characters, and hints interrupt the list. A reader has to scan the whole report to see what is red. A table with fixed columns, separators and rows grouped by rating (red first) makes the important findings visible at a glance.

## What Changes

- The findings of each checker are printed as an ASCII table with `+`, `-` and `|` separators and the columns `RATING`, `COMPONENT`, `ALGORITHM`, `WHERE` and `HINT`.
- Rows are grouped by rating in the order red, yellow, green, info, skipped, not found, error. Inside a group the checker's order is kept. A separator line divides the groups.
- Hints are no longer printed below each finding. The `HINT` column holds a reference such as `[1]`; each distinct hint text is printed once as a numbered footnote below the checker's table. Numbering restarts at 1 for every checker.
- Column widths follow the longest cell of the checker's table. Color escape sequences do not count towards the width, so colored and uncolored tables line up the same way.
- **BREAKING** (output format only): scripts that parse the current free-form text lines must be adapted. The text report has never been declared machine-readable; a machine-readable format (`--format json|tsv`) is planned separately.

Unchanged: header, seed warning, the `--verbose` rule for green findings, summary findings, the summary line, color rules and exit codes.

### Out of scope
- Wrapping or truncating long cells to the terminal width. Long rows wrap in the terminal.
- Unicode box-drawing characters.
- Sorting inside a rating group (e.g. by component or algorithm).
- Machine-readable formats (`--format json|tsv|xml|pdf`).

### Platforms
Linux, FreeBSD, OpenBSD and macOS. The table uses only ASCII characters and the same code path on all platforms; there are no platform differences.

## Capabilities

### New Capabilities
- none

### Modified Capabilities
- `cli`: the requirement "Findings in the report" changes from free-form lines to a table grouped by rating with hints as footnotes.

## Impact

- `internal/report/text/text.go` and its golden files under `internal/report/text/testdata/`.
- `docs/DESIGN.md` "CLI & Output" gets one line describing the table layout.
- No change to `checks.Finding`, the rule database, checkers or exit codes.
