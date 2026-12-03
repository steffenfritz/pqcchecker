# Design

## Context

`internal/report/text.Write` groups findings by checker (in order of first appearance), skips green non-summary findings without `--verbose`, and prints one line per finding: a 9-character padded label (optionally colored), the component padded to 9 characters, and `describe(f)`, which joins algorithm, key size, `path:line` and reason with two spaces. A hint is printed on its own line when it differs from the previous finding's hint. Golden files under `internal/report/text/testdata/` pin the output for the cases default, verbose, color and seed.

This change only touches the rendering of the per-checker block. Header, seed warning, filter rules, summary line and exit codes stay as they are (see `specs/cli/spec.md`).

## Goals / Non-Goals

**Goals:**
- A table per checker that lines up for any cell length, with and without color.
- Rows grouped by rating with a stable order inside each group.
- Each hint text printed once per checker.

**Non-Goals:**
- Fitting the table to the terminal width (no wrapping, truncation or terminal size detection).
- A reusable table package for other formats. The future TSV format has different needs (no padding, no footnotes).
- Changing `report.Count`, `report.ExitCode` or `checks.Finding`.

No rating decisions are made or changed by this design; the rule database is not involved.

## Decisions

### D1: Render with the standard library, by hand
Rows are first collected as `[]string` cells, column widths are the maximum `len` of the plain (uncolored) cell texts, and each line is written with `fmt` padding. Color is applied after padding to the `RATING` cell only (`color + padded + reset`), exactly as the current code already does for the label, so escape sequences never enter the width calculation.

Alternative: `text/tabwriter`. Rejected: it counts escape sequences as width (or needs `tabwriter.StripEscape` with `\xff` markers around every colored cell), and it cannot draw `+---+` separator lines that match the computed widths. The hand-written version is about the same size and has no such pitfalls.

Width uses `len` (bytes). All current cell content is ASCII (algorithm names, paths, OpenSSH reasons). shortcut: non-ASCII paths would misalign columns; switch to `utf8.RuneCountInString` if such paths show up in real reports.

### D2: Column contents
- `RATING`: the existing `label(f)` (`RED`, `YELLOW`, `GREEN`, `INFO`, `SKIPPED`, `NOT FOUND`, `ERROR`).
- `COMPONENT`: `f.Component`, empty for status rows without one.
- `ALGORITHM`: `f.Algorithm`, followed by `<n> bit` when `KeySize > 0`.
- `WHERE`: `path[:line]` and `Reason`, joined with one space. Path and reason go together because for most findings the reason names the location ("client KexAlgorithms (built-in default)", "user authorized key").
- `HINT`: `[n]` or empty.

`describe` is split accordingly; nothing else uses it.

### D3: Grouping order
A fixed rank per label: RED 0, YELLOW 1, GREEN 2, INFO 3, SKIPPED 4, NOT FOUND 5, ERROR 6. Rows are ordered with `slices.SortStableFunc` by rank, which keeps the checker's order inside a group (required by the spec). Ranking by label rather than by rating handles outcome and rating in one place, because `label` already resolves non-`ok` outcomes first.

Error is ranked last together with the other status rows, as chosen by the user ("red first, then the rest; skipped/not found/error at the end"). Errors also set exit code 3, so they are not lost.

### D4: Separators
A separator line `+-…-+-…-+` is printed above the header, below the header, between two rows whose rank differs, and after the last row. All lines are built from the same widths, so every line of a table has the same length.

### D5: Hint footnotes
While building rows, a per-checker `map[string]int` assigns the next number to an unseen hint text. Because numbering happens after sorting, numbers follow the order of first appearance in the printed table (red hints get the low numbers). Footnotes are printed below the closing separator as `[n] <hint>`, in number order. The old "same as previous hint" suppression is removed; the map replaces it.

### D6: Empty checker table
If all findings of a checker are filtered out (green without `--verbose`), the checker currently prints only its name. The table version does the same: the name and no table, so no empty header-only table appears. This keeps the current behavior and needs no spec change.

## Risks / Trade-offs

- [Wide rows wrap in narrow terminals, e.g. long `sshd -T` error reasons] → Accepted for now (out of scope in the proposal). Hints, the longest texts, are moved out of the rows, which keeps most rows well below 160 columns.
- [Scripts parsing the old lines break] → The text report was never declared stable; called out as BREAKING in the proposal. Machine-readable formats are planned separately.
- [Non-ASCII in cells misaligns columns] → `shortcut:` comment per D1; current inputs are ASCII.

## Migration Plan

None. The golden files are regenerated with `go test ./internal/report/text -update` and reviewed by eye. Rollback is reverting the commit.
