# Proposal

## Why

The `WHERE` column holds path, line and reason in one cell. Long values such as `/etc/ssl/mail.fullchain.pem#1 OpenSMTPD listen on 192.0.2.1 port 25 (STARTTLS offered)` or the `sshd -T` error make that column, and with it every line of the table, wider than a normal terminal. The terminal then wraps each line, and the table is hard to read.

## What Changes

- The text report wraps the `WHERE` cell after 60 characters, at spaces. A single word longer than that, such as a long path, is cut at 60 characters.
- The continuation lines belong to the same row: the other cells stay empty, no separator line is drawn between them, and every table line keeps the same width.

### Out of scope
- Adapting the width to the terminal size.
- Wrapping other columns. `ALGORITHM` holds names without spaces that users search for and copy.
- Machine-readable formats (planned `--format json|tsv`), which never wrap.

### Platforms
- Linux, FreeBSD, OpenBSD, macOS alike.

## Capabilities

### New Capabilities
- None.

### Modified Capabilities
- `cli`: wrapped `WHERE` cells in the findings table.

## Impact

- `internal/report/text/text.go`: wrapping in `writeTable`; golden files updated.
- No new dependencies.
