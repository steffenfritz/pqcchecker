# Proposal

## Why

The `WHERE` column holds path, line and reason in one cell. Long values such as `/etc/ssl/mail.fullchain.pem#1 OpenSMTPD listen on 192.0.2.1 port 25 (STARTTLS offered)` or the `sshd -T` error make that column, and with it every line of the table, wider than a normal terminal. The terminal then wraps each line, and the table is hard to read.

## What Changes

- When standard output is a terminal, the text report wraps the `WHERE` cell after 60 characters, at spaces. A single word longer than that, such as a long path, is cut at 60 characters.
- On a terminal, an `ALGORITHM` cell longer than 32 characters is split before its last `@` (`sk-ecdsa-sha2-nistp256-cert-v01` / `@openssh.com`), never inside a name part.
- The continuation lines belong to the same row: the other cells stay empty, no separator line is drawn between them, and every table line keeps the same width.
- Piped or redirected output is not wrapped, so `grep` and scripts keep seeing one line per finding with whole names.

### Out of scope
- Adapting the width to the terminal size.
- Breaking `ALGORITHM` anywhere but before `@`: names are searched for and copied into configurations, and a cut at `-` would be ambiguous.
- Machine-readable formats (planned `--format json|tsv`), which never wrap.

### Platforms
- Linux, FreeBSD, OpenBSD, macOS alike.

## Capabilities

### New Capabilities
- None.

### Modified Capabilities
- `cli`: wrapped `WHERE` cells in the findings table.

## Impact

- `internal/report/text/text.go`: `Options.Wrap`, wrapping in `writeTable`; golden files updated.
- `cmd/pqcchecker/run.go`: `Wrap` set when standard output is a terminal.
- README: note on wrapping.
- No new dependencies.
