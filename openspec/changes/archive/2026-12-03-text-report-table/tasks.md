# Tasks

## 1. Table rendering

- [x] 1.1 In `internal/report/text/text.go`, build each checker's rows as cells (`RATING`, `COMPONENT`, `ALGORITHM`, `WHERE`, `HINT`) per design D2, replacing `describe`; verify with `go build ./...`
- [x] 1.2 Sort rows stably by rating rank (D3) and print the ASCII table with separators above/below the header, between rank groups and at the end (D4), coloring only the padded `RATING` cell (D1); keep the name-only output for a checker without listed rows (D6); verify with `go vet ./...`
- [x] 1.3 Replace the per-line hint with numbered footnotes per checker (D5); verify the `[n]` references and footnotes in the regenerated golden files

## 2. Tests

- [x] 2.1 Extend the `sample` fixture in `internal/report/text/text_test.go` so findings arrive out of rating order (yellow, red, yellow), two findings share a hint, a second checker has its own hint, and there are skipped (missing permission) and not-found rows; regenerate golden files with `go test ./internal/report/text -update` and check them by eye against every scenario in `specs/cli/spec.md`
- [x] 2.2 Add table-driven assertions in `text_test.go`: every line of a table has the same length; the color output with escape sequences stripped equals the uncolored output; each footnote text occurs once; verify with `go test ./...`

## 3. Docs and integration

- [x] 3.1 Add one line to `docs/DESIGN.md` "CLI & Output" describing the table (ASCII, grouped red → yellow → green → info → skipped → not found → error, hints as footnotes); verify the section matches the spec
- [x] 3.2 Run the binary on this machine (`go run ./cmd/pqcchecker`, with and without `--no-color`) and check the table by eye
- [x] 3.3 Cross-compile check: `GOOS={linux,freebsd,openbsd,darwin} GOARCH={amd64,arm64} CGO_ENABLED=0 go build ./...` succeeds for all eight combinations
- [x] 3.4 Run `/ponytail-review` on the diff and fix its findings

## Workflow follow-up

- Archive the change after review findings are fixed; check whether `docs/DESIGN.md` needs further updates.
- Commit GPG-signed on branch `text-report-table` and open a PR against `main`.
