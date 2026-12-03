# Tasks

## 1. Shared report logic

- [x] 1.1 Add `internal/report` with `ExitCode` (D3) and the summary counts. Verify with a table-driven test for red, yellow, green-only, skipped-only, error, and empty input.

## 2. Text report

- [x] 2.1 Add `internal/report/text.Write` with header, seed warning, grouping by checker, the line layout from D5, `Verbose` and `Color` (D4). Verify with golden-file tests under `internal/report/text/testdata/` for default, verbose, color on, and a seed warning, and a test that output with `Color` off contains no escape sequences.

## 3. Command

- [x] 3.1 Add `cmd/pqcchecker` with `run` (D2): options `--profile`, `--only`, `--no-color`, `--verbose`, `--version`, a usage text that lists the exit codes, loading the embedded rules, registering the OpenSSH checker, and returning the exit code. Verify with table-driven tests that call `run` with fake checkers: default profile, `cnsa2`, invalid profile (exit 3, no checker run), `--only` with an unknown name (exit 3), `--version`, `NO_COLOR`, and exit codes 0/1/2/3.
- [x] 3.2 Update `docs/DESIGN.md` "CLI & Output" to the implemented options and mark `--format`, `--output`, `--rules` and `--probe-localhost` as planned. Verify that the documented options match `pqcchecker -h`.

## 4. Integration checks

- [x] 4.1 Run `gofmt -l .`, `go vet ./...`, `go test ./...` and the six cross-builds. Verify that all pass.
- [x] 4.2 Build the binary and run `pqcchecker --only ssh` and `pqcchecker --verbose` on the development machine, without root. Verify that the report shows the client algorithms, the user keys and a skipped server check, and that the exit code matches the worst rating.
- [x] 4.3 Run `openspec validate add-cli-text-report --strict`. Verify that it passes.

## 5. Always show summaries

- [x] 5.1 Add `Summary` to `checks.Finding`, set it on the OpenSSH key exchange summaries, and list summary findings in the text report also when green and not verbose. Verify with an assertion in the OpenSSH summary test, an updated golden file that contains a green summary in default mode, and a `run` test.

## Workflow follow-up

- Archive after review, after `add-openssh-checker` is archived.
