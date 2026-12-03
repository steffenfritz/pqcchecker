# Design

## Context

Builds on `checks.Registry`, `checks.Finding` and `rules.Embedded`/`rules.ParseProfile` (archived change `add-project-scaffold`) and on the OpenSSH checker from `add-openssh-checker`. See proposal.md for scope and `specs/cli` for behavior.

## Goals / Non-Goals

**Goals:**
- A `main` that is a thin shell: parse options, load rules, run checkers, print, exit. All logic that needs tests lives in testable functions.
- A report layout that later formats (JSON, TSV, XML, PDF) can reuse the same data for.

**Non-Goals:**
- Output formats other than text, and an `--output` file option.
- Localization of the report.

## Decisions

### D1: Option parsing with `flag`
The standard library `flag` package, with long option names (`-profile` and `--profile` both work in `flag`). No subcommands.
- *Alternative:* a CLI library (cobra, urfave/cli). Rejected: one command with five options does not justify a dependency.

### D2: Structure
- `cmd/pqcchecker/main.go`: only `func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, env)) }`.
- `cmd/pqcchecker/run.go`: `run(args, stdout, stderr, deps) int`, which tests call directly. `deps` holds the registry and the terminal check, so tests can inject fake checkers and force color on or off.
- `internal/report/text`: `Write(w io.Writer, r Report, opts Options) error`. `Report` holds the header data and the findings. `Options` holds `Color` and `Verbose`.
- `internal/report`: `ExitCode([]checks.Finding) int` and the summary counts. These are shared by all future formats, so they live outside `text`.

### D3: Exit code rules
`ExitCode` returns 3 if any finding has outcome `error`. Otherwise it takes the worst rating among `ok` findings: red → 2, yellow → 1, else 0. `run` returns 3 directly for option and rule-loading errors. Skipped findings deliberately do not raise the code (spec "Exit codes"), because a non-root run would otherwise always fail. The report makes skipped checks visible instead.

### D4: Terminal detection without dependencies
Color is on when `os.Stdout.Stat()` reports `os.ModeCharDevice`, `NO_COLOR` is empty, and `--no-color` is not set. Escape codes are basic ANSI (green 32, yellow 33, red 31, dim for info). This works the same on Linux, FreeBSD and OpenBSD.
- *Alternative:* `golang.org/x/term`. Rejected for a single check that `ModeCharDevice` already covers.

### D5: Layout
```
pqcchecker 0.1.0, rules 0.0.0-seed, profile nist, linux
WARNING: rule database is an unverified seed; ratings may be wrong.

ssh
  YELLOW  kex        server: no post-quantum key exchange offered
                     hint: Add mlkem768x25519-sha256 at the front of KexAlgorithms (OpenSSH >= 9.9).
  RED     key        ssh-rsa 1024 bit  /home/u/.ssh/authorized_keys:3
                     hint: Use at least 3072-bit keys now and plan the migration to ML-DSA.
  SKIPPED            sshd -T: permission denied (run as root for the effective server configuration)

summary: 3 green, 5 yellow, 1 red, 0 info, 2 skipped, 0 not found, 0 failed
```
The rating word is always printed, so the report is readable without color. Paths are printed as found. Hints go on their own line. A run of findings with the same hint shows it once: a typical server lists a dozen classical signature algorithms with the same migration hint. Separators are plain ASCII, so the report stays readable on consoles without UTF-8.

### D6: Version
The tool version is a package variable `version = "dev"`, set at release build time with `-ldflags "-X main.version=…"`. The rules version comes from the loaded database.

## Risks / Trade-offs

- [Green findings hidden by default] → the summary still counts them, and `--verbose` shows them. Without this, a typical SSH server produces dozens of lines, and the yellow and red ones get lost.
- [Exit code 0 with skipped checks] → the trade-off is documented in the spec. The report header and summary show skipped checks prominently.
- [`flag` prints its own usage format] → acceptable. A custom `Usage` function lists the options and exit codes.

## Migration Plan

None.
