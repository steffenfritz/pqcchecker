# pqcchecker

[![CI](https://github.com/steffenfritz/pqcchecker/actions/workflows/ci.yml/badge.svg)](https://github.com/steffenfritz/pqcchecker/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/github/license/steffenfritz/pqcchecker)](LICENSE)
[![Go version](https://img.shields.io/github/go-mod/go-version/steffenfritz/pqcchecker)](go.mod)

Check your crypto setups for PQC readiness.

`pqcchecker` inspects the cryptographic configuration of a machine and rates every algorithm it finds for its readiness for post-quantum cryptography (PQC): which key exchanges, ciphers, MACs, signatures and keys are in use, which of them a future quantum computer would break, and what to change. It is a single static binary that runs locally, only reads configuration, and never changes a file.

## Status

Early development, no release yet.

- **Checkers:**
  - OpenSSH (`ssh`): server and client algorithms (key exchange, ciphers, MACs, host key and public key signature algorithms), server host keys, the invoking user's public keys (in `~/.ssh` and named by `IdentityFile`) and `authorized_keys`.
  - Postfix (`postfix`): per endpoint (SMTP server, SMTP client, `master.cf` services with TLS overrides) the TLS security level, protocol versions, cipher suites, TLS groups, server certificates and whether a post-quantum key exchange is offered. Values come from `postconf`; Postfix is never started.
  - OpenSMTPD (`opensmtpd`): per listener (`listen on`) and relay (`action … relay`) the TLS mode (STARTTLS offered or required, implicit TLS, opportunistic or none), protocol versions, cipher suites, the libtls default TLS groups, certificates and whether a post-quantum key exchange is offered. `smtpd.conf` is parsed directly; `smtpd` is never run, because its config test loads the private keys. Endpoints without TLS are red, loopback-only ones info.
- **Platforms:** Linux, FreeBSD, OpenBSD and macOS, each on amd64 and arm64.
- **Output:** a text report on the terminal. On a terminal, long `WHERE` cells wrap after 60 characters and long algorithm names split before `@`; piped output keeps one line per finding for `grep`.
- **Rule database:** version `2026.12.4`. Every rating is derived from the sources listed under [Profiles](#profiles).

Planned: more checkers (Dovecot, TLS libraries, web servers, GnuPG, `known_hosts`, …), machine-readable output (`--format json|tsv`) and signed external rule files (`--rules`). See [docs/DESIGN.md](docs/DESIGN.md) for the full design.

## Install

Requires Go 1.27 or newer.

```sh
go install github.com/steffenfritz/pqcchecker/cmd/pqcchecker@latest
```

Or build from a checkout:

```sh
git clone https://github.com/steffenfritz/pqcchecker.git
cd pqcchecker
CGO_ENABLED=0 go build -o pqcchecker ./cmd/pqcchecker
```

## Usage

```
pqcchecker [--profile nist|bsi|cnsa2] [--only name[,name...]]
           [--verbose] [--no-color] [--version]
```

| Option | Meaning |
|---|---|
| `--profile nist\|bsi\|cnsa2` | guidance the ratings follow (default `nist`) |
| `--only ssh,postfix,opensmtpd` | run only the named checkers |
| `--verbose` | also list green findings |
| `--no-color` | never color the output (also: `NO_COLOR=1`) |
| `--version` | print the tool and rule database version |

Run it as a normal user to check the SSH client and your own keys. The effective server configuration (`sshd -T`) usually needs root:

```sh
pqcchecker                  # SSH client, your keys, server if readable
sudo pqcchecker             # also the effective sshd configuration
pqcchecker --profile bsi    # rate against BSI TR-02102
pqcchecker --only postfix   # only the Postfix TLS configuration
pqcchecker --only opensmtpd # only the OpenSMTPD TLS configuration
```

Without root, the server check is reported as skipped; this does not change the exit code. The Postfix and OpenSMTPD checks need no root; configuration and certificate files that are not readable are reported as skipped.

### Example

Shortened output on a macOS client with the OpenSSH defaults:

```
pqcchecker dev, rules 2026.12.4, profile nist, darwin

ssh
+--------+-----------+-------------------------------+-------------------------------------------+------+
| RATING | COMPONENT | ALGORITHM                     | WHERE                                     | HINT |
+--------+-----------+-------------------------------+-------------------------------------------+------+
| RED    | kex       | curve25519-sha256             | client KexAlgorithms (built-in default)   | [1]  |
| RED    | mac       | umac-64-etm@openssh.com       | client MACs (built-in default)            | [2]  |
| RED    | mac       | hmac-sha1                     | client MACs (built-in default)            | [3]  |
| RED    | key       | ssh-ed25519 256 bit           | /home/user/.ssh/id_ed25519.pub user key   | [4]  |
+--------+-----------+-------------------------------+-------------------------------------------+------+
| YELLOW | kex       | sntrup761x25519-sha512        | client KexAlgorithms (built-in default)   | [5]  |
| YELLOW | cipher    | chacha20-poly1305@openssh.com | client Ciphers (built-in default)         | [6]  |
+--------+-----------+-------------------------------+-------------------------------------------+------+
| GREEN  | kex       |                               | client: post-quantum key exchange offered |      |
+--------+-----------+-------------------------------+-------------------------------------------+------+
[1] NIST: curves smaller than 384 bits are deprecated since 2026-12-30 and disallowed after 2027. Put mlkem768x25519-sha256 first in KexAlgorithms (OpenSSH >= 9.9) and remove this method once all peers support it; ecdh-sha2-nistp384 is the interim fallback.
[2] Prefer hmac-sha2-512-etm@openssh.com.
[3] Remove hmac-sha1 from MACs.
[4] NIST: curves smaller than 384 bits are deprecated since 2026-12-30 and disallowed after 2027. Use ssh-mldsa44-ed25519 where all peers support it, otherwise ecdsa-sha2-nistp384 as an interim step. Keep hardware-backed sk- keys until a post-quantum hardware key is available; do not replace them with a key file.
[5] sntrup761 is a post-quantum hybrid, but neither NIST, BSI nor CNSA 2.0 approves it. Prefer mlkem768x25519-sha256 (OpenSSH >= 9.9).
[6] ChaCha20-Poly1305 is approved by neither NIST, BSI nor CNSA 2.0. Prefer aes256-gcm@openssh.com.

summary: 15 green, 42 yellow, 37 red, 7 info, 1 skipped, 0 not found, 0 failed
```

Findings are grouped by rating, red first, and each hint is printed once below the table. Green findings are listed only with `--verbose`, except summaries.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | all findings green |
| 1 | at least one yellow finding |
| 2 | at least one red finding |
| 3 | invalid options, unusable rule database, or a checker failed |

Skipped checks (e.g. missing root rights) and software that is not installed do not change the exit code.

## Ratings

A rating says whether an algorithm conforms to the guidance of the selected profile, so the same algorithm can be rated differently per profile.

| Rating | Meaning |
|---|---|
| 🟢 green | meets the profile's long-term requirement (e.g. hybrid ML-KEM key exchange, AES-256) |
| 🟡 yellow | accepted today, but not quantum-resistant or not the profile's long-term choice |
| 🔴 red | weak or deprecated, or below the profile's classical minimum (key size, curve) |
| ⚪ info | not rated or not determinable |

### Profiles

| Profile | Based on |
|---|---|
| `nist` (default) | NIST Cryptographic Algorithm Transitions (as of 2026-12-30), NIST IR 8547 (final, October 2026), NIST SP 800-131A Rev. 2 |
| `bsi` | BSI TR-02102-1 and TR-02102-4 (version 2026-01) |
| `cnsa2` | NSA CNSA 2.0 advisory (2022) and CNSA 2.0 FAQ (Ver. 2.2, October 2026) |

Examples: AES-128 is green under `nist` and `bsi`, but yellow under `cnsa2`, which requires AES-256. RSA-2048 keys are yellow under `nist`, but red under `bsi` (minimum 3000 bits) and `cnsa2` (minimum 3072 bits). X25519, P-256 and Ed25519 are red under `nist` and `cnsa2`, but yellow under `bsi`: NIST deprecated curves smaller than 384 bits on 2026-12-30 and disallows them after 2027.

## What it does not do

- It never modifies inspected files and never opens a network connection.
- It never outputs private keys, passphrases or other secrets; it reports key type, size and path only.
- It does not use an LLM at runtime. All ratings come from the embedded rule database (`internal/rules/rules.json`).

## Development

```sh
go vet ./...
go test ./...
golangci-lint run ./...
```

CI runs these on every push and pull request, plus a build for all eight target platforms; lint findings appear as annotations on the changed lines of a pull request. The design and rating model are in [docs/DESIGN.md](docs/DESIGN.md).

## License

[MIT](LICENSE)
