# Proposal

## Why

SSH is on almost every Linux and BSD server and is a prime target for "harvest now, decrypt later": recorded SSH sessions can be decrypted once a quantum computer breaks the classical key exchange. OpenSSH already ships hybrid post-quantum key exchange (`mlkem768x25519-sha256`, `sntrup761x25519-sha512`) and, in recent versions, a hybrid post-quantum signature key type (`ssh-mldsa44-ed25519`). Admins need to know whether their servers and clients actually offer these. This is the first real checker and makes the tool useful for the first time, together with the CLI change that follows (`add-cli-text-report`).

## What Changes

- Add an OpenSSH checker (`internal/checks/openssh`) that reports, for the local system:
  - the **server's** effective key exchange, cipher, MAC, host key and public key algorithms, taken from `sshd -T`,
  - the **client's** effective algorithms, taken from `ssh -G`,
  - which algorithms the installed OpenSSH **supports**, taken from `ssh -Q`,
  - whether each algorithm list is **explicitly configured** or a built-in default, from a scan of `sshd_config`/`ssh_config` and their `Include`s,
  - one **summary per side** (server, client): is a post-quantum key exchange offered,
  - the **host keys** (`ssh_host_*_key.pub`) with type and size,
  - the **invoking user's keys** (`~/.ssh/*.pub`) and `~/.ssh/authorized_keys`, with type and size.
- When `sshd -T` cannot run (usually without root), fall back to the explicit directives in `sshd_config` and say that built-in defaults could not be determined.
- Add OpenSSH rule entries to `internal/rules/rules.json`: all key exchange, cipher, MAC, signature and key type names that current OpenSSH (10.6) lists in `ssh -Q`, rated by the rating principles in `docs/DESIGN.md`, with sources and hints. The entries stay marked as unverified until the rule maintenance pipeline confirms them.
- Change the seed entry `rsa-sha2-sig` to a single `yellow` rating: in the `ssh-sig` context, the signature algorithm is rated and the key size is rated separately on the key itself.

### Out of scope
- The CLI and report output (change `add-cli-text-report`).
- Keys and `authorized_keys` of users other than the invoking user, even when running as root.
- `known_hosts`, SSH certificates' CA keys, `RequiredRSASize`, and the Terrapin/strict-kex question.
- Live probing of the SSH port.
- Evaluating `Match` blocks in the fallback scan.
- Other SSH implementations (Dropbear, libssh servers).

### Platforms
- Linux, FreeBSD and OpenBSD all use `/etc/ssh` and `/usr/sbin/sshd`, `/usr/bin/ssh` for the base system.
- FreeBSD can also have OpenSSH from ports under `/usr/local/etc/ssh`, `/usr/local/sbin/sshd`, `/usr/local/bin/ssh`. The checker looks at both and reports which one it used.
- OpenBSD ships the newest OpenSSH, Linux distributions often older versions. Version differences only show up in the data (unknown names are reported as `info`), not in the code.

## Capabilities

### New Capabilities
- `openssh-checker`: what the OpenSSH checker inspects, which findings it produces, how it falls back without root, and how it handles missing files, permissions and command failures.

### Modified Capabilities
- None. The rule database format and the checker contract are unchanged; only rule data is added.

## Impact

- New package `internal/checks/openssh` with tests and fixtures under `internal/checks/openssh/testdata/`.
- `internal/rules/rules.json`: about 60 new names in the contexts `ssh-kex`, `ssh-cipher`, `ssh-mac`, `ssh-sig`, `ssh-key`.
- The checker runs the system programs `sshd`, `ssh` (read-only modes `-T`, `-G`, `-Q`, `-V`). No third-party dependencies.
