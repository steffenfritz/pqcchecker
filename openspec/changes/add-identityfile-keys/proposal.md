# Proposal

## Why

The OpenSSH checker rates the public keys directly in `~/.ssh`. Users often keep keys elsewhere and name them with `IdentityFile` in a `Host` block, e.g. a deploy key in `~/keys/` or a password-manager stub such as `IdentityFile ~/.config/1Password/github.pub`. Those keys are missed today, although they are the ones the user authenticates with. Seth Larson's guide "How to find and upgrade SSH and PGP keys using P-256, ED25519, and Curve25519" (2026-12-04) shows how easily such keys are overlooked. Reading `IdentityFile` covers them without contacting an SSH agent.

## What Changes

- The OpenSSH checker collects every `IdentityFile` value from the client configuration (`~/.ssh/config`, the system `ssh_config` and their `Include` files), in all `Host` and `Match` blocks, and rates the matching public key (`<path>.pub`, or the path itself if it ends in `.pub`) like the other user keys.
- Keys directly in `~/.ssh` stay with the existing user-key scan and are not reported twice.
- Private key files are still never opened.

### Out of scope
- SSH agents (`ssh-add -L`): dropped after review (side effects on macOS and with password managers, mostly duplicate findings).
- `IdentityFile` values with tokens other than a leading `~` or `%d` (e.g. `%h`, `%r`, `${VAR}`), and relative paths.
- `CertificateFile`, `IdentityAgent`, PKCS#11 providers.
- Other users' configuration, also when running as root.

### Platforms
- Linux, FreeBSD, OpenBSD, macOS alike. The system `ssh_config` comes from the install prefix of `ssh`, as for the client algorithms.

## Capabilities

### New Capabilities
- None.

### Modified Capabilities
- `openssh-checker`: new requirement "IdentityFile keys".

## Impact

- `internal/checks/openssh`: the config scanner also returns `IdentityFile` values from all blocks; the client step reports their public keys. Tests and fixtures.
- README: user keys from `IdentityFile`.
- No new programs, options or dependencies; no rule changes.
