# Proposal

## Why

Many admins and developers run OpenSSH on macOS, both the system OpenSSH and Homebrew's newer one. The tool currently refuses to run there. macOS uses the same OpenSSH tools and the same `/etc/ssh` layout as the BSDs, so supporting it costs little.

## What Changes

- Add `darwin` to the supported operating systems: the OpenSSH checker declares it, and the binary is built for `darwin/amd64` and `darwin/arm64`.
- Look for OpenSSH from Homebrew as well: `/opt/homebrew/sbin/sshd`, `/opt/homebrew/bin/ssh` and `/opt/homebrew/etc/ssh` (Apple silicon). Intel Homebrew uses `/usr/local/…`, which the checker already knows from FreeBSD ports. The system OpenSSH keeps priority, as for FreeBSD base vs. ports.
- Build the "no checker supports this OS" message from the checkers' declared systems instead of a fixed list (review finding).
- Update `docs/DESIGN.md` and `openspec/config.yaml` to the new platform list.

### Out of scope
- Other macOS crypto (Keychain, Secure Enclave keys, `launchd` socket activation details).
- Choosing Homebrew's OpenSSH over the system one based on `$PATH`; the checker never searches `$PATH` (design decision of the OpenSSH checker).

### Platforms
- macOS: system OpenSSH in `/usr/sbin/sshd`, `/usr/bin/ssh`, config in `/etc/ssh` (a symlink to `/private/etc/ssh`). `sshd -T` needs root, as on the other systems. The SSH server only runs when "Remote Login" is enabled, but `sshd -T` works either way.
- Linux, FreeBSD, OpenBSD: unchanged.

## Capabilities

### New Capabilities
- None.

### Modified Capabilities
- `checker-framework`: checkers may declare `darwin`.
- `cli`: the unsupported-OS example and message no longer name macOS; the supported systems come from the checkers.

## Impact

- `internal/checks/openssh/env.go` (`locate`, `confDir`), `checker.go` (`OS`), `cmd/pqcchecker/run.go`, tests.
- Cross-builds grow from six to eight targets.
