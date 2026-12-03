# Design

## Context

See proposal.md. The OpenSSH checker finds programs only at fixed paths (`locate` in `internal/checks/openssh/env.go`) and derives the config directory from the program's prefix. The CLI refuses to run when no selected checker declares the current OS.

## Goals / Non-Goals

**Goals:**
- The same behavior on macOS as on the BSDs, with no macOS-only code paths beyond extra candidate paths.

**Non-Goals:**
- Detecting which `ssh` the user actually runs from `$PATH`.

## Decisions

### D1: Prefixes instead of single candidates
`locate` works with install prefixes in priority order: `usr/` (base system), `usr/local/` (FreeBSD ports, Intel Homebrew), `opt/homebrew/` (Apple silicon Homebrew). `sshd` is `<prefix>sbin/sshd`, `ssh` is `<prefix>bin/ssh`, and the config directory is `etc/ssh` for `usr/` and `<prefix>etc/ssh` otherwise. `ssh` is taken from the same prefix as the chosen `sshd` when it exists there, as before.
- *Alternative:* a per-OS path table. Rejected: the prefixes do not collide between systems, so one ordered list serves all four.

### D2: Base system first
The system OpenSSH keeps priority over Homebrew. It is the one `launchd` starts for "Remote Login", so it is the server that matters. On the developer machine used for this change, the system client is older than Homebrew's (no ML-DSA). The report states which binary was used, through the paths in skipped findings and the reasons.

### D3: Supported systems in messages
`run` collects the union of `OS()` over the selected checkers, sorted, for the error message. The list then cannot drift from what the checkers declare.

## Risks / Trade-offs

- [A user's interactive `ssh` is Homebrew's, the checker reports the system one] → documented; the client findings describe the system client. A later option could select the prefix explicitly.
- [macOS `/etc` is a symlink to `/private/etc`] → `os.DirFS("/")` follows it when opening `etc/ssh/...`; verified by running on macOS.
