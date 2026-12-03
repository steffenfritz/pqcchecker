# Design

## Context

This builds on the archived change `add-project-scaffold`: the `checks.Checker` interface, `checks.Finding`, and `rules.DB.Lookup` with role-based contexts (`openspec/specs/checker-framework`, `openspec/specs/rule-database`). See proposal.md for scope and `specs/openssh-checker` for the required behavior.

Observed on the development machine (OpenSSH 10.6p2): `ssh -Q kex|cipher|mac|key|sig` prints one name per line. `ssh -G <host>` and `sshd -T` print `keyword value` lines with lowercase keywords and comma-separated lists. `ssh -Q` already lists newer names than the existing rule seed: `mlkem768nistp256-sha256` (hybrid ML-KEM + P-256 key exchange), `ssh-mldsa44-ed25519` (hybrid ML-DSA-44 + Ed25519 signature key) and `webauthn-sk-ecdsa-sha2-nistp256@openssh.com`. `ssh-dss` is no longer listed.

## Goals / Non-Goals

**Goals:**
- Accurate effective algorithm lists, where possible from OpenSSH itself rather than from a re-implementation of its config logic.
- Honest output without root: say what is known and what is not.
- Fully testable without OpenSSH installed and without touching the real `/etc`.

**Non-Goals:**
- Re-implementing `Match` evaluation or OpenSSH's compiled-in defaults.
- A general SSH config parser for other tools.

## Decisions

### D1: Effective configuration from OpenSSH tools
- Server: `sshd -T`. It applies `Include`, defaults and distribution patches exactly as `sshd` does, but it usually needs root because it loads the host keys.
- Client: `ssh -G pqcchecker.invalid`. The reserved `.invalid` host name matches no real `Host` block except wildcards, so the output shows the defaults plus global settings. It needs no root.
- Supported: `ssh -Q <Keyword>` (e.g. `ssh -Q HostKeyAlgorithms`), which newer OpenSSH accepts and which includes certificate variants that `ssh -Q sig` omits. On older OpenSSH it falls back to `ssh -Q kex|cipher|mac|key|sig`. The results are used for both client and server findings, since `sshd` and `ssh` normally come from the same build.
- An algorithm in an effective list is supported by definition, because `sshd` and `ssh` reject unknown names. `ssh -Q` is therefore only consulted when the effective state is unknown (fallback). On older OpenSSH, signature keywords use the union of `-Q key` and `-Q sig`, since `-Q key` lacks `rsa-sha2-*` (found in review).
- `ssh -V` is allowed by the spec but not used yet.
- *Alternative:* parse all config files and take defaults from `rules.json` per version. Rejected: it duplicates OpenSSH's logic, needs a version comparator, and is wrong for distribution patches (see the user decision recorded in the proposal discussion).

### D2: Testable seams
The checker gets its environment through a struct:
```go
type Env struct {
    FS   fs.FS                    // rooted at "/" in production (os.DirFS("/"))
    Run  func(ctx context.Context, path string, args ...string) ([]byte, error)
    Home string                   // invoking user's home, without leading "/"
    GOOS string
}
```
Tests use directory trees under `testdata/` (via `os.DirFS`) and a fake `Run` that returns recorded output. Production `Run` uses `exec.CommandContext` with an absolute path, no shell, `LC_ALL=C`, an otherwise empty environment except `HOME` and `PATH=/usr/bin:/bin`, and a 5-second timeout. Stdout and stderr are captured separately; stderr is only used for `-V`.
- `os.DirFS` returns `fs.ErrPermission` and `fs.ErrNotExist` as usual, so the `skipped`/`not_found` mapping is tested with real files.

### D3: Program and path locations
Candidates are checked in order, and the first existing one is used:
- `sshd`: `usr/sbin/sshd`, then `usr/local/sbin/sshd` (FreeBSD ports).
- `ssh`: `usr/bin/ssh`, then `usr/local/bin/ssh`.
- Config directory: the directory belonging to the chosen binary (`etc/ssh` for base, `usr/local/etc/ssh` for ports).

The finding reason names the binary used, so a FreeBSD system with both base and ports OpenSSH is not ambiguous. No `PATH` lookup: a writable directory in `PATH` must not be able to substitute a program.

### D4: Mapping keywords to contexts
| Keyword (`-T`/`-G` output) | Context |
|---|---|
| `kexalgorithms` | `ssh-kex` |
| `ciphers` | `ssh-cipher` |
| `macs` | `ssh-mac` |
| `hostkeyalgorithms`, `pubkeyacceptedalgorithms`, `casignaturealgorithms` | `ssh-sig` |
| key type in `.pub` / `authorized_keys` | `ssh-key` |

The `ssh -Q` query per context is `kex`, `cipher`, `mac`, `sig` and `key`.

### D5: Configured-state scan
A small scanner reads the global section of `sshd_config` or `ssh_config` (for the client also `~/.ssh/config`):
- `#` comments and blank lines are skipped. Keywords are case-insensitive. `keyword value` and `keyword=value` are both accepted.
- `Include` expands globs relative to the config directory (server) or `~/.ssh` (user client config), recursively up to depth 16, in the order OpenSSH uses (lexical within a glob).
- Scanning stops at the first `Match` (server) or at the first `Host`/`Match` whose pattern is not `*` (client). Conditional settings are out of scope.
- The first occurrence of a keyword wins, as in OpenSSH. The scanner records the value, the file and the line.

In the fallback (no `sshd -T`), a value starting with `+`, `-` or `^` modifies the unknown default. `+`/`^` names are reported as configured. `-` names are not offered and are not reported. An `info` finding says that the rest comes from the default.

### D6: Key parsing with the standard library
A public key line is `[options] type base64 [comment]`. For `authorized_keys`, options can contain quoted strings with spaces, so the line is tokenized respecting double quotes, and the first token that is followed by a valid base64 blob whose embedded type string equals the token is taken as the key. The key type is taken from inside the blob, never trusted from the text alone.
- `ssh-rsa`: blob = string type, mpint e, mpint n. The key size is `n.BitLen()` (`math/big`).
- `ecdsa-sha2-nistpNNN`, `sk-ecdsa-…`: the key size comes from the curve (256/384/521).
- `ssh-ed25519`, `sk-ssh-ed25519@openssh.com`: 256.
- `ssh-mldsa44-ed25519` and unknown types: the key size is 0 (not used by their rules).
- Certificates (`*-cert-v01@openssh.com`) in `.pub` files are rated by their type name.

Comments and options are discarded during parsing and never reach a `Finding` (spec "No private key material").

### D7: Summary rating
The summary per side is the best rating among the offered `ssh-kex` findings, using the order green > yellow > red > info. If there is no effective list (fallback without an explicit `KexAlgorithms`), it is `info`. The hint for a non-green summary comes from the rule hint `ssh-kex-add-pq`. It is a hint entry in `rules.json`, so the text is maintained with the rules rather than in code.

### D8: Rule data for OpenSSH
Entries are added for every name listed by `ssh -Q` on OpenSSH 10.6, plus the legacy names still found on older systems (`ssh-dss`, `diffie-hellman-group-exchange-sha1`). The ratings follow the rating principles in `docs/DESIGN.md`. Sources are cited per entry and marked unverified:

| Names | nist | bsi | cnsa2 | Basis |
|---|---|---|---|---|
| `mlkem768x25519-sha256`, `mlkem768nistp256-sha256` | green | green | yellow | FIPS 203; CNSA 2.0 requires ML-KEM-1024 |
| `sntrup761x25519-sha512`(`@openssh.com`) | green | green | yellow | hybrid PQ; user decision: rate effect, not standard status |
| `curve25519-*`, `ecdh-sha2-nistp*`, `diffie-hellman-group14/16/18-*`, `-group-exchange-sha256` | yellow | yellow | yellow | classical, quantum-vulnerable (IR 8547) |
| `diffie-hellman-group1-sha1`, `-group14-sha1`, `-group-exchange-sha1` | red | red | red | SHA-1 / 1024-bit (SP 800-131A) |
| `aes256-gcm@openssh.com`, `aes256-ctr` | green | green | green | AES-256 |
| `chacha20-poly1305@openssh.com` | green | green | yellow | 256-bit key; CNSA 2.0 requires AES-256 |
| `aes128-*`, `aes192-ctr` | yellow | yellow | yellow | below 256 bits |
| `*-cbc`, `3des-cbc` | red | red | red | CBC in SSH is deprecated, 3DES disallowed |
| `hmac-sha2-512`(`-etm`) | green | green | green | SHA-512 |
| `hmac-sha2-256`(`-etm`), `umac-128`(`-etm`) | yellow | yellow | yellow | below SHA-384 strength |
| `hmac-sha1*`, `hmac-md5*`, `umac-64*` | red | red | red | SHA-1/MD5, 64-bit tag |
| `ssh-mldsa44-ed25519`(`-cert`) | green | yellow | yellow | FIPS 204 ML-DSA-44; BSI and CNSA 2.0 ask for higher ML-DSA levels (to verify) |
| `ssh-ed25519`, `ecdsa-*`, `sk-*`, `webauthn-*`, `rsa-sha2-*` (+ certs) as signature | yellow | yellow | yellow | classical |
| `ssh-rsa`, `ssh-dss` as signature (+ certs) | red | red | red | SHA-1 signature |
| key `ssh-rsa` | by size: < 2048 red, otherwise yellow | | | SP 800-131A |
| key `ssh-ed25519`, `ecdsa-*`, `sk-*` | yellow | yellow | yellow | classical |
| key `ssh-mldsa44-ed25519` | green | yellow | yellow | as signature |
| key `ssh-dss` | red | red | red | DSA disallowed |

The `bsi` rating of ML-DSA-44 is the least certain entry. It is set conservatively and listed for verification.

The seed entry `rsa-sha2-sig` changes to a single `yellow`. Rating the signature algorithm by key size would make every `rsa-sha2-512` in `PubkeyAcceptedAlgorithms` an `info` finding (the client key size is unknown there). The key size is already rated on the key findings (`ssh-key`).

### D9: Reading files
Every file (configs, includes, public keys, `authorized_keys`) is read through one helper that requires a regular file of at most 1 MiB, checked before opening. Opening a FIFO blocks and reading `/dev/zero` never ends, so a misconfigured or tampered system would otherwise hang the run (found in review; `docs/DESIGN.md` Security Rules). Anything else is reported as `skipped` with the reason.

## Risks / Trade-offs

- [`ssh -G` evaluates `Match` blocks, including `Match exec`, from the invoking user's own config] → it runs with the invoking user's rights and only that user's config, so there is no privilege change. This is documented in the checker's package comment. A future `--no-exec`-style option can skip the client check.
- [`ssh -Q` of the client binary is used for the server] → on FreeBSD with base `ssh` and ports `sshd` this can be wrong. Mitigation: use `ssh` from the same location as the chosen `sshd` when it exists.
- [The fallback misses settings inside `Match` blocks] → the finding reasons say that only the global section was read.
- [New OpenSSH names appear before the rules know them] → reported as `info`, never dropped. `rulegen` will pick them up later.
- [The rule ratings are hand-derived] → marked unverified, and `rules_version` stays a seed version until the maintenance pipeline exists.

## Migration Plan

None. This only adds a package and rule data.

## Open Questions

- Whether to add `known_hosts` (remote host key types) in a later change. It does not affect this change.
