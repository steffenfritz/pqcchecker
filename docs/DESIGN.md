# pqcchecker – Design

A command-line tool that inspects the **local** cryptographic configuration of Linux, FreeBSD, OpenBSD and macOS systems and reports how ready it is for post-quantum cryptography (PQC). For each finding it gives a rating and a concrete hint for improving it.

This document describes the overall design. Individual features are specified and changed through OpenSpec (`openspec/specs/`, `openspec/changes/`). If a spec and this document disagree, the spec in `openspec/specs/` wins, and this document should be updated.

## Purpose & Non-Goals

**Goals**
- Find the algorithms, key types and key sizes used by local services, keys and libraries.
- Rate each finding against current PQC guidance (see References).
- Give actionable remediation hints, such as which config line to change and the minimum version needed.
- Produce human-readable and machine-readable reports.

**Non-Goals**
- No modification of any configuration. The tool is strictly **read-only**.
- No scanning of remote hosts. Optional live probing is limited to `localhost`.
- No network access by default.
- No LLM or other online service at runtime (see Rule Maintenance).

## Decisions

| Topic | Decision |
|---|---|
| Language | Go 1.27 or newer, a single statically linked binary (`CGO_ENABLED=0`) |
| Targets | linux, freebsd, openbsd, darwin (macOS) × amd64, arm64 |
| Dependencies | Prefer the standard library. Add third-party modules only when necessary (e.g. PDF) and only pure Go. |
| Privileges | Runs without root. Checks that cannot read a file because of missing permissions are reported as `skipped (permission denied)`, never silently dropped. |
| Rule format | JSON (standard library only, validated by a JSON Schema) |
| Rules / updates | The rule database is embedded in the binary (`embed`). An external rule file can be loaded with `--rules <file>`, and its detached signature must be verified. No automatic online updates. |
| Rule maintenance | Ratings are **not curated by hand**. They are derived from rating principles and generated from machine-readable sources. Changes in official guidance are proposed by a scheduled LLM job as a pull request (see Rule Maintenance). |

## Rating Model

Every finding gets one of these ratings. A rating says whether the algorithm conforms to the sources of the selected profile (see Profiles), so the same algorithm can have different ratings per profile:

| Rating | Meaning | Examples (`nist` / differences in `bsi`, `cnsa2`) |
|---|---|---|
| 🟢 green | Meets the profile's long-term requirement: approved post-quantum or hybrid with an approved post-quantum part, or a symmetric/hash algorithm the profile approves | `mlkem768x25519-sha256`, TLS `X25519MLKEM768`, ML-DSA, AES-128/256, HMAC-SHA-256/512 (cnsa2: only ML-KEM-1024, ML-DSA-87, AES-256, SHA-384/512) |
| 🟡 yellow | Accepted by the profile today, but quantum-vulnerable or not the profile's long-term choice; also post-quantum methods the profile does not approve | ECDH and ECDSA on P-384/P-521, RSA ≥ 3072, `chacha20-poly1305`, `umac-128`, `sntrup761x25519-sha512`, ML-DSA-44 under bsi/cnsa2; bsi: also X25519, P-256, Ed25519 |
| 🔴 red | Weak or deprecated, or below the profile's classical minimum | RSA < 2048, DH < 2048, DSA, SHA-1 (incl. HMAC-SHA-1), MD5, 3DES, SSH CBC ciphers, 64-bit MACs; nist: curves smaller than 384 bits (X25519, P-256, Ed25519), X448, TLS 1.2 RSA key transport; bsi: RSA/DH < 3000, TLS 1.2 RSA key transport; cnsa2: RSA/DH < 3072 and curves smaller than P-384 |
| ⚪ info | Not rated or not determinable | unknown algorithm, unparsable config |

The quotes behind every rating are recorded in the OpenSpec changes `verify-rule-database`, `add-tls-foundation` and `adopt-nist-transitions-2026-12` (design.md, audit log).

### Rating principles
Ratings are derived from these principles, not maintained per algorithm:
1. Contains ML-KEM, ML-DSA or SLH-DSA (also as part of a hybrid) at a level the profile approves → green.
2. Classical asymmetric (RSA, ECC, DH) that the profile still accepts at this key or curve size → yellow.
3. Classically weak algorithm, insufficient key or curve size, or deprecated or disallowed by the profile → red.
4. Unknown name: classify by name pattern (e.g. `mlkem*`, `*sha1*`). If no pattern matches → info. Never drop it.

### Additional rules
- **Rate key exchange and signatures separately.** Key exchange is more urgent because of "harvest now, decrypt later". It gets a higher weight in the summary.
- **Distinguish three states** for each service:
  1. *configured*: what the config file says,
  2. *supported*: what the installed software can do,
  3. *effective*: what will actually be negotiated, taking defaults into account when the config does not set a value.
- **Detect capabilities at runtime first** (e.g. `ssh -Q kex`, `openssl list -kem-algorithms`). Use version numbers from the rule database only as a fallback, because distributions backport features to older versions (e.g. RHEL).

### Profiles
Official sources disagree. For example, CNSA 2.0 requires ML-KEM-1024, while NIST and BSI accept hybrid ML-KEM-768. The rating therefore depends on a profile selected with `--profile`:

| Profile | Basis |
|---|---|
| `nist` (default) | NIST Cryptographic Algorithm Transitions (as of 2026-12-30), NIST IR 8547 (final, October 2026), NIST SP 800-131A Rev. 2. The first supersedes the statuses and dates of the other two. |
| `bsi` | BSI TR-02102-1 and TR-02102-4 (version 2026-01) |
| `cnsa2` | NSA CNSA 2.0 advisory (2022) and CNSA 2.0 FAQ (Ver. 2.2, October 2026) |

## Rule Database

Location: `internal/rules/rules.json`, embedded at build time, plus `internal/rules/schema.json`. Algorithm ratings live only here and are never hard-coded in the checkers.

### Structure
The file has four top-level sections:

1. **`meta`**: `schema_version`, `rules_version`, `published` date, and `sources` (ID → reference).
2. **`algorithms`**: one entry per algorithm with a **program-independent ID**. Each entry has:
   - `component` (kex / signature / cipher / mac / hash / key / protocol),
   - `pq` and `hybrid` flags,
   - `names` per context (see Contexts below),
   - `rating` per profile, or `rating_by_keysize` for RSA/DH/DSA,
   - `hint` (a reference into `hints`),
   - `sources`.
3. **`software`**: per program, `features` (feature → `min_version`) and `defaults` (`from_version`, `setting`, `value`). The defaults are needed to compute the *effective* state.
   Every `features[].feature` must be an algorithm ID.
4. **`hints`**: remediation text blocks keyed by context or `default`, referenced by ID. Every hint needs a `default` text. Duplicate keys anywhere in the file are rejected.

### Contexts
A context is a program plus the role a name has there. The same name can mean different things in different roles: in SSH, `ssh-rsa` is a key type in key files (rated by key size) and an RSA/SHA-1 signature algorithm in `HostKeyAlgorithms` (always red). The set of contexts is fixed in code (`rules.Contexts`, mirrored in `schema.json`), and each context belongs to one component. A name may only point to an entry with that component.

| Context | Component | Used for |
|---|---|---|
| `ssh-kex` | kex | `KexAlgorithms` |
| `ssh-sig` | signature | `HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms`, `CASignatureAlgorithms` |
| `ssh-key` | key | key files, `authorized_keys`, `known_hosts` |
| `ssh-cipher` | cipher | `Ciphers` |
| `ssh-mac` | mac | `MACs` |
| `tls-group` | kex | TLS supported groups |
| `tls-sigalg` | signature | TLS signature algorithms |
| `tls-cipher` | cipher | TLS cipher suites |
| `tls-version` | protocol | SSL/TLS protocol versions |
| `x509-sig` | signature | certificate signature algorithm |
| `x509-key` | key | certificate public key algorithm |
| `gpg-key` | key | GnuPG key algorithms |

New contexts (VPN, DNS, disk encryption) are added together with their checkers. Composite names such as `rsa-sha2-256` or TLS 1.2 cipher suites are flat entries. `tools/rulegen` derives their rating from their parts (the worst part wins), so the tool never evaluates composites at runtime.

Key sizes are in bits: the modulus for RSA, DSA and finite-field DH, the curve size for elliptic curves (P-256 = 256), and the key length for symmetric ciphers.

### Example

```json
{
  "meta": {
    "schema_version": 1,
    "rules_version": "2026.12.0",
    "published": "2026-12-03",
    "sources": {
      "fips203": "NIST FIPS 203 (ML-KEM)",
      "sp800-131a": "NIST SP 800-131A",
      "cnsa2":   "NSA CNSA 2.0",
      "bsi":     "BSI TR-02102"
    }
  },
  "algorithms": [
    {
      "id": "mlkem768-x25519",
      "component": "kex",
      "pq": true,
      "hybrid": true,
      "names": { "ssh-kex": ["mlkem768x25519-sha256"], "tls-group": ["X25519MLKEM768"] },
      "rating": { "nist": "green", "bsi": "green", "cnsa2": "yellow" },
      "hint": "kex-enable-hybrid",
      "sources": ["fips203", "bsi", "cnsa2"]
    },
    {
      "id": "rsa-key",
      "component": "key",
      "names": { "ssh-key": ["ssh-rsa"], "gpg-key": ["rsa"] },
      "rating_by_keysize": [
        { "min": 0,    "max": 2047, "rating": "red" },
        { "min": 2048, "max": 3071, "rating": "yellow", "hint": "rsa-small" },
        { "min": 3072,              "rating": "yellow", "hint": "sig-migrate-mldsa" }
      ],
      "sources": ["sp800-131a", "cnsa2"]
    },
    {
      "id": "rsa-sha1-sig",
      "component": "signature",
      "names": { "ssh-sig": ["ssh-rsa"], "x509-sig": ["sha1WithRSAEncryption"] },
      "rating": "red",
      "hint": "drop-sha1",
      "sources": ["sp800-131a"]
    }
  ],
  "software": [
    {
      "id": "openssh",
      "features": [ { "feature": "mlkem768-x25519", "min_version": "9.9" } ],
      "defaults": [
        { "from_version": "10.0", "setting": "KexAlgorithms",
          "value": ["mlkem768x25519-sha256", "sntrup761x25519-sha512", "curve25519-sha256"] }
      ]
    }
  ],
  "hints": {
    "kex-enable-hybrid": {
      "default": "Enable hybrid ML-KEM key exchange.",
      "ssh-kex": "Add 'mlkem768x25519-sha256' at the front of KexAlgorithms (OpenSSH >= 9.9).",
      "tls-group": "Enable the group X25519MLKEM768 (OpenSSL >= 3.5)."
    },
    "rsa-small": { "default": "Use at least 3072-bit RSA keys now and plan the migration to ML-DSA." },
    "sig-migrate-mldsa": { "default": "RSA is not quantum-resistant. Plan the migration to ML-DSA." },
    "drop-sha1": { "default": "Remove SHA-1 based algorithms." }
  }
}
```

### Implementation notes
- Checkers only map config names to algorithm IDs, using the context of the config directive. Ratings are looked up centrally.
- A test (`TestDesignExampleLoads`) loads the example above, so it cannot drift from the format.
- Version comparison uses a small custom comparator that understands formats like `9.9p1` and `3.5.0`. Do not use strict SemVer.
- Signature: a detached `rules.json.sig`, with the public key embedded in the binary. Prefer ML-DSA if the Go standard library supports it, otherwise Ed25519 with a planned migration to ML-DSA.
- The version numbers and ratings in the example above are illustrative and must be verified against the sources before release.

## Rule Maintenance

The maintainer does **not** curate ratings by hand. Maintenance has two automated layers. The only manual step is reviewing and merging a pull request.

### 1. Generator (`tools/rulegen`, no LLM)
Run with `go generate ./internal/rules` or in CI. It rebuilds the machine-readable parts of `rules.json`:
- **Algorithm names**: from the IANA registries (TLS Supported Groups, TLS Cipher Suites, SSH Protocol Parameters; available as XML/CSV).
- **Ratings**: derived from the rating principles and name patterns.
- **Software versions**: from upstream release data (GitHub releases, endoflife.date).
- It reports new or unmapped names as a CI warning.

### 2. Scheduled LLM job (quarterly)
This layer tracks changes in guidance that is only published as documents (NIST, BSI, NSA/CISA, release notes). It runs as a scheduled GitHub Action or a scheduled Claude Code cloud task:
1. Fetch the sources listed in References.
2. The LLM compares them with the current `rules.json` and proposes changes as a diff.
3. Automatic guardrails, all of which must pass:
   - Every changed rule carries a **verbatim quote** and a source URL. A script verifies that the quote occurs in the fetched document.
   - `rules.json` validates against `schema.json`.
   - Invariant tests pass, e.g. "SHA-1 is never green", "RSA < 2048 is always red", "nothing without ML-KEM/ML-DSA/SLH-DSA is green in profile cnsa2".
4. The output is a **pull request** with rationale and quotes. Never merge automatically.
5. After the merge, CI signs `rules.json` and the next release embeds it.

## Checks

Implement checks in this priority order:

1. **OpenSSH**: `sshd_config`, `ssh_config` and their `Include`s (KexAlgorithms, Ciphers, MACs, HostKeyAlgorithms, PubkeyAcceptedAlgorithms), host keys, user keys (`~/.ssh/*.pub` and the public keys of `IdentityFile` entries in all `Host`/`Match` blocks), `authorized_keys`, and the installed version.
   *Implemented* (`internal/checks/openssh`): the effective configuration comes from `sshd -T` (server, usually needs root) and `ssh -G` (client), support from `ssh -Q`. Without root, the explicit directives in `sshd_config` (global section and `Include`s) are reported and built-in defaults are marked unknown. Per side there is a summary finding "post-quantum key exchange offered". Only the invoking user's `~/.ssh` and the files their client configuration names are inspected, even as root. Only public key files are read, at most 1 MiB and only regular files. `known_hosts` is not checked yet.
2. **TLS libraries & system policy**: OpenSSL / LibreSSL / GnuTLS versions, `openssl.cnf`, system crypto policies (`update-crypto-policies` on RHEL/Fedora).
3. **Web servers**: nginx, Apache httpd, Caddy, lighttpd, OpenBSD `httpd` and `relayd`.
4. **Mail servers**: Postfix, Exim, OpenSMTPD, Dovecot.
   *Decided* (2026-12-05): checked from the local configuration only, never over the network. Postfix, Dovecot and OpenSMTPD come first, each as its own change; Exim later. All three build on the shared TLS foundation `internal/tlsconf` (change `add-tls-foundation`), which also serves the later TLS library and web server checkers: it matches the TLS library to the server by install prefix, takes supported groups and cipher suites from `openssl` at runtime (rule database as fallback), expands cipher strings through the library, parses protocol settings, applies the library's default groups, and reports a "post-quantum key exchange offered" summary per TLS endpoint, rated like the SSH summary.
   *Implemented* (`internal/checks/postfix`): all values from `postconf` (`-x`, `-n`, `-P -x`, `-h`), no root needed. Endpoints are the SMTP server, the SMTP client and every `master.cf` service with TLS overrides. The security level (with the obsolete `*_use_tls`/`*_enforce_tls` fallback) selects the opportunistic or mandatory protocol and cipher settings; level `none` is one red "TLS disabled" finding. Groups come from `tls_eecdh_auto_curves` plus `tls_ffdhe_auto_groups`, server certificates from the `*_cert_file`/`*_chain_files` parameters; key files are never read.
   *Implemented* (`internal/checks/opensmtpd`): `smtpd.conf` and its includes are parsed by a lexer that follows `parse.y` (`smtpd -n` would load the private keys). Endpoints are every `listen on` except `socket` and every `action … relay`. Listener TLS mode from `tls`/`tls-require`/`smtps`; relay mode from the `host` scheme and `tls`, opportunistic STARTTLS by default. No TLS is red, or info for loopback-only endpoints. Protocols from `protocols` or the libtls default; ciphers from `ciphers`, `smtp ciphers` or the libtls default `secure` (DHE only with `pki … dhe`); groups are always the libtls default (`LibtlsGroups` in the rule database; unknown for libtls on OpenSSL). Certificates come from the `pki` entries an endpoint uses.
5. **Certificates on disk**: `/etc/ssl`, `/etc/pki`, `/etc/letsencrypt`, and certificates referenced by the configs checked above. Check the signature algorithm, key type, key size and expiry.
6. **GnuPG**: keys in user keyrings (GnuPG ≥ 2.5 supports ML-KEM/Kyber composite keys).
7. **VPN**: WireGuard (is a preshared key set? A PSK adds PQ protection), OpenVPN, strongSwan, Libreswan, OpenBSD `iked`.
8. **DNS**: DNSSEC signing keys (BIND, NSD, Knot, Unbound trust anchors).
9. **Disk encryption**: LUKS (Linux), GELI (FreeBSD), softraid CRYPTO (OpenBSD). Check the cipher and key size.
10. *Later / optional*: Kerberos, Java keystores, Tor, password hash schemes.

### Platform notes
- Config paths differ: Linux, OpenBSD and macOS use `/etc` for the base system (on macOS a symlink to `/private/etc`), FreeBSD ports and Intel Homebrew use `/usr/local/etc`, and Apple silicon Homebrew uses `/opt/homebrew/etc`. The base system has priority.
- Get software versions from the binary (`-V`/`version`) first and from the package manager second (dpkg, rpm, apk, `pkg`, `pkg_info`).
- Never hard-code a single path. Each checker defines a list of candidate paths per OS.

## CLI & Output

Implemented:
```
pqcchecker [--profile nist|bsi|cnsa2] [--only name[,name...]]
           [--verbose] [--no-color] [--version]
```
Planned: `--format text|json|tsv|xml|pdf`, `--output <file>`, `--rules <file>` (after signature verification exists) and `--probe-localhost`. Checker names so far: `ssh`, `postfix`, `opensmtpd`.

- Default output is a text report on stdout. Ratings are colored only when stdout is a terminal, and never with `--no-color` or `NO_COLOR` set.
- The text report prints one ASCII table per checker (`RATING`, `COMPONENT`, `ALGORITHM`, `WHERE`, `HINT`). Rows are grouped red → yellow → green → info → skipped → not found → error, separated by lines; each hint is printed once as a numbered footnote below the table.
- Green findings are listed only with `--verbose`. The summary always counts them.
- When the rule database is an unverified seed (`rules_version` ending in `-seed`), the report header says so.
- Every finding contains: check/application, file path (and line, if known), component (kex / signature / cipher / mac / hash / key / protocol), algorithm, key size, rating, configured/supported/effective, hint, and rule source.
- Every report states the profile and `rules_version` that were used.
- JSON output includes a `schema_version` field. Changes to the schema must be backward-compatible or bump the version.
- The PDF report lists all applications, paths, algorithms, ratings and hints, with a summary page at the top.
- **Exit codes**: `0` = all green, `1` = at least one yellow, `2` = at least one red, `3` = invalid options, unusable rule database, or a failed checker. Skipped and not-found checks do not change the exit code.

## Security Rules

- **Never** write private key material, passphrases, PSKs or other secrets to any output or log. Report only type, size, fingerprint and path.
- Never write to, chmod or otherwise modify inspected files.
- Do not follow symlinks outside of expected config directories without noting it in the report.
- Parse untrusted file contents defensively: limit file sizes and never execute anything from config files.
- Reject external rule files with a missing or invalid signature.

## Architecture & Conventions

- One package per check under `internal/checks/<name>`. Each implements a common `Checker` interface (name, applicable OS, `Run(ctx) []Finding`).
- Rule database and loader live under `internal/rules`, and the generator under `tools/rulegen`.
- System access (file system, program runner, file size limit, install prefixes) lives in `internal/sysenv`; checkers never call `os` or `exec` directly.
- Shared TLS logic for TLS-speaking servers lives in `internal/tlsconf`. It returns findings but is not a checker itself.
- Output formatters live under `internal/report/<format>`.
- Write code, comments, identifiers and the user-facing report in English.

## Build / Test

- Tests are table-driven and use config fixtures under `testdata/` for every check (good, mixed and bad examples).
- Every checker needs fixtures for each supported OS path layout.
- Invariant tests for `rules.json` (see Rule Maintenance) run in CI.
- Cross-compile check: `GOOS={linux,freebsd,openbsd,darwin} GOARCH={amd64,arm64} go build ./...`
- Run integration tests on real FreeBSD/OpenBSD in CI (e.g. via VM-based GitHub Actions).
- Commands (Go 1.27 or newer; `encoding/json/v2` is required):
  ```
  gofmt -l .                # must print nothing
  go vet ./...
  go test ./...
  for os in linux freebsd openbsd darwin; do for arch in amd64 arm64; do
    CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build ./... ; done; done
  openspec validate --all --strict
  ```

## References

### Rating guidance (documents, used by the LLM job)
1. NSA/CISA CSA, "Immediate Actions Push Toward PQC" (Dec 2026): https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF
2. NSA press release on the immediate transition to PQC: https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/
3. CISA Quantum topic page: https://www.cisa.gov/topics/risk-management/quantum
4. NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA)
5. NIST IR 8547 (Final, October 2026), "Transition to Post-Quantum Cryptography Standards": https://doi.org/10.6028/NIST.IR.8547
6. NIST SP 800-131A Rev. 2 (March 2019), "Transitioning the Use of Cryptographic Algorithms and Key Lengths": https://doi.org/10.6028/NIST.SP.800-131Ar2 (Rev. 3 is still a draft)
   - NIST, "Cryptographic Algorithm Transitions" (last updated 2026-12-30) supersedes the transition guidelines in 5 and 6. Status table: https://csrc.nist.gov/csrc/media/Projects/crypto-transitions/data/crypto-status.csv
   - "USG Follow-Up Joint Statement on Post-Quantum Cryptography" (2026-12-30): https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4687735/usg-follow-up-joint-statement-on-post-quantum-cryptography/
7. NSA, "Announcing the Commercial National Security Algorithm Suite 2.0" (PP-22-1338, 2022) and "CNSA Suite 2.0 and Quantum Computing FAQ" (PP-26-3194, Ver. 2.2, October 2026)
8. BSI TR-02102 parts 1–4 (general, TLS, IPsec, SSH); parts 1 and 4 in version 2026-01 are the basis of profile `bsi`

### Machine-readable sources (used by `tools/rulegen`)
- IANA TLS parameters (Supported Groups, Cipher Suites): https://www.iana.org/assignments/tls-parameters/
- IANA SSH protocol parameters: https://www.iana.org/assignments/ssh-parameters/
- endoflife.date API: https://endoflife.date/docs/api
- Upstream release notes and tags (OpenSSH, OpenSSL, LibreSSL, GnuPG, nginx, …)

### Cross-check only (community, not authoritative)
- RFC 9142 (SSH key exchange recommendations)
- Mozilla Server Side TLS guidelines
- ssh-audit algorithm database
