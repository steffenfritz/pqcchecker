# Design

## Context

The repository is empty apart from `docs/DESIGN.md`, `openspec/` and the license. The local toolchain is Go 1.27. See proposal.md for the motivation and scope, and `specs/rule-database` and `specs/checker-framework` for the required behavior. `docs/DESIGN.md` (sections "Rule Database" and "Architecture & Conventions") fixes the overall layout and the JSON format. This design only settles what that document leaves open.

## Goals / Non-Goals

**Goals:**
- A stable `Finding` type and `Checker` interface that later checker changes can implement without touching shared code.
- A rule loader whose validation catches every mistake a generated or LLM-proposed `rules.json` can plausibly contain. The rule maintenance pipeline in DESIGN.md relies on this as a guardrail.
- Zero third-party dependencies.

**Non-Goals:**
- No report rendering, aggregation or exit-code logic. The runner only collects findings.
- No version comparison, and no use of the `software` section beyond decoding and validating it.
- No pattern-based classification of unknown names. The specs require `info` for now. Pattern rules are a later change.

## Decisions

### D1: Module path and Go version
Module `github.com/steffenfritz/pqcchecker`, with `go 1.27` in `go.mod`.
- *Alternative:* an older `go` directive for wider compatibility. Rejected: the tool ships as a binary, so only the build toolchain matters.

### D2: Package layout
- `internal/checks`: `Checker`, `Finding`, `Rating`, `Component`, `Outcome`, `Tristate`, the registry and `Run`. Concrete checkers will later live in `internal/checks/<name>`. This keeps the shared types one import away from every checker.
- `internal/rules`: types, loader, lookup, `rules.json`, `schema.json`.
- `Rating` and `Component` are defined in `internal/rules`, because the rule database is their source of truth. `internal/checks` reuses them. This makes `checks` depend on `rules` and never the reverse.
- *Alternative:* a separate `internal/model` package for shared types. Rejected as an extra package with no current benefit.

### D3: Validation without a JSON Schema library
The standard library has no JSON Schema validator, and DESIGN.md prefers the standard library. Validation therefore has two parts:
1. Strict decoding into Go structs with `encoding/json/v2` and `RejectUnknownMembers(true)`. This covers structure, types, unknown fields and duplicate keys. The v1 decoder silently keeps the last of two duplicate keys, which would let a duplicate `rating` in an LLM-proposed diff slip through review (found in review). `json/v2` is part of the standard library in Go 1.27.
2. A `validate()` pass in Go for the consistency rules in the spec: unique IDs, enum values, profile names, contiguous non-overlapping key-size ranges, and hint/source references.

`schema.json` is still shipped. It documents the format for humans and external tools, and the rule maintenance CI can validate against it later with an external validator. A Go test keeps it from drifting: it checks that every field of the Go structs appears in `schema.json` and that every property in `schema.json` exists in the structs.
- *Alternative:* a pure-Go JSON Schema library (e.g. `santhosh-tekuri/jsonschema`). Rejected for now: one dependency for checks that strict decoding plus about 100 lines of Go already cover. It can be revisited if the format grows.

### D4: Rating representation in JSON
`rating` accepts either a string (one rating for all profiles) or an object keyed by profile. Profiles missing from the object fall back to the `nist` value, and `nist` is mandatory in an object. `rating_by_keysize` entries take the same string-or-object form. An entry has exactly one of `rating` and `rating_by_keysize`.
- This implements the spec requirement "Single rating for all profiles" and keeps simple entries short. It is the format shown in DESIGN.md.
- *Alternative:* always an object with all three profiles. Rejected: verbose, and it invites copy-and-paste errors in generated files.

### D5: Lookup API
`DB.Lookup(ctx Context, name string, keySize int, profile Profile) Result`, where `keySize == 0` means unknown (see the spec for what key size means per family). `Result` contains the algorithm ID, component, rating, hint text, source IDs, the original name and a reason string for `info` results. Lookup never returns an error. Unknown input yields `info` (see spec "Unknown algorithms").

At load time the loader builds an index `map[Context]map[name]*Algorithm`. A name that appears twice in the same context is a validation error, because the lookup would otherwise be ambiguous.

### D6: Loading from files
`Load(io.Reader)` is the primitive. `LoadFile(path)` wraps it and maps `fs.ErrNotExist` and `fs.ErrPermission` to errors that name the path and the cause, as the spec requires. `Embedded()` loads the `//go:embed rules.json` data and is checked once by a test, so an invalid embedded file fails the build in CI rather than at runtime.

### D7: Checker interface and runner
```go
type Checker interface {
    Name() string
    OS() []string               // subset of linux, freebsd, openbsd
    Run(ctx context.Context, db *rules.DB, p rules.Profile) []Finding
}
```
- Checkers receive the rule database and the profile explicitly instead of through a global variable, which makes them testable with fixture databases.
- `Run` returns findings only. Expected problems (missing files, permission denied) are findings. Unexpected failures are caught by the runner, which turns a panic into an `error` finding (spec "Checker failures are contained").
- The registry is a plain `Register(Checker) error` with a slice behind it. There is no `init()` self-registration magic. The future `main` will register checkers explicitly.
- The runner filters by `runtime.GOOS`, which tests can override.

### D8: Finding fields
`Finding` holds `Checker`, `Path`, `Line` (0 = unknown), `Component`, `Algorithm` (name as found), `KeySize` (0 = n/a), `Rating`, `Outcome` (`ok`, `skipped`, `not_found`, `error`), `Reason`, `Configured`/`Supported`/`Effective` (tristate `unknown`/`yes`/`no`, where the zero value is `unknown`), `Hint` and `Sources`. There is deliberately no field that could hold raw file content. This supports the spec requirement "Findings never contain secrets" by construction.

### D9: Seed content of `rules.json`
A minimal seed with five algorithms and the hints they reference. `rules_version` is `0.0.0-seed`, and every source is marked unverified. The entries cover each validation feature, including the `ssh-rsa` case from D10:
- `mlkem768-x25519` (kex, per-profile ratings): `ssh-kex` `mlkem768x25519-sha256`, `tls-group` `X25519MLKEM768`.
- `rsa-key` (key, key-size ranges): `ssh-key` `ssh-rsa`, `x509-key` `rsaEncryption`, `gpg-key` `rsa`.
- `rsa-sha2-sig` (signature, key-size ranges): `ssh-sig` `rsa-sha2-256`/`rsa-sha2-512`, `x509-sig` `sha256WithRSAEncryption`.
- `rsa-sha1-sig` (signature, single rating): `ssh-sig` `ssh-rsa`, `x509-sig` `sha1WithRSAEncryption`.
- `hmac-sha1` (mac, single rating): `ssh-mac` `hmac-sha1`.

Rating sources for the seed, all subject to verification before any release:
- `mlkem768-x25519`: NIST FIPS 203 (ML-KEM) → green under `nist` and `bsi` (BSI TR-02102 recommends hybrid key exchange). Under `cnsa2` it is yellow, because CNSA 2.0 specifies ML-KEM-1024.
- `rsa-key`, `rsa-sha2-sig`: NIST SP 800-131A (red below 2048 bits). All RSA is quantum-vulnerable per NIST IR 8547, so it is at most yellow.
- `rsa-sha1-sig`, `hmac-sha1`: NIST SP 800-131A disallows SHA-1 for signatures → red under all profiles, independent of key size. For HMAC, SP 800-131A still permits SHA-1. The seed rates it red anyway, following the deprecation direction. This is the kind of decision the rule maintenance review must confirm.

The seed only exists to exercise the loader. Real content comes from `tools/rulegen`.

### D10: Contexts by role
Problem: a name can mean different things within one program. In SSH, `ssh-rsa` is a key type in key files and `authorized_keys` (rated by key size), and a signature algorithm with SHA-1 in `HostKeyAlgorithms`/`PubkeyAcceptedAlgorithms` (always red). One context per program cannot express this.

Decision: a context is program plus role. The set is fixed in code (`rules.Contexts`), and each context maps to one component:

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
| `x509-sig` | signature | certificate signature algorithm |
| `x509-key` | key | certificate public key algorithm |
| `gpg-key` | key | GnuPG key algorithms |

Contexts for VPN, DNS and disk encryption are added with their checkers. Adding a context is a code change, so a typo in a checker or in `rules.json` is caught. `Lookup` takes a `rules.Context`, and validation rejects names under unknown contexts and names whose entry component differs from the context component. `Result.Component` is therefore always the role in which the name was found.

Composite names (e.g. `rsa-sha2-256` = RSA + SHA-256, TLS 1.2 suites = kex + auth + cipher + MAC) are separate flat entries at runtime. When `tools/rulegen` generates them, it derives their rating from the parts (worst part wins). The tool itself does not evaluate composites.

Alternatives considered:
- *Composite entries at runtime* (`"parts": ["rsa", "sha1"]`, worst rating wins): less duplicated data, but the tool has to decide which part gets the key size and whose hint applies. Rejected for now. Generated data can carry the duplication at no maintenance cost.
- *Lookup by context and component* with per-program contexts: the smallest change, but typos in contexts go unnoticed and every checker has to choose the component correctly. Rejected.

### D11: Profile parsing
`rules.ParseProfile(string) (Profile, error)` accepts exactly `nist`, `bsi` and `cnsa2` (case-sensitive, matching how they appear in `rules.json`) and returns an error listing the valid names otherwise. `DefaultProfile` is `nist`. `Lookup` still never fails: an invalid profile that bypasses parsing yields `info` with a reason.

## Risks / Trade-offs

- [Strict decoding rejects files from a newer tool version] → `schema_version` is checked before strict decoding, so the error names the version mismatch instead of an unknown field.
- [Go validation and `schema.json` drift apart] → the drift test from D3.
- [Seed ratings are mistaken for real ratings] → `rules_version` `0.0.0-seed` and the "unverified" notes. Later the CLI must print `rules_version` in every report (DESIGN.md "CLI & Output").
- [The interface changes once real checkers exist] → acceptable while the module is `internal` and there is no release. The first checker change may adjust it.

## Migration Plan

None. This is the first code in the repository.

## Open Questions

- Whether `Lookup` needs the version or capability information from the `software` section. This will be decided in the first checker change. It does not affect this change's specs.
