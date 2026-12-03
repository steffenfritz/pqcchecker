# Tasks

## 1. Module setup

- [x] 1.1 Create `go.mod` with module `github.com/steffenfritz/pqcchecker` and `go 1.27`, no requirements. Verify that `go mod tidy` leaves it unchanged and that `go vet ./...` succeeds.

## 2. Rule database types and loader

- [x] 2.1 Define `Rating`, `Component`, `Profile` and the rule structs (`meta`, `algorithms`, `software`, `hints`) in `internal/rules`, including the string-or-object rating form (D4). Verify with table-driven decode tests (fixtures under `internal/rules/testdata/`) for a single rating, a per-profile object, and an object without `nist` (rejected).
- [x] 2.2 Implement `Load(io.Reader)`: check `schema_version` first, then decode strictly with unknown fields disallowed. Verify with table-driven tests and fixtures for malformed JSON, an unknown field and an unsupported schema version. Each error must name the problem as the spec requires.
- [x] 2.3 Implement `validate()`: unique algorithm IDs, unique names per context, rating and component enums, profile names, exactly one of `rating`/`rating_by_keysize`, contiguous non-overlapping key-size ranges starting at 0, and existing hint/source references. Verify with one invalid fixture per rule in a table-driven test, each asserting that the error names the entry.
- [x] 2.4 Implement `LoadFile(path)` with distinct errors for a missing file and for permission denied (D6). Verify in a test with a temp file set to mode `0000` (skipped when running as root) and a nonexistent path.

## 3. Rule lookup

- [x] 3.1 Build the per-context name index at load time and implement `Lookup(context, name, keySize, profile)` (D5), including the `nist` fallback for missing profiles and the hint fallback to `default`. Verify with a table-driven test covering every scenario in `specs/rule-database` "Rating lookup by name and profile", "Single rating for all profiles", "Rating lookup by key size", "Unknown algorithms" and "Rule provenance", for all three profiles.

## 4. Embedded seed database and schema

- [x] 4.1 Add `internal/rules/rules.json` with the seed from D9 (`rules_version` `0.0.0-seed`, sources marked unverified) and `Embedded()` via `//go:embed`. Verify with a test that loads it without error and checks one lookup per seed entry.
- [x] 4.2 Add `internal/rules/schema.json` (JSON Schema draft 2020-12) matching the structs. Verify with the drift test from D3: every struct JSON field is in the schema, and every schema property is in the structs.

## 5. Checker framework

- [x] 5.1 Define `Finding`, `Outcome`, `Tristate` (zero value `unknown`) and the `Checker` interface in `internal/checks` (D7, D8), reusing `rules.Rating` and `rules.Component`. Verify by compiling a test fake checker against the interface.
- [x] 5.2 Implement `Register` (rejects duplicate names) and `Run(ctx, db, profile, goos)`: filter by OS, recover a panicking checker into an `error` finding, and keep the other checkers' findings. Verify with table-driven tests using fake checkers: OS filtering, duplicate registration, and one panicking checker next to a working one.

## 6. Integration checks

- [x] 6.1 Run `gofmt -l .`, `go vet ./...` and `go test ./...`. Verify that `gofmt` prints nothing and the other two exit 0.
- [x] 6.2 Cross-compile with `CGO_ENABLED=0` for `GOOS` in {linux, freebsd, openbsd} × `GOARCH` in {amd64, arm64} using `go build ./...`. Verify that all six builds exit 0.
- [x] 6.3 Run `openspec validate add-project-scaffold --strict`. Verify that it passes.

## 7. Contexts by role and clarifications (D10, D11)

- [x] 7.1 Add `rules.Context` with the fixed context table from D10, validate that every name uses a known context whose component matches the entry, and switch `Lookup` to `Context`. Verify with fixtures for an unknown context and a component mismatch, and a lookup test for `ssh-rsa` in `ssh-key` vs. `ssh-sig` under all three profiles.
- [x] 7.2 Validate that every `software[].features[].feature` is an existing algorithm ID. Verify with a fixture for an unknown feature.
- [x] 7.3 Add `ParseProfile` and `DefaultProfile` (D11). Verify with a table-driven test for `nist`, `bsi`, `cnsa2`, `fips` and `NIST`.
- [x] 7.4 Update the seed `rules.json` to the five entries from D9 and adjust the embedded-rules test, including `ssh-rsa` as key and as signature. Verify with `go test ./internal/rules`.
- [x] 7.5 Update `docs/DESIGN.md` ("Rule Database") to role-based contexts. Verify that its example JSON loads with the new loader.
- [x] 7.6 Rerun 6.1–6.3 (gofmt, vet, tests, six cross-builds, `openspec validate --strict`). Verify that all pass.

## 8. Review fixes

- [x] 8.1 Decode with `encoding/json/v2` so duplicate keys are rejected (D3). Verify with a `duplicate_key.json` fixture.
- [x] 8.2 Require a `default` text in every hint. Verify with a `hint_no_default.json` fixture and the DESIGN.md example test.

## Workflow follow-up

- Fill in the concrete build, lint and test commands in `docs/DESIGN.md` "Build / Test".
- Archive the change after review and check whether `docs/DESIGN.md` needs updates (e.g. the validation approach from D3).
