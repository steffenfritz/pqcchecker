# rule-database Specification

## Purpose

Provides the single source of algorithm ratings, program-specific algorithm names, software feature data and remediation hints, so that checkers never hard-code ratings.

## Requirements

### Requirement: Embedded rule database
The tool SHALL contain a rule database embedded in the binary and SHALL be able to load it without reading any file from disk and without network access.

#### Scenario: Load embedded rules
- **WHEN** the embedded rule database is loaded
- **THEN** loading succeeds and reports the `schema_version` and `rules_version` from the database

#### Scenario: No filesystem or network access
- **GIVEN** a system where no rule file exists on disk and there is no network
- **WHEN** the embedded rule database is loaded
- **THEN** loading succeeds

### Requirement: External rule database input
The tool SHALL be able to load a rule database from a caller-supplied byte stream, using the same validation as for the embedded database.

#### Scenario: Valid external rules
- **WHEN** a valid rule database is supplied as a byte stream
- **THEN** it loads and its `rules_version` is reported

#### Scenario: Missing external file
- **WHEN** the caller asks to load a rule file that does not exist
- **THEN** loading fails with an error that names the path and states that the file does not exist

#### Scenario: Unreadable external file
- **WHEN** the caller asks to load a rule file that exists but cannot be read due to missing permissions
- **THEN** loading fails with an error that names the path and states that permission was denied

### Requirement: Name contexts by role
Algorithm names SHALL be grouped by context, where a context is a program plus a role (e.g. `ssh-key`, `ssh-sig`, `ssh-kex`). The set of contexts SHALL be fixed by the tool, and each context SHALL belong to exactly one component. The same name MAY appear in several contexts with different meanings.

#### Scenario: Same name as key type and as signature algorithm
- **GIVEN** `ssh-rsa` is listed in context `ssh-key` for an RSA key entry rated by key size, and in context `ssh-sig` for an RSA/SHA-1 signature entry rated `red`
- **WHEN** `ssh-rsa` with key size 4096 is looked up in `ssh-key` and in `ssh-sig` under profile `nist`
- **THEN** the `ssh-key` lookup returns `yellow` with component `key`, and the `ssh-sig` lookup returns `red` with component `signature`

#### Scenario: Unknown context in the database
- **WHEN** an entry lists names under a context the tool does not define, e.g. `ssh`
- **THEN** loading fails with an error naming the entry and the context

#### Scenario: Context does not match the component
- **WHEN** an entry with component `kex` lists a name under context `ssh-mac`
- **THEN** loading fails with an error naming the entry, the context and both components

### Requirement: Rule database validation
Loading SHALL fail with a descriptive error if the database is not well-formed JSON, contains unknown fields or duplicate keys, has an unsupported `schema_version`, or violates the consistency rules (unique algorithm IDs, unique names per context, valid ratings and components, known profile names, valid key-size ranges).

#### Scenario: Malformed JSON
- **WHEN** the input is not valid JSON
- **THEN** loading fails with an error indicating a parse error

#### Scenario: Unknown field
- **WHEN** the input contains a field that is not part of the format
- **THEN** loading fails with an error naming the unknown field

#### Scenario: Duplicate key
- **WHEN** an object contains the same key twice, e.g. `rating` in one algorithm entry
- **THEN** loading fails with an error naming the duplicate key, instead of using one of the values

#### Scenario: Unsupported schema version
- **WHEN** `schema_version` is higher than the version the tool supports
- **THEN** loading fails with an error stating both versions

#### Scenario: Duplicate algorithm ID
- **WHEN** two algorithm entries share the same `id`
- **THEN** loading fails with an error naming the duplicate ID

#### Scenario: Duplicate name in a context
- **WHEN** two entries list the same name in the same context
- **THEN** loading fails with an error naming the name, the context and both entries

#### Scenario: Invalid rating value
- **WHEN** an entry uses a rating other than `green`, `yellow`, `red` or `info`
- **THEN** loading fails with an error naming the entry and the value

#### Scenario: Unknown profile
- **WHEN** a rating map uses a profile name other than `nist`, `bsi` or `cnsa2`
- **THEN** loading fails with an error naming the entry and the profile

#### Scenario: Overlapping or gapped key-size ranges
- **WHEN** an entry's `rating_by_keysize` ranges overlap or leave a gap
- **THEN** loading fails with an error naming the entry

### Requirement: Reference validation
Loading SHALL fail if a hint or source referenced by an entry is not defined, if a hint has no `default` text, or if a software feature does not name an existing algorithm ID.

#### Scenario: Dangling hint or source reference
- **WHEN** an entry refers to a hint or source ID that is not defined
- **THEN** loading fails with an error naming the entry and the missing reference

#### Scenario: Hint without default text
- **WHEN** a hint defines texts only for specific contexts and no `default` text
- **THEN** loading fails with an error naming the hint

#### Scenario: Software feature without algorithm
- **WHEN** a software entry lists a feature that is not the ID of an algorithm entry
- **THEN** loading fails with an error naming the software entry and the feature

### Requirement: Rating lookup by name and profile
The tool SHALL resolve an algorithm name in a given context to its algorithm entry and return the rating for a given profile. Name matching SHALL be case-sensitive.

#### Scenario: Rating under profile nist
- **GIVEN** an entry with name `mlkem768x25519-sha256` in context `ssh-kex` and ratings `nist: green`, `bsi: green`, `cnsa2: yellow`
- **WHEN** the rating for that name is looked up with profile `nist`
- **THEN** the result is `green`

#### Scenario: Rating under profile bsi
- **GIVEN** the same entry
- **WHEN** it is looked up with profile `bsi`
- **THEN** the result is `green`

#### Scenario: Rating under profile cnsa2
- **GIVEN** the same entry
- **WHEN** it is looked up with profile `cnsa2`
- **THEN** the result is `yellow`

#### Scenario: Same name in another context
- **WHEN** a name that is only defined in context `ssh-kex` is looked up in context `tls-group`
- **THEN** it is treated as unknown

### Requirement: Single rating for all profiles
An entry MAY define one rating for all profiles; lookups under every profile SHALL then return that rating.

#### Scenario: Rating applies to every profile
- **GIVEN** an entry with the single rating `red`
- **WHEN** it is looked up with profile `nist`, `bsi` and `cnsa2`
- **THEN** each lookup returns `red`

### Requirement: Rating lookup by key size
For entries with key-size ranges, the tool SHALL return the rating, and the hint if any, of the range containing the given key size, for every profile. Key size is in bits: the modulus for RSA, DSA and finite-field DH, the curve size for elliptic curves (P-256 = 256), and the key length for symmetric ciphers.

#### Scenario: Key size in lower range
- **GIVEN** an RSA entry with ranges 0–2047 `red`, 2048–3071 `yellow`, ≥3072 `yellow`
- **WHEN** RSA with key size 1024 is looked up under profile `nist`, `bsi` or `cnsa2`
- **THEN** the result is `red` for each profile

#### Scenario: Key size on a range boundary
- **GIVEN** the same entry
- **WHEN** RSA with key size 2048 is looked up
- **THEN** the result is `yellow`

#### Scenario: Key size missing
- **WHEN** an entry with key-size ranges is looked up without a key size
- **THEN** the result is `info`, and the reason states that the key size is unknown

### Requirement: Unknown algorithms
Looking up a name that matches no entry, or using a context the tool does not define, SHALL return the rating `info` with a reason. It SHALL never fail and SHALL never drop the name.

#### Scenario: Unknown name
- **WHEN** the name `foo-kex@example.com` is looked up in context `ssh-kex`
- **THEN** the result is `info`, the reason states that the algorithm is unknown, and the original name is preserved in the result

### Requirement: Profile selection
The tool SHALL accept exactly the profile names `nist`, `bsi` and `cnsa2`, with `nist` as the default, and SHALL reject any other name with an error that lists the valid names.

#### Scenario: Valid profile name
- **WHEN** the profile name `cnsa2` is given
- **THEN** it is accepted

#### Scenario: Invalid profile name
- **WHEN** the profile name `fips` or `NIST` is given
- **THEN** it is rejected with an error listing `nist`, `bsi` and `cnsa2`

### Requirement: Rule provenance
Every lookup result SHALL carry the algorithm ID, the component, the hint text for the requested context (falling back to the hint's default text) and the IDs of the sources behind the rating.

#### Scenario: Result contains provenance
- **WHEN** a known name with a hint and sources is looked up
- **THEN** the result contains the algorithm ID, the component, the hint text and the source IDs

### Requirement: Profile rating semantics
Each rating SHALL be assigned per profile from that profile's sources: `green` when the algorithm meets the profile's long-term requirement, `yellow` when the profile accepts it today but it is not quantum-resistant or not the profile's long-term choice, and `red` when it is weak, deprecated, or below the profile's classical minimum for key size, curve size or tag length.

#### Scenario: AES-128 under each profile
- **WHEN** `aes128-ctr` is looked up in context `ssh-cipher`
- **THEN** the rating is `green` under `nist` and `bsi`, and `yellow` under `cnsa2`

#### Scenario: HMAC-SHA-256 under each profile
- **WHEN** `hmac-sha2-256-etm@openssh.com` is looked up in context `ssh-mac`
- **THEN** the rating is `green` under `nist` and `bsi`, and `yellow` under `cnsa2`

#### Scenario: Algorithm no profile approves
- **WHEN** `chacha20-poly1305@openssh.com` is looked up in context `ssh-cipher`
- **THEN** the rating is `yellow` under `nist`, `bsi` and `cnsa2`

#### Scenario: Post-quantum method outside the profile sources
- **WHEN** `sntrup761x25519-sha512` is looked up in context `ssh-kex`
- **THEN** the rating is `yellow` under `nist`, `bsi` and `cnsa2`, and the result is marked post-quantum

#### Scenario: Hybrid ML-KEM-768
- **WHEN** `mlkem768x25519-sha256` is looked up in context `ssh-kex`
- **THEN** the rating is `green` under `nist` and `bsi`, and `yellow` under `cnsa2`

#### Scenario: ML-DSA-44 composite
- **WHEN** `ssh-mldsa44-ed25519` is looked up in context `ssh-sig`
- **THEN** the rating is `green` under `nist`, and `yellow` under `bsi` and `cnsa2`

#### Scenario: Below the BSI minimum
- **WHEN** `diffie-hellman-group14-sha256` is looked up in context `ssh-kex`
- **THEN** the rating is `yellow` under `nist`, and `red` under `bsi` and `cnsa2`

#### Scenario: Small elliptic curve under CNSA 2.0
- **WHEN** `curve25519-sha256` is looked up in context `ssh-kex`, and `ssh-ed25519` in context `ssh-sig`
- **THEN** both are `yellow` under `nist` and `bsi`, and `red` under `cnsa2`

#### Scenario: P-384 under CNSA 2.0
- **WHEN** `ecdh-sha2-nistp384` is looked up in context `ssh-kex`
- **THEN** the rating is `yellow` under `nist`, `bsi` and `cnsa2`

#### Scenario: RSA key sizes per profile
- **WHEN** `ssh-rsa` is looked up in context `ssh-key` with key sizes 1024, 2048, 3000 and 3072
- **THEN** 1024 is `red` under every profile; 2048 is `yellow` under `nist` and `red` under `bsi` and `cnsa2`; 3000 is `yellow` under `nist` and `bsi` and `red` under `cnsa2`; 3072 is `yellow` under every profile

#### Scenario: SHA-1 MAC
- **WHEN** `hmac-sha1` is looked up in context `ssh-mac`
- **THEN** the rating is `red` under `nist`, `bsi` and `cnsa2`

#### Scenario: CBC in SSH
- **WHEN** `aes256-cbc` is looked up in context `ssh-cipher`
- **THEN** the rating is `red` under `nist`, `bsi` and `cnsa2`

### Requirement: Verified embedded rules
The embedded rule database SHALL name for every source the document, its version or date, and where to get it, and SHALL NOT mark any source as unverified. Its `rules_version` SHALL NOT end in `-seed`.

#### Scenario: No seed marker
- **WHEN** the embedded rule database is loaded
- **THEN** its `rules_version` does not end in `-seed`, and the text report shows no seed warning

#### Scenario: Sources are named precisely
- **WHEN** the sources of the embedded rule database are listed
- **THEN** each source text names a version or publication date and a URL, and none contains the word "unverified"
