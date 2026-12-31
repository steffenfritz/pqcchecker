# Spec Delta

## MODIFIED Requirements

### Requirement: Server algorithms
The checker SHALL report one finding per algorithm in the server's effective `KexAlgorithms`, `Ciphers`, `MACs`, `HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms` and `CASignatureAlgorithms`, rated through the rule database in the matching context, with the effective state `yes`.

#### Scenario: Server offers hybrid ML-KEM
- **GIVEN** the effective server configuration lists `mlkem768x25519-sha256,curve25519-sha256` as key exchange
- **WHEN** the checker runs under profile `nist`
- **THEN** it reports `mlkem768x25519-sha256` as `green` and `curve25519-sha256` as `red`, both with component `kex` and effective state `yes`

#### Scenario: Rating under profile cnsa2
- **GIVEN** the same configuration
- **WHEN** the checker runs under profile `cnsa2`
- **THEN** it reports `mlkem768x25519-sha256` as `yellow`

#### Scenario: Rating under profile bsi
- **GIVEN** the same configuration
- **WHEN** the checker runs under profile `bsi`
- **THEN** it reports `mlkem768x25519-sha256` as `green` and `curve25519-sha256` as `yellow`

#### Scenario: Unknown algorithm name
- **GIVEN** the effective configuration lists a name that is not in the rule database
- **WHEN** the checker runs
- **THEN** it reports that name with rating `info` and does not drop it

### Requirement: Key exchange summary
For the server and for the client, the checker SHALL report one summary finding stating whether a post-quantum key exchange is offered. Its rating SHALL be the best rating among the offered key exchange algorithms.

#### Scenario: Post-quantum key exchange offered
- **GIVEN** the server offers `mlkem768x25519-sha256` and `curve25519-sha256`
- **WHEN** the checker runs under profile `nist`
- **THEN** the server summary is `green` and states that a post-quantum key exchange is offered

#### Scenario: Post-quantum key exchange outside the profile
- **GIVEN** the server offers only `sntrup761x25519-sha512` and `curve25519-sha256`
- **WHEN** the checker runs under profile `nist`
- **THEN** the server summary is `yellow` and states that a post-quantum key exchange is offered

#### Scenario: Only classical key exchange
- **GIVEN** the server offers only `curve25519-sha256` and `ecdh-sha2-nistp256`
- **WHEN** the checker runs under profile `nist`, `bsi` or `cnsa2`
- **THEN** the server summary is `red` under `nist` and `cnsa2` and `yellow` under `bsi`, states that no post-quantum key exchange is offered, and its hint names the algorithm to add

#### Scenario: Effective list unknown
- **GIVEN** the effective server configuration is unavailable and `KexAlgorithms` is not set explicitly
- **WHEN** the checker runs
- **THEN** the server summary is `info` with a reason that the key exchange list is unknown

### Requirement: IdentityFile keys
The checker SHALL report the public key of every `IdentityFile` in the client configuration, in all `Host` and `Match` blocks and included files, as a user key: the file itself if its name ends in `.pub`, otherwise the same path with `.pub` appended. It SHALL expand a leading `~` and `%d` to the user's home directory and SHALL skip values with other tokens and relative paths. Keys directly in `~/.ssh` stay with "User keys"; each file SHALL be reported once.

#### Scenario: IdentityFile in a Host block
- **GIVEN** `~/.ssh/config` contains `Host github.com` followed by `IdentityFile ~/keys/github` and `~/keys/github.pub` holds an `ecdsa-sha2-nistp256` key
- **WHEN** the checker runs under profile `nist`
- **THEN** it reports `ecdsa-sha2-nistp256` from `~/keys/github.pub` as a user key with rating `red`, and it does not open `~/keys/github`

#### Scenario: IdentityFile under profile bsi
- **GIVEN** an `IdentityFile` names a 1024-bit RSA public key outside `~/.ssh`
- **WHEN** the checker runs under profile `bsi`
- **THEN** it reports `ssh-rsa` with key size 1024 and rating `red`

#### Scenario: IdentityFile under profile cnsa2
- **GIVEN** an `IdentityFile` names a `.pub` file outside `~/.ssh` that holds an `ssh-ed25519` key
- **WHEN** the checker runs under profile `cnsa2`
- **THEN** it reports `ssh-ed25519` with rating `red`

#### Scenario: IdentityFile in ~/.ssh
- **GIVEN** `IdentityFile ~/.ssh/id_ed25519` and `~/.ssh/id_ed25519.pub` exist
- **WHEN** the checker runs
- **THEN** it reports the key once

#### Scenario: IdentityFile without public key
- **GIVEN** an `IdentityFile` whose `.pub` file does not exist
- **WHEN** the checker runs
- **THEN** it reports no finding for it and opens no other file

#### Scenario: IdentityFile with tokens
- **GIVEN** `IdentityFile ~/keys/%h`
- **WHEN** the checker runs
- **THEN** it skips the value without a finding

#### Scenario: Unreadable IdentityFile public key
- **GIVEN** an `IdentityFile` whose `.pub` file exists but cannot be read
- **WHEN** the checker runs
- **THEN** it reports `skipped` with the path and the reason `permission denied`
