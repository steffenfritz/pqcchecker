# Spec Delta

## ADDED Requirements

### Requirement: IdentityFile keys
The checker SHALL report the public key of every `IdentityFile` in the client configuration, in all `Host` and `Match` blocks and included files, as a user key: the file itself if its name ends in `.pub`, otherwise the same path with `.pub` appended. It SHALL expand a leading `~` and `%d` to the user's home directory and SHALL skip values with other tokens and relative paths. Keys directly in `~/.ssh` stay with "User keys"; each file SHALL be reported once.

#### Scenario: IdentityFile in a Host block
- **GIVEN** `~/.ssh/config` contains `Host github.com` followed by `IdentityFile ~/keys/github` and `~/keys/github.pub` holds an `ecdsa-sha2-nistp256` key
- **WHEN** the checker runs under profile `nist`
- **THEN** it reports `ecdsa-sha2-nistp256` from `~/keys/github.pub` as a user key with rating `yellow`, and it does not open `~/keys/github`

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
