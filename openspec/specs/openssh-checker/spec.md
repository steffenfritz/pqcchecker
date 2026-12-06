# openssh-checker Specification

## Purpose

Inspects the local OpenSSH server and client configuration, host keys and the invoking user's keys, and reports the post-quantum readiness of every algorithm and key found.

## Requirements

### Requirement: Server algorithms
The checker SHALL report one finding per algorithm in the server's effective `KexAlgorithms`, `Ciphers`, `MACs`, `HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms` and `CASignatureAlgorithms`, rated through the rule database in the matching context, with the effective state `yes`.

#### Scenario: Server offers hybrid ML-KEM
- **GIVEN** the effective server configuration lists `mlkem768x25519-sha256,curve25519-sha256` as key exchange
- **WHEN** the checker runs under profile `nist`
- **THEN** it reports `mlkem768x25519-sha256` as `green` and `curve25519-sha256` as `yellow`, both with component `kex` and effective state `yes`

#### Scenario: Rating under profile cnsa2
- **GIVEN** the same configuration
- **WHEN** the checker runs under profile `cnsa2`
- **THEN** it reports `mlkem768x25519-sha256` as `yellow`

#### Scenario: Unknown algorithm name
- **GIVEN** the effective configuration lists a name that is not in the rule database
- **WHEN** the checker runs
- **THEN** it reports that name with rating `info` and does not drop it

### Requirement: Client algorithms
The checker SHALL report the client's effective algorithms in the same way as the server's, for connections that match no host-specific configuration.

#### Scenario: Client defaults
- **GIVEN** the effective client configuration lists `sntrup761x25519-sha512` as key exchange
- **WHEN** the checker runs under profile `bsi`
- **THEN** it reports `sntrup761x25519-sha512` for the client side as `yellow`

### Requirement: Supported state
Each algorithm finding SHALL state whether the installed OpenSSH supports the algorithm. If support cannot be determined, the supported state SHALL be `unknown`.

#### Scenario: Algorithm not supported by the installed version
- **GIVEN** `KexAlgorithms` explicitly lists `mlkem768x25519-sha256` and the installed OpenSSH does not list it as supported
- **WHEN** the checker runs
- **THEN** the finding for `mlkem768x25519-sha256` has supported state `no`

### Requirement: Configured state
Each algorithm finding SHALL state whether its directive is set explicitly in the global section of the configuration (including included files) or comes from the built-in default.

#### Scenario: Built-in default
- **GIVEN** `sshd_config` does not set `KexAlgorithms`
- **WHEN** the checker reports the server's key exchange algorithms
- **THEN** their configured state is `no`

#### Scenario: Directive in an included file
- **GIVEN** `sshd_config` contains `Include /etc/ssh/sshd_config.d/*.conf` and one of those files sets `Ciphers`
- **WHEN** the checker reports the server's ciphers
- **THEN** their configured state is `yes`, and the finding names the file that sets the directive

### Requirement: Fallback without effective server configuration
When the effective server configuration cannot be obtained, the checker SHALL report a `skipped` finding with the reason, then report the explicitly configured algorithms with effective state `unknown`, and an `info` finding for each directive left at its built-in default.

#### Scenario: Not running as root
- **GIVEN** obtaining the effective server configuration fails because the host keys are not readable
- **AND** `sshd_config` sets `KexAlgorithms mlkem768x25519-sha256,curve25519-sha256` and does not set `Ciphers`
- **WHEN** the checker runs
- **THEN** it reports a `skipped` finding for the effective server configuration, both key exchange algorithms with configured state `yes` and effective state `unknown`, and an `info` finding that `Ciphers` uses the built-in default, which needs root to determine

#### Scenario: Directive with a modifier
- **GIVEN** the effective configuration is unavailable and `sshd_config` sets `KexAlgorithms +sntrup761x25519-sha512`
- **WHEN** the checker runs
- **THEN** it reports `sntrup761x25519-sha512` with configured state `yes`, and an `info` finding that the rest of the list comes from the built-in default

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
- **WHEN** the checker runs
- **THEN** the server summary is `yellow`, states that no post-quantum key exchange is offered, and its hint names the algorithm to add

#### Scenario: Effective list unknown
- **GIVEN** the effective server configuration is unavailable and `KexAlgorithms` is not set explicitly
- **WHEN** the checker runs
- **THEN** the server summary is `info` with a reason that the key exchange list is unknown

### Requirement: Host keys
The checker SHALL report the type and size of each server host key from its public key file. It SHALL use the host keys named in the effective server configuration and otherwise the `ssh_host_*_key.pub` files in the configuration directory.

#### Scenario: RSA host key
- **GIVEN** a host key `ssh_host_rsa_key.pub` with a 3072-bit RSA key
- **WHEN** the checker runs
- **THEN** it reports a finding with component `key`, algorithm `ssh-rsa`, key size 3072, rating `yellow` and the path of the `.pub` file

#### Scenario: Hybrid post-quantum host key
- **GIVEN** a host key of type `ssh-mldsa44-ed25519`
- **WHEN** the checker runs under profile `nist`
- **THEN** it reports that key as `green`

### Requirement: User keys
The checker SHALL report the type and size of the invoking user's public keys in `~/.ssh/*.pub` and of each key in `~/.ssh/authorized_keys`, with the file path and line number. It SHALL NOT inspect other users' files.

#### Scenario: Weak key in authorized_keys
- **GIVEN** line 3 of `~/.ssh/authorized_keys` holds a 1024-bit RSA key with options and a comment
- **WHEN** the checker runs
- **THEN** it reports `ssh-rsa` with key size 1024, rating `red`, the path and line 3, and the finding contains neither the options nor the comment

#### Scenario: Running as root
- **WHEN** the checker runs as root
- **THEN** it inspects only root's own `~/.ssh` and no other home directories

### Requirement: No private key material
The checker SHALL read only public key files and `authorized_keys`. It SHALL NOT open private key files, and findings SHALL NOT contain key comments, `authorized_keys` options or key data.

#### Scenario: Private key next to the public key
- **GIVEN** `~/.ssh/id_ed25519` and `~/.ssh/id_ed25519.pub` exist
- **WHEN** the checker runs
- **THEN** it reads only `id_ed25519.pub`

### Requirement: Missing installation and unreadable files
The checker SHALL report `not_found` when no OpenSSH server or client is installed, and `skipped` with the path and the reason `permission denied` for files it cannot read. Neither SHALL stop the checker.

#### Scenario: No SSH server installed
- **GIVEN** no `sshd` program exists in the known locations
- **WHEN** the checker runs
- **THEN** it reports a `not_found` finding for the server, rated `info`, and still checks the client and user keys

#### Scenario: Unreadable authorized_keys
- **GIVEN** `~/.ssh/authorized_keys` exists but cannot be read
- **WHEN** the checker runs
- **THEN** it reports a `skipped` finding with that path and the reason `permission denied`

### Requirement: Safe program execution
The checker SHALL run only `sshd` and `ssh` from fixed system locations, only with the read-only options `-T`, `-G`, `-Q` and `-V`, without a shell, with a timeout and a fixed locale. A failing or timed-out program SHALL lead to the fallback or a `skipped` finding, never to a crash.

#### Scenario: Program hangs
- **GIVEN** a program does not finish within the timeout
- **WHEN** the checker runs
- **THEN** it stops the program and reports a `skipped` finding naming the program and the timeout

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
