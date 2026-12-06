# tls-foundation Specification

## Purpose

Shared TLS logic for checkers of TLS-speaking servers: detects the TLS library that belongs to a server and what it supports and uses by default, and rates TLS groups, cipher suites, protocol versions and certificates, including a per-endpoint summary of whether a post-quantum key exchange is offered.

## Requirements

### Requirement: TLS library detection
The foundation SHALL identify the TLS library that belongs to a given server binary as OpenSSL or LibreSSL with its version, preferring the `openssl` program under the server's install prefix and falling back to the base system's program. It SHALL record whether the match was made by prefix or assumed by fallback.

#### Scenario: Server and library from the same prefix
- **GIVEN** a server at `/usr/local/sbin/postfix` and `/usr/local/bin/openssl` printing `OpenSSL 3.5.4`
- **WHEN** the library is detected
- **THEN** the result is OpenSSL 3.5.4, matched by prefix

#### Scenario: Fallback to the base system
- **GIVEN** a server at `/opt/homebrew/sbin/dovecot`, no `openssl` under `/opt/homebrew`, and `/usr/bin/openssl` printing `LibreSSL 3.3.6`
- **WHEN** the library is detected
- **THEN** the result is LibreSSL 3.3.6, marked as assumed

#### Scenario: No openssl program
- **GIVEN** no `openssl` program exists under any known prefix
- **WHEN** the library is detected
- **THEN** the library is unknown, and all supported states derived from it are `unknown`

#### Scenario: openssl program fails
- **GIVEN** `openssl version` exits with an error or times out
- **WHEN** the library is detected
- **THEN** the library is unknown, and the error is available as a reason for an `info` finding

### Requirement: Supported groups and cipher suites
The foundation SHALL determine the TLS groups and cipher suites the library supports by running the library's program first, and SHALL fall back to the rule database's feature versions for the library when the program cannot list them.

#### Scenario: OpenSSL lists groups
- **GIVEN** OpenSSL 3.5 whose group listing contains `X25519MLKEM768`
- **WHEN** a configured group `X25519MLKEM768` is rated
- **THEN** its supported state is `yes`

#### Scenario: LibreSSL without group listing
- **GIVEN** LibreSSL whose version is below the rule database's minimum version for `mlkem768-x25519`
- **WHEN** a configured group `X25519MLKEM768` is rated
- **THEN** its supported state is `no`

### Requirement: Cipher string expansion
The foundation SHALL expand an OpenSSL cipher string into TLS 1.2 cipher suite findings by passing it to the library's program as a single argument without a shell, and SHALL refuse strings that contain characters outside the allowed set or exceed 1024 characters.

#### Scenario: Expanded cipher string
- **GIVEN** the cipher string `ECDHE+AESGCM:!aNULL` and an OpenSSL that expands it to `ECDHE-ECDSA-AES256-GCM-SHA384` and `ECDHE-RSA-AES128-GCM-SHA256`
- **WHEN** the cipher string is rated under profile `nist`
- **THEN** there is one `cipher` finding per suite, rated through context `tls-cipher`, with effective state `yes`

#### Scenario: Rejected cipher string
- **GIVEN** the cipher string `HIGH;rm -rf /`
- **WHEN** the cipher string is rated
- **THEN** no program is run, and one `info` finding reports an unparsable cipher string

#### Scenario: Weak suite under each profile
- **GIVEN** a cipher string that expands to `DES-CBC3-SHA`
- **WHEN** it is rated under `nist`, `bsi` and `cnsa2`
- **THEN** the suite is `red` under all three profiles

### Requirement: Protocol versions
The foundation SHALL parse protocol settings in the Postfix, Dovecot and libtls syntaxes into the set of enabled SSL/TLS versions and SHALL report one `protocol` finding per enabled version, rated through context `tls-version`.

#### Scenario: Postfix minimum version
- **GIVEN** the Postfix setting `>=TLSv1.2`
- **WHEN** the protocols are parsed for a library that supports TLS 1.2 and TLS 1.3
- **THEN** the enabled versions are `TLSv1.2` and `TLSv1.3`

#### Scenario: Postfix exclusion list
- **GIVEN** the Postfix setting `!SSLv2, !SSLv3, !TLSv1, !TLSv1.1`
- **WHEN** the protocols are parsed for a library that supports TLS 1.0 to 1.3
- **THEN** the enabled versions are `TLSv1.2` and `TLSv1.3`

#### Scenario: Dovecot minimum version
- **GIVEN** the Dovecot setting `ssl_min_protocol = TLSv1.3`
- **WHEN** the protocols are parsed
- **THEN** the only enabled version is `TLSv1.3`

#### Scenario: libtls keyword
- **GIVEN** the OpenSMTPD setting `protocols "secure"` and a LibreSSL version whose `secure` means TLS 1.2 and TLS 1.3
- **WHEN** the protocols are parsed
- **THEN** the enabled versions are `TLSv1.2` and `TLSv1.3`

#### Scenario: Legacy version enabled
- **GIVEN** the enabled versions include `TLSv1`
- **WHEN** they are rated under `nist`, `bsi` and `cnsa2`
- **THEN** `TLSv1` is `red` under all three profiles

#### Scenario: Unknown protocol keyword
- **GIVEN** a protocol setting with a keyword the parser does not know
- **WHEN** the protocols are parsed
- **THEN** one `info` finding names the keyword and the enabled versions are unknown

### Requirement: Effective TLS groups
The foundation SHALL report one `kex` finding per effective TLS group: the configured groups in their configured order with configured state `yes`, or, when no groups are configured, the library's default groups from the rule database with configured state `no`.

#### Scenario: Configured groups
- **GIVEN** the configured groups `X25519MLKEM768:X25519:prime256v1`
- **WHEN** they are rated under profile `nist`
- **THEN** `X25519MLKEM768` is `green` and `X25519` and `prime256v1` are `yellow`, all with configured state `yes`

#### Scenario: Configured groups under cnsa2
- **GIVEN** the configured groups `X25519MLKEM768:X25519`
- **WHEN** they are rated under profile `cnsa2`
- **THEN** `X25519MLKEM768` is `yellow` and `X25519` is `red`

#### Scenario: Library default groups
- **GIVEN** no configured groups and an OpenSSL version for which the rule database lists default groups starting with `X25519MLKEM768`
- **WHEN** the effective groups are rated
- **THEN** the findings list the default groups with configured state `no` and effective state `yes`

#### Scenario: OpenSSL 3.5 group list syntax
- **GIVEN** OpenSSL 4.1 and the configured groups `?*SecP384r1MLKEM1024 / DEFAULT:-ffdhe2048`
- **WHEN** the effective groups are rated
- **THEN** the findings list `SecP384r1MLKEM1024` followed by the OpenSSL 4.x default groups without `ffdhe2048`, and no finding contains `?`, `*`, `/` or `DEFAULT` as a group name

#### Scenario: Ignorable group not supported
- **GIVEN** the configured groups `?X25519MLKEM768:X25519` and a library that does not support `X25519MLKEM768`
- **WHEN** the effective groups are rated
- **THEN** `X25519MLKEM768` is reported with supported state `no` and effective state `no`, and `X25519` with effective state `yes`

#### Scenario: Unknown default groups
- **GIVEN** no configured groups and a library version for which the rule database lists no default groups
- **WHEN** the effective groups are rated
- **THEN** one `info` finding states that the default groups are unknown

### Requirement: Post-quantum key exchange summary
The foundation SHALL produce one summary finding per TLS endpoint stating whether a post-quantum key exchange is offered, which requires TLS 1.3 to be enabled, at least one effective group marked post-quantum, and library support for that group.

#### Scenario: Hybrid group offered
- **GIVEN** TLS 1.3 is enabled and the effective groups contain `X25519MLKEM768`, which the library supports
- **WHEN** the summary is produced under profile `bsi`
- **THEN** the summary is `green` and says that a post-quantum key exchange is offered

#### Scenario: TLS 1.3 disabled
- **GIVEN** the effective groups contain `X25519MLKEM768` but only TLS 1.2 is enabled
- **WHEN** the summary is produced
- **THEN** the summary is not `green`, says that TLS 1.3 is required for the post-quantum group, and carries a remediation hint

#### Scenario: Library too old
- **GIVEN** the configured groups contain `X25519MLKEM768` and the library does not support it
- **WHEN** the summary is produced
- **THEN** the summary says that the library does not support the post-quantum group

### Requirement: Certificate inspection
The foundation SHALL report, for each certificate in a referenced PEM file, one `key` finding (public key algorithm and size, context `x509-key`) and one `signature` finding (signature algorithm, context `x509-sig`), and SHALL never retain, output or pass on private key blocks contained in the same file.

#### Scenario: RSA certificate
- **GIVEN** a PEM file with a leaf certificate holding a 2048-bit RSA key signed with `sha256WithRSAEncryption`
- **WHEN** the certificates are inspected under profile `bsi`
- **THEN** the key finding is `rsaEncryption` with key size 2048 and rating `red`, and the signature finding is `sha256WithRSAEncryption`

#### Scenario: File with private key and certificate chain
- **GIVEN** a PEM file containing a `PRIVATE KEY` block followed by two certificates
- **WHEN** the certificates are inspected
- **THEN** there are findings for two certificates, marked `#1` and `#2`, and no finding or error message contains bytes of the private key block

#### Scenario: Unknown key algorithm
- **GIVEN** a certificate whose public key algorithm OID is not known to the tool
- **WHEN** the certificates are inspected
- **THEN** the key finding names the OID in dotted form with rating `info`

#### Scenario: Missing certificate file
- **GIVEN** a config references a certificate file that does not exist
- **WHEN** the certificates are inspected
- **THEN** one finding with outcome `not_found` names the path

#### Scenario: Unreadable certificate file
- **GIVEN** a certificate file that the invoking user may not read
- **WHEN** the certificates are inspected
- **THEN** one finding with outcome `skipped` and reason `permission denied` names the path

#### Scenario: Oversized or special file
- **GIVEN** a referenced certificate path that is a FIFO or larger than 1 MiB
- **WHEN** the certificates are inspected
- **THEN** the file is not read, and one `info` finding names the path and the reason

### Requirement: Safe program execution for TLS
The foundation SHALL run only the `openssl` program found under a known install prefix, by absolute path, without a shell, with a fixed environment, a timeout, and only the subcommands `version`, `list` and `ciphers`.

#### Scenario: openssl only in PATH
- **GIVEN** `openssl` exists only in a directory listed in `$PATH` but not under a known prefix
- **WHEN** the library is detected
- **THEN** that program is not run and the library is unknown

#### Scenario: Timeout
- **GIVEN** `openssl ciphers` does not finish within the timeout
- **WHEN** a cipher string is expanded
- **THEN** one `info` finding reports the timeout, and other findings of the checker are still produced

### Requirement: Hexadecimal Postfix protocol bounds
The Postfix protocol parser SHALL accept hexadecimal versions in `>=` and `<=` bounds, with or without leading `0` or `0x`, and SHALL ignore a bound whose hexadecimal version is newer than TLS 1.3, as Postfix does when OpenSSL cannot set it.

#### Scenario: Hexadecimal lower bound
- **GIVEN** the Postfix setting `>=0x0303`
- **WHEN** the protocols are parsed for a library that supports TLS 1.0 to 1.3
- **THEN** the enabled versions are `TLSv1.2` and `TLSv1.3`

#### Scenario: Short hexadecimal form
- **GIVEN** the Postfix setting `>=301, <=0302`
- **WHEN** the protocols are parsed
- **THEN** the enabled versions are `TLSv1` and `TLSv1.1`

#### Scenario: Future version bound
- **GIVEN** the Postfix setting `>=TLSv1.2, <=0305`
- **WHEN** the protocols are parsed for a library that supports TLS 1.0 to 1.3
- **THEN** the enabled versions are `TLSv1.2` and `TLSv1.3`

### Requirement: libtls default groups
The foundation SHALL rate the libtls default groups of the detected LibreSSL version from the rule database with configured state `no`, and SHALL report one `info` finding when they are unknown, including for libtls on OpenSSL.

#### Scenario: LibreSSL with libtls defaults
- **GIVEN** LibreSSL 4.4.0
- **WHEN** the libtls default groups are rated
- **THEN** the findings list `X25519MLKEM768`, `x25519`, `secp256r1` and `secp384r1` in that order with configured state `no`

#### Scenario: libtls on OpenSSL
- **GIVEN** OpenSSL as the detected library
- **WHEN** the libtls default groups are rated
- **THEN** one `info` finding states that the libtls default groups are unknown
