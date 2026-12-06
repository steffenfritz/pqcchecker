# opensmtpd-checker Specification

## Purpose

Inspects the local OpenSMTPD configuration by parsing `smtpd.conf` without running `smtpd`, and reports per listener and relay the TLS mode, protocol versions, cipher suites, the libtls default groups and certificates, with the post-quantum readiness of each.

## Requirements

### Requirement: smtpd.conf parsing
The checker SHALL read `smtpd.conf` and its `include` files itself and SHALL NOT run `smtpd`. It SHALL handle comments, backslash line continuation, quoted strings, macros and absolute `include` paths, and SHALL report a line it cannot interpret as one `info` finding with file and line.

#### Scenario: Macro in a listen line
- **GIVEN** `smtpd.conf` defines `ext = "em0"` and contains `listen on $ext tls pki mx`
- **WHEN** the checker runs
- **THEN** it reports the endpoint `listen on em0`

#### Scenario: Included file
- **GIVEN** `smtpd.conf` contains `include "/etc/mail/tls.conf"` and that file defines `pki mx cert "/etc/ssl/mx.crt"`
- **WHEN** a listener uses `pki mx`
- **THEN** the certificate `/etc/ssl/mx.crt` is rated for that listener

#### Scenario: Undefined macro
- **GIVEN** a `listen on $nothere tls` line and no macro `nothere`
- **WHEN** the checker runs
- **THEN** it reports one `info` finding with the file and line and continues with the next line

### Requirement: OpenSMTPD endpoints
The checker SHALL treat each `listen on` line except `listen on socket` as a server endpoint and each `action … relay` as a client endpoint. Other actions SHALL NOT be endpoints.

#### Scenario: OpenBSD default configuration
- **GIVEN** the OpenBSD default `smtpd.conf` with `listen on socket`, `listen on lo0`, `action "local_mail" mbox` and `action "outbound" relay`
- **WHEN** the checker runs
- **THEN** it reports the endpoints `listen on lo0` and `action "outbound"` and no others

### Requirement: OpenSMTPD TLS mode
The checker SHALL derive each endpoint's TLS mode: for listeners `tls` (STARTTLS offered), `tls-require` (STARTTLS required), `smtps` (implicit TLS) or none; for relays opportunistic STARTTLS by default, required with `tls`, `smtp+tls://` or `smtps://`, and none with `smtp+notls://` or `lmtp://`. An endpoint without TLS SHALL get the red "TLS disabled" finding unless it only uses a loopback address, which SHALL get one `info` finding instead.

#### Scenario: Public listener without TLS under each profile
- **GIVEN** `listen on em0` without TLS options
- **WHEN** the checker runs under profile `nist`, `bsi` or `cnsa2`
- **THEN** it reports "TLS disabled" with rating `red` for `listen on em0` and no other TLS findings for it

#### Scenario: Loopback listener without TLS
- **GIVEN** `listen on lo0` without TLS options
- **WHEN** the checker runs
- **THEN** it reports one `info` finding "local only, no TLS" for `listen on lo0`

#### Scenario: Relay without TLS
- **GIVEN** `action "out" relay host "smtp+notls://mx.example.org"`
- **WHEN** the checker runs
- **THEN** it reports "TLS disabled" with rating `red` for `action "out"`

#### Scenario: Opportunistic relay
- **GIVEN** `action "outbound" relay`
- **WHEN** the checker runs
- **THEN** it rates the TLS settings of `action "outbound"` and names opportunistic STARTTLS in the reasons

#### Scenario: TLS listener without pki
- **GIVEN** `listen on em0 tls` without a `pki` option
- **WHEN** the checker runs
- **THEN** it reports one `info` finding that smtpd refuses this configuration and no TLS ratings for the listener

### Requirement: OpenSMTPD protocols and cipher suites
For each TLS endpoint the checker SHALL rate the protocol versions from its `protocols` value or the libtls default, the TLS 1.2 cipher suites from its `ciphers` value, else the global `smtp ciphers`, else the libtls default `secure`, and the library's default TLS 1.3 cipher suites.

#### Scenario: Defaults with LibreSSL
- **GIVEN** `listen on em0 tls pki mx` with no `protocols`, `ciphers` or `smtp ciphers`
- **WHEN** the checker runs with LibreSSL
- **THEN** it reports `TLSv1.2` and `TLSv1.3` and the TLS 1.2 suites of the libtls default `TLSv1.2+AEAD+ECDHE`, without DHE suites

#### Scenario: Global cipher setting
- **GIVEN** `smtp ciphers "ECDHE+AESGCM"` and a relay without `ciphers`
- **WHEN** the checker runs
- **THEN** the relay's TLS 1.2 suites are those of `ECDHE+AESGCM`

#### Scenario: Listener protocols
- **GIVEN** `listen on em0 smtps pki mx protocols "tlsv1.3"`
- **WHEN** the checker runs
- **THEN** it reports only `TLSv1.3` for the listener

### Requirement: OpenSMTPD TLS groups
The checker SHALL rate the libtls default groups for each TLS endpoint, since OpenSMTPD has no group setting, and SHALL report one post-quantum key exchange summary per TLS endpoint.

#### Scenario: LibreSSL 4.4 under each profile
- **GIVEN** a TLS listener and LibreSSL 4.4.0
- **WHEN** the checker runs under profile `nist`, `bsi` or `cnsa2`
- **THEN** it reports `X25519MLKEM768` first with configured state `no`, rated `green` under `nist` and `bsi` and `yellow` under `cnsa2`, and the summary says post-quantum key exchange is offered

#### Scenario: Older LibreSSL
- **GIVEN** a TLS listener and a LibreSSL version whose libtls default has no ML-KEM group
- **WHEN** the checker runs
- **THEN** the summary says no post-quantum key exchange is offered

#### Scenario: libtls on OpenSSL
- **GIVEN** a TLS listener and OpenSSL as the detected library
- **WHEN** the checker runs
- **THEN** it reports one `info` finding that the libtls default groups are unknown and the summary says the key exchange list is unknown

### Requirement: OpenSMTPD certificates
The checker SHALL rate the `cert` file of every `pki` used by a TLS endpoint and SHALL NOT open `key` files.

#### Scenario: Key file is never opened
- **GIVEN** `pki mx cert "/etc/ssl/mx.crt"` and `pki mx key "/etc/ssl/private/mx.key"` with mode `0000`
- **WHEN** the checker runs
- **THEN** it rates `/etc/ssl/mx.crt` and reports nothing for `/etc/ssl/private/mx.key`

#### Scenario: Two certificates for SNI
- **GIVEN** `listen on em0 tls pki a pki b`
- **WHEN** the checker runs
- **THEN** it rates the certificates of `a` and `b` for that listener

#### Scenario: Unreadable certificate
- **GIVEN** a `pki` certificate file that exists but cannot be read
- **WHEN** the checker runs
- **THEN** it reports `skipped` with the path and the reason `permission denied`

### Requirement: Missing installation and unreadable configuration
The checker SHALL report `not_found` when no `smtpd` exists or no configuration file exists, and `skipped` with the path and reason for an unreadable configuration or include file, without stopping.

#### Scenario: OpenSMTPD not installed
- **GIVEN** no `sbin/smtpd` in the known prefixes
- **WHEN** the checker runs
- **THEN** it reports `not_found` "OpenSMTPD (smtpd) not found"

#### Scenario: Configuration on Debian
- **GIVEN** `/usr/sbin/smtpd` and only `/etc/smtpd.conf`
- **WHEN** the checker runs
- **THEN** it reads `/etc/smtpd.conf`

#### Scenario: Unreadable smtpd.conf
- **GIVEN** `/etc/mail/smtpd.conf` exists but cannot be read
- **WHEN** the checker runs
- **THEN** it reports `skipped` with the path and the reason `permission denied`
