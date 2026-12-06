# postfix-checker Specification

## Purpose

Inspects the local Postfix configuration through `postconf` and reports, per SMTP endpoint, the TLS security level, protocol versions, cipher suites, key exchange groups and server certificates, with the post-quantum readiness of each.

## Requirements

### Requirement: Postfix endpoints
The checker SHALL report the SMTP server, the SMTP client, and each `master.cf` smtpd service with TLS overrides as separate endpoints, using the values Postfix itself resolves through `postconf`, with `master.cf` overrides applied on top of `main.cf`.

#### Scenario: Submission service with an override
- **GIVEN** `main.cf` leaves `smtpd_tls_security_level` at `may` and `master.cf` sets `-o smtpd_tls_security_level=encrypt` for `submission/inet`
- **WHEN** the checker runs
- **THEN** there are findings for the endpoints "Postfix SMTP server (main.cf defaults)" and "Postfix submission/inet", and the submission endpoint uses the mandatory protocol and cipher settings

#### Scenario: No master.cf overrides
- **GIVEN** `postconf -P` prints no TLS-related override
- **WHEN** the checker runs
- **THEN** the endpoints are exactly the SMTP server and the SMTP client

### Requirement: TLS security level
The checker SHALL determine each endpoint's security level from the `*_tls_security_level` parameter, falling back to the obsolete `*_use_tls`/`*_enforce_tls` parameters when it is empty, and SHALL report an endpoint with level `none` as one red "TLS disabled" finding without further TLS findings.

#### Scenario: Postfix default without TLS
- **GIVEN** `smtpd_tls_security_level` is empty and `smtpd_use_tls` is `no`
- **WHEN** the checker runs under `nist`, `bsi` and `cnsa2`
- **THEN** the SMTP server endpoint has one finding with algorithm `none`, component `protocol`, rating `red` and a reason saying that TLS is disabled

#### Scenario: Obsolete parameter enables TLS
- **GIVEN** `smtpd_tls_security_level` is empty and `smtpd_use_tls` is `yes`
- **WHEN** the checker runs
- **THEN** the SMTP server endpoint is rated with the opportunistic settings

#### Scenario: TLS wanted but no certificate
- **GIVEN** `smtpd_tls_security_level = may` and no server certificate parameter is set
- **WHEN** the checker runs
- **THEN** an info finding says that Postfix cannot offer TLS without a certificate, the TLS settings are still rated, and no post-quantum summary is reported for that endpoint

### Requirement: Protocols and cipher suites by level
The checker SHALL rate the protocol versions and TLS 1.2 cipher suites that match the endpoint's level: the opportunistic parameters for `may`, the mandatory parameters for mandatory levels, with the exclusion lists applied to the cipher grade's cipher list. It SHALL rate the library's default TLS 1.3 cipher suites.

#### Scenario: Opportunistic server on Postfix 3.2
- **GIVEN** `smtpd_tls_security_level = may`, `smtpd_tls_protocols = !SSLv2, !SSLv3`, `smtpd_tls_ciphers = medium` and `tls_medium_cipherlist = HIGH:MEDIUM:+RC4:@STRENGTH`
- **WHEN** the checker runs under `nist`
- **THEN** `TLSv1` and `TLSv1.1` are reported `red`, and the cipher string `HIGH:MEDIUM:+RC4:@STRENGTH` is expanded through the TLS library

#### Scenario: Exclusions
- **GIVEN** `smtpd_tls_ciphers = high`, `tls_high_cipherlist = HIGH:@STRENGTH` and `smtpd_tls_exclude_ciphers = aNULL, kRSA+aRSA`
- **WHEN** the checker expands the cipher list
- **THEN** the cipher string passed to the library is `HIGH:@STRENGTH:!aNULL:!kRSA+aRSA`

#### Scenario: Mandatory client
- **GIVEN** `smtp_tls_security_level = verify` and `smtp_tls_mandatory_protocols = >=TLSv1.2`
- **WHEN** the checker runs
- **THEN** the SMTP client endpoint reports only `TLSv1.2` and `TLSv1.3`

### Requirement: Postfix TLS groups
The checker SHALL rate `tls_eecdh_auto_curves` followed by `tls_ffdhe_auto_groups` as the endpoint's TLS groups, and SHALL use the library default with an info finding about OpenSSL configuration when both are empty.

#### Scenario: Postfix default groups with OpenSSL 3.5
- **GIVEN** `postconf -x` prints a `tls_eecdh_auto_curves` value containing `X25519MLKEM768` and the library is OpenSSL 3.5 with TLS 1.3 enabled
- **WHEN** the checker runs under `bsi`
- **THEN** `X25519MLKEM768` is reported `green` and the endpoint's summary says that a post-quantum key exchange is offered

#### Scenario: Classical groups only
- **GIVEN** `tls_eecdh_auto_curves = X25519 X448 prime256v1 secp521r1 secp384r1` and `tls_ffdhe_auto_groups` is unknown to this Postfix version
- **WHEN** the checker runs under `cnsa2`
- **THEN** `X25519` and `prime256v1` are `red`, `secp384r1` is `yellow`, and the summary says that no post-quantum key exchange is offered

#### Scenario: Groups left to OpenSSL
- **GIVEN** `tls_eecdh_auto_curves` and `tls_ffdhe_auto_groups` are both empty
- **WHEN** the checker runs
- **THEN** the library's default groups are reported with configured state `no`, and an info finding says that an OpenSSL configuration may override them

### Requirement: Server certificates
The checker SHALL inspect every distinct file named by `smtpd_tls_cert_file`, `smtpd_tls_eccert_file`, `smtpd_tls_dcert_file` and `smtpd_tls_chain_files` for server endpoints whose level is not `none`, and SHALL never read the files named by the key parameters.

#### Scenario: RSA and ECDSA certificates
- **GIVEN** `smtpd_tls_cert_file` and `smtpd_tls_eccert_file` name an RSA 2048 and an ECDSA P-256 certificate
- **WHEN** the checker runs under `bsi`
- **THEN** the RSA key is reported `red` and the ECDSA key `yellow`

#### Scenario: Key file is never opened
- **GIVEN** `smtpd_tls_key_file` names a file with mode `0000`
- **WHEN** the checker runs
- **THEN** that file is not opened and no finding names it

#### Scenario: Unreadable certificate
- **GIVEN** a certificate file the invoking user may not read
- **WHEN** the checker runs as a normal user
- **THEN** a finding with outcome `skipped` and reason `permission denied` names that file

### Requirement: Missing installation and failing postconf
The checker SHALL report a missing Postfix as one `not_found` finding, a failing or timing-out `postconf` as one `skipped` finding with the reason, and SHALL treat `unknown parameter` warnings as absent parameters.

#### Scenario: Postfix not installed
- **GIVEN** no `postconf` program exists under any known prefix
- **WHEN** the checker runs
- **THEN** it reports one `not_found` finding and nothing else

#### Scenario: postconf times out
- **GIVEN** `postconf` does not finish within the timeout
- **WHEN** the checker runs
- **THEN** it reports one `skipped` finding whose reason names the timeout

#### Scenario: Unknown parameter on old Postfix
- **GIVEN** `postconf -x` warns `smtpd_tls_chain_files: unknown parameter`
- **WHEN** the checker runs
- **THEN** the other parameters are used, and no finding reports the warning as a problem

### Requirement: Safe program execution for Postfix
The checker SHALL run only the `postconf` program found under a known install prefix, by absolute path, without a shell, with the read-only options `-h`, `-x`, `-n` and `-P` and parameter names chosen by the checker.

#### Scenario: Only fixed options
- **WHEN** the checker runs
- **THEN** every `postconf` invocation uses only the options `-h`, `-x`, `-n` or `-P` and parameter names from the checker's fixed list
