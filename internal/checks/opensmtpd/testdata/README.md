# Fixtures

- `openbsd-default.conf`: `etc/mail/smtpd.conf` 1.14 from the OpenBSD source tree, unchanged.
- `libressl-ciphers-all.txt`: `openssl ciphers -v ALL` of LibreSSL 3.3 (copy of the `tlsconf` fixture).
- `libressl-ciphers-secure.txt`, `libressl-ciphers-ecdhe-aesgcm.txt`: synthetic subsets of that output, standing in for `openssl ciphers -v` of the libtls default string and of `ECDHE+AESGCM`. Only the line format is real; no LibreSSL host was available.
