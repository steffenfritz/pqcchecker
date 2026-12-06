package tlsconf

import (
	"context"
	"regexp"
	"strings"

	"github.com/steffenfritz/pqcchecker/internal/checks"
	"github.com/steffenfritz/pqcchecker/internal/rules"
	"github.com/steffenfritz/pqcchecker/internal/sysenv"
)

// cipherStringChars is the allow-list for cipher strings passed to openssl
// (design D5): letters, digits and the operators and separators of the
// OpenSSL cipher list syntax. Anything else is never passed on.
var cipherStringChars = regexp.MustCompile(`^[A-Za-z0-9!+\-:,@=._ ]+$`)

// maxCipherString limits the length (Go regexps cannot count beyond 1000).
const maxCipherString = 1024

// cipherStringOK also rejects a leading "-", which openssl would parse as
// an option such as -engine.
func cipherStringOK(s string) bool {
	return len(s) <= maxCipherString && cipherStringChars.MatchString(s) && !strings.HasPrefix(s, "-")
}

// CipherString expands an OpenSSL cipher string (e.g. Postfix
// tls_high_cipherlist, Dovecot ssl_cipher_list, OpenSMTPD ciphers) through
// the library and reports one cipher finding per TLS 1.2 (or older) suite.
// TLS 1.3 suites are not selected by cipher strings; see TLS13Suites.
func (r Rater) CipherString(ctx context.Context, w Where, s string) []checks.Finding {
	if !cipherStringOK(s) {
		return []checks.Finding{w.info(rules.Cipher, "", "unparsable cipher string (not passed to openssl)")}
	}
	l := r.Lib
	if !l.Known() || l.run == nil {
		return []checks.Finding{w.info(rules.Cipher, s, "cipher string not expanded: "+l.String())}
	}
	args := []string{"ciphers", "-v", s}
	if l.Kind == OpenSSL {
		args = []string{"ciphers", "-s", "-v", s}
	}
	out, stderr, err := l.run(ctx, "/"+l.Prog, args...)
	if err != nil {
		return []checks.Finding{w.info(rules.Cipher, s, "cipher string not expanded: openssl ciphers: "+sysenv.Describe(err, stderr))}
	}
	var fs []checks.Finding
	for _, c := range parseCipherList(out) {
		if c.proto == "TLSv1.3" {
			continue
		}
		fs = append(fs, r.rate(w, rules.TLSCipher, c.name, 0, checks.Yes, checks.Yes))
	}
	if len(fs) == 0 {
		fs = append(fs, w.info(rules.Cipher, s, "cipher string selects no TLS 1.2 cipher suite"))
	}
	return fs
}

// TLS13Suites reports the TLS 1.3 cipher suites: the configured list, or,
// if it is empty, the library's default suites (configured state no).
func (r Rater) TLS13Suites(w Where, configured []string) []checks.Finding {
	names := configured
	if len(names) == 0 {
		w.Configured = checks.No
		names = r.Lib.tls13
		if len(names) == 0 {
			return []checks.Finding{w.info(rules.Cipher, "", "default TLS 1.3 cipher suites unknown: "+r.Lib.String())}
		}
	}
	var fs []checks.Finding
	for _, n := range names {
		sup := r.Lib.SupportsCipher(n)
		eff := checks.Yes
		if sup == checks.No {
			eff = checks.No
		}
		fs = append(fs, r.rate(w, rules.TLSCipher, n, 0, sup, eff))
	}
	return fs
}

// LibtlsCiphers returns the cipher string libtls uses for value, following
// tls_config_set_ciphers() in libtls/tls_config.c 1.75: the keywords
// "secure"/"default" (also the libtls default for an empty value),
// "compat", "legacy" and "all"/"insecure" stand for fixed strings; any
// other value is used as is.
func LibtlsCiphers(value string) string {
	switch strings.ToLower(value) {
	case "", "secure", "default":
		return "TLSv1.3:TLSv1.2+AEAD+ECDHE:TLSv1.2+AEAD+DHE"
	case "compat":
		return "HIGH:!aNULL"
	case "legacy":
		return "HIGH:MEDIUM:!aNULL"
	case "all", "insecure":
		return "ALL:!aNULL:!eNULL"
	}
	return value
}
