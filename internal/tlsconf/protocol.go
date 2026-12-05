package tlsconf

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/steffenfritz/pqcchecker/internal/checks"
	"github.com/steffenfritz/pqcchecker/internal/rules"
)

// Versions lists the SSL/TLS protocol versions in ascending order, spelled
// as in the rule database (context tls-version).
var Versions = []string{"SSLv2", "SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"}

// versionIndex accepts the spellings used by Postfix, Dovecot and libtls.
func versionIndex(s string) int {
	switch strings.ToLower(s) {
	case "sslv2":
		return 0
	case "sslv3":
		return 1
	case "tlsv1", "tlsv1.0":
		return 2
	case "tlsv1.1":
		return 3
	case "tlsv1.2":
		return 4
	case "tlsv1.3":
		return 5
	}
	return -1
}

// SupportedVersions returns the protocol versions the library can
// negotiate. For an unknown library it assumes TLS 1.0 to 1.3, so that a
// configuration that allows old versions is still reported.
func (l *Library) SupportedVersions() []string {
	switch {
	case l.Kind == OpenSSL && rules.CompareVersions(l.Version, "1.1.1") >= 0:
		return Versions[2:]
	case l.Kind == OpenSSL:
		return Versions[2:5]
	case l.Kind == LibreSSL && rules.CompareVersions(l.Version, "3.2.0") >= 0:
		return Versions[2:]
	case l.Kind == LibreSSL:
		return Versions[2:5]
	}
	return Versions[2:]
}

// SupportsVersion says whether the library can negotiate the version.
// SSLv2 and SSLv3 are compiled out of every library version the tool
// knows.
func (l *Library) SupportsVersion(v string) checks.Tristate {
	if slices.Contains(l.SupportedVersions(), v) {
		if !l.Known() {
			return checks.Unknown
		}
		return checks.Yes
	}
	if v == "SSLv2" || v == "SSLv3" || l.Known() {
		return checks.No
	}
	return checks.Unknown
}

// ParsePostfixProtocols parses smtpd_tls_protocols and friends:
// ">=TLSv1.2", "<=TLSv1.3" (also hex: ">=0x0303"), exclusions
// "!SSLv2, !SSLv3", or plain lists,
// separated by commas, colons or whitespace. An empty value enables every
// version in universe.
func ParsePostfixProtocols(value string, universe []string) ([]string, error) {
	lo, hi := 0, len(Versions)-1
	var include, exclude []int
	for tok := range strings.FieldsFuncSeq(value, func(r rune) bool { return r == ',' || r == ':' || r == ' ' || r == '\t' }) {
		var set *[]int
		switch {
		case strings.HasPrefix(tok, ">="), strings.HasPrefix(tok, "<="):
			i, ok := boundIndex(tok[2:])
			switch {
			case !ok:
				return nil, fmt.Errorf("unknown protocol %q", tok)
			case i >= len(Versions): // newer than TLS 1.3: Postfix cannot set it either
			case tok[0] == '>':
				lo = max(lo, i)
			default:
				hi = min(hi, i)
			}
			continue
		case strings.HasPrefix(tok, "!"):
			set, tok = &exclude, tok[1:]
		default:
			set = &include
		}
		i := versionIndex(tok)
		if i < 0 {
			return nil, fmt.Errorf("unknown protocol %q", tok)
		}
		*set = append(*set, i)
	}
	if len(include) > 0 {
		// Explicitly listed versions are kept even if the library lacks
		// them, so the report shows them as not supported.
		universe = Versions
	}
	return pick(universe, func(i int) bool {
		return i >= lo && i <= hi && (len(include) == 0 || slices.Contains(include, i)) && !slices.Contains(exclude, i)
	}), nil
}

// boundIndex parses a Postfix >=/<= bound: a protocol name or, since
// Postfix 3.6, a hex version such as 0303, 303 or 0x0303 (TLS 1.2). A hex
// version newer than TLS 1.3 returns an index past the end of Versions.
func boundIndex(s string) (int, bool) {
	if i := versionIndex(s); i >= 0 {
		return i, true
	}
	h := strings.TrimPrefix(strings.ToLower(s), "0x")
	n, err := strconv.ParseUint(h, 16, 16)
	if err != nil || n < 0x300 {
		return 0, false
	}
	return min(int(n-0x300)+1, len(Versions)), true // 0x300 = SSLv3 = index 1
}

// ParseDovecotMinProtocol parses ssl_min_protocol: a version, "ANY" (every
// version the library supports) or "LATEST" (only the newest one).
func ParseDovecotMinProtocol(value string, universe []string) ([]string, error) {
	v := strings.TrimSpace(value)
	switch strings.ToUpper(v) {
	case "", "ANY":
		return pick(universe, func(int) bool { return true }), nil
	case "LATEST":
		if len(universe) == 0 {
			return nil, nil
		}
		return universe[len(universe)-1:], nil
	}
	lo := versionIndex(v)
	if lo < 0 {
		return nil, fmt.Errorf("unknown protocol %q", v)
	}
	return pick(universe, func(i int) bool { return i >= lo }), nil
}

// ParseLibtlsProtocols parses the protocols value of libtls users such as
// OpenSMTPD, following tls_config_parse_protocols(3): comma or colon
// separated "tlsv1.0" … "tlsv1.3", "tlsv1" (TLS 1.2 and 1.3), "all" and
// "legacy" (every supported version), "secure" and "default" (TLS 1.2 and
// 1.3), each optionally negated with "!" or "-".
func ParseLibtlsProtocols(value string, universe []string) ([]string, error) {
	keyword := map[string][]int{
		"tlsv1": {4, 5}, "secure": {4, 5}, "default": {4, 5},
		"all": {0, 1, 2, 3, 4, 5}, "legacy": {0, 1, 2, 3, 4, 5},
	}
	on := map[int]bool{} // enabled indexes into Versions
	var off []int
	seen := false
	for tok := range strings.FieldsFuncSeq(strings.ToLower(value), func(r rune) bool { return r == ',' || r == ':' || r == ' ' || r == '\t' }) {
		seen = true
		neg := strings.HasPrefix(tok, "!") || strings.HasPrefix(tok, "-")
		if neg {
			tok = tok[1:]
		}
		vs, isKeyword := keyword[tok]
		explicit := false
		if !isKeyword {
			i := versionIndex(tok)
			if i < 0 {
				return nil, fmt.Errorf("unknown protocol %q", tok)
			}
			vs, explicit = []int{i}, true
		}
		for _, i := range vs {
			switch {
			case neg:
				off = append(off, i)
			case explicit || slices.Contains(universe, Versions[i]):
				// Explicit versions are kept even if the library lacks
				// them; keywords expand only to supported versions.
				on[i] = true
			}
		}
	}
	if !seen { // empty value: libtls default
		for _, i := range keyword["default"] {
			on[i] = slices.Contains(universe, Versions[i])
		}
	}
	return pick(Versions, func(i int) bool { return on[i] && !slices.Contains(off, i) }), nil
}

// pick returns the versions of universe whose index in Versions satisfies
// keep, in ascending order.
func pick(universe []string, keep func(int) bool) []string {
	var out []string
	for i, v := range Versions {
		if keep(i) && slices.Contains(universe, v) {
			out = append(out, v)
		}
	}
	return out
}

// Protocols reports one protocol finding per enabled version. If parsing
// failed, it reports one info finding with the error instead.
func (r Rater) Protocols(w Where, enabled []string, err error) []checks.Finding {
	if err != nil {
		return []checks.Finding{w.info(rules.Protocol, "", "protocol versions unknown: "+err.Error())}
	}
	if len(enabled) == 0 {
		return []checks.Finding{w.info(rules.Protocol, "", "no protocol version enabled")}
	}
	var fs []checks.Finding
	for _, v := range enabled {
		sup := r.Lib.SupportsVersion(v)
		eff := checks.Yes
		if sup == checks.No {
			eff = checks.No
		}
		fs = append(fs, r.rate(w, rules.TLSVersion, v, 0, sup, eff))
	}
	return fs
}
