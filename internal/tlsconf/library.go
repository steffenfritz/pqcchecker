// Package tlsconf is the shared TLS foundation for checkers of TLS-speaking
// servers (mail, web): it detects the TLS library that belongs to a server,
// what that library supports and uses by default, and rates TLS groups,
// cipher suites, protocol versions and certificates through the rule
// database. It is not a checker itself; checkers call it with their parsed
// config values and get findings back.
//
// The only program it runs is openssl (OpenSSL or LibreSSL), found under a
// known install prefix, with the read-only subcommands version, list and
// ciphers.
package tlsconf

import (
	"bytes"
	"context"
	"fmt"
	"strings"

	"github.com/steffenfritz/pqcchecker/internal/checks"
	"github.com/steffenfritz/pqcchecker/internal/rules"
	"github.com/steffenfritz/pqcchecker/internal/sysenv"
)

// Library kinds. They equal the software IDs in the rule database.
const (
	OpenSSL  = "openssl"
	LibreSSL = "libressl"
)

// Library is the TLS library that belongs to a server, and what it
// supports. The zero value means unknown.
type Library struct {
	Kind    string // OpenSSL or LibreSSL; "" if unknown
	Version string // e.g. "3.5.4"; "" if unknown
	Prog    string // FS path of the openssl program that was used
	// Assumed is true when no openssl program exists under the server's
	// install prefix and the base system's program was used instead.
	Assumed bool
	// Reason says why the library is unknown, or why a capability listing
	// failed. Empty if everything could be determined.
	Reason string

	db       *rules.DB
	run      sysenv.Runner
	tls13    []string        // TLS 1.3 suites enabled by default, in listing order
	groups13 map[string]bool // group keys (see groupKey) the runtime listing printed for TLS 1.3
	groups12 map[string]bool // same for TLS 1.2
	listed   bool            // the group listing worked
	ciphers  map[string]bool // cipher suite names from the runtime listing
}

// Detect finds the openssl program for the server at serverProg (an FS
// path such as "usr/local/sbin/postfix", or "" if unknown), identifies the
// library and queries its groups and cipher suites.
func Detect(ctx context.Context, env sysenv.Env, db *rules.DB, serverProg string) *Library {
	l := &Library{db: db, run: env.Run}
	prefix := sysenv.PrefixOf(serverProg)
	candidates := []string{"usr/"}
	if prefix != "" && prefix != "usr/" {
		candidates = []string{prefix, "usr/"}
	}
	l.Prog = sysenv.FindProg(env.FS, "bin/openssl", candidates)
	if l.Prog == "" {
		l.Reason = "no openssl program found"
		return l
	}
	l.Assumed = serverProg == "" || sysenv.PrefixOf(l.Prog) != prefix

	out, stderr, err := env.Run(ctx, "/"+l.Prog, "version")
	if err != nil {
		l.Prog, l.Assumed = "", false
		l.Reason = "openssl version: " + describe(err, stderr)
		return l
	}
	l.Kind, l.Version = parseVersion(out)
	if l.Kind == "" {
		l.Reason = fmt.Sprintf("openssl version: unrecognized output %q", firstLine(out))
		return l
	}
	l.queryGroups(ctx, env)
	l.queryCiphers(ctx, env)
	return l
}

// parseVersion understands "OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL
// 3.0.13 30 Jan 2024)", "OpenSSL 3.5.1-fips 1 Jul 2025" and "LibreSSL
// 3.3.6". The library version wins over the program version, because the
// library is what servers link.
func parseVersion(out []byte) (kind, version string) {
	line := firstLine(out)
	if i := strings.Index(line, "(Library: "); i >= 0 {
		line = strings.TrimSuffix(line[i+len("(Library: "):], ")")
	}
	f := strings.Fields(line)
	if len(f) < 2 {
		return "", ""
	}
	switch f[0] {
	case "OpenSSL":
		kind = OpenSSL
	case "LibreSSL":
		kind = LibreSSL
	default:
		return "", ""
	}
	version, _, _ = strings.Cut(f[1], "-")
	return kind, version
}

// queryGroups lists the supported groups. Only OpenSSL >= 3.0 has
// `openssl list -tls-groups`; everything else uses the rule database.
func (l *Library) queryGroups(ctx context.Context, env sysenv.Env) {
	if l.Kind != OpenSSL || rules.CompareVersions(l.Version, "3.0.0") < 0 {
		return
	}
	list := func(flag string) (map[string]bool, error) {
		out, stderr, err := env.Run(ctx, "/"+l.Prog, "list", "-tls-groups", flag)
		if err != nil {
			return nil, fmt.Errorf("openssl list -tls-groups %s: %s", flag, describe(err, stderr))
		}
		set := map[string]bool{}
		for g := range strings.SplitSeq(strings.TrimSpace(string(out)), ":") {
			if g = strings.TrimSpace(g); g != "" {
				set[groupKey(g)] = true
			}
		}
		return set, nil
	}
	var err error
	if l.groups13, err = list("-tls1_3"); err != nil {
		l.Reason = err.Error()
		return
	}
	if l.groups12, err = list("-tls1_2"); err != nil {
		l.Reason = err.Error()
		return
	}
	l.listed = true
}

// queryCiphers lists the cipher suites the library offers for ALL.
func (l *Library) queryCiphers(ctx context.Context, env sysenv.Env) {
	args := []string{"ciphers", "-v", "ALL"}
	if l.Kind == OpenSSL {
		args = []string{"ciphers", "-s", "-v", "ALL"}
	}
	out, _, err := env.Run(ctx, "/"+l.Prog, args...)
	if err != nil {
		return
	}
	l.ciphers = map[string]bool{}
	for _, c := range parseCipherList(out) {
		l.ciphers[c.name] = true
		if c.proto == "TLSv1.3" {
			l.tls13 = append(l.tls13, c.name)
		}
	}
}

type cipherLine struct{ name, proto string }

// parseCipherList returns the name and protocol columns of `openssl
// ciphers -v` output.
func parseCipherList(out []byte) []cipherLine {
	var cs []cipherLine
	for line := range strings.Lines(string(out)) {
		f := strings.Fields(line)
		switch len(f) {
		case 0:
		case 1:
			cs = append(cs, cipherLine{name: f[0]})
		default:
			cs = append(cs, cipherLine{name: f[0], proto: f[1]})
		}
	}
	return cs
}

// groupAliases maps alternative spellings to OpenSSL's primary group name
// (OpenSSL accepts the NIST names P-256/P-384/P-521, and prime256v1 is the
// X9.62 name of secp256r1). Only true aliases belong here: rule entries
// group different curves with the same rating, so algorithm IDs cannot be
// used to compare groups.
var groupAliases = map[string]string{
	"prime256v1": "secp256r1",
	"p-256":      "secp256r1",
	"p-384":      "secp384r1",
	"p-521":      "secp521r1",
}

// groupKey normalizes a group name for comparison: case-insensitive, with
// aliases resolved.
func groupKey(name string) string {
	k := strings.ToLower(strings.TrimSpace(name))
	if a, ok := groupAliases[k]; ok {
		return a
	}
	return k
}

// Known reports whether the library could be identified.
func (l *Library) Known() bool { return l.Kind != "" }

// SupportsGroup says whether the library supports the TLS group for the
// given protocol version ("TLSv1.3" or "TLSv1.2").
func (l *Library) SupportsGroup(name, version string) checks.Tristate {
	if !l.Known() {
		return checks.Unknown
	}
	if l.listed {
		set := l.groups13
		if version == "TLSv1.2" {
			set = l.groups12
		}
		return tristate(set[groupKey(name)])
	}
	// Fallback: the rule database knows when post-quantum groups arrived.
	// Hybrid ML-KEM groups exist only in TLS 1.3.
	if l.db == nil {
		return checks.Unknown
	}
	c, ok := l.db.Canonical(rules.TLSGroup, name)
	if !ok {
		return checks.Unknown
	}
	res := l.db.Lookup(rules.TLSGroup, c, 0, rules.NIST)
	if res.PQ && version == "TLSv1.2" {
		return checks.No
	}
	if s, known := l.db.Supports(l.Kind, res.AlgorithmID, l.Version); known {
		return tristate(s)
	}
	if res.PQ {
		return checks.No // no feature entry: the library never got it
	}
	if def, ok := l.db.Default(l.Kind, "Groups", l.Version); ok {
		for _, g := range def {
			if groupKey(g) == groupKey(name) {
				return checks.Yes
			}
		}
	}
	return checks.Unknown
}

// SupportsCipher says whether the library offers the cipher suite. TLS 1.3
// suites that are not enabled by default (e.g. TLS_AES_128_CCM_SHA256) do
// not appear in the listing, so their absence means unknown, not no.
func (l *Library) SupportsCipher(name string) checks.Tristate {
	if l.ciphers == nil {
		return checks.Unknown
	}
	for n := range l.ciphers {
		if strings.EqualFold(n, name) {
			return checks.Yes
		}
	}
	if strings.HasPrefix(name, "TLS_") {
		return checks.Unknown
	}
	return checks.No
}

// DefaultGroups returns the library's built-in group list from the rule
// database, or ok=false if it is not known for this version.
func (l *Library) DefaultGroups() (groups []string, ok bool) {
	if !l.Known() || l.db == nil {
		return nil, false
	}
	return l.db.Default(l.Kind, "Groups", l.Version)
}

// String describes the library for reasons, e.g. "OpenSSL 3.5.4
// (usr/local/bin/openssl)".
func (l *Library) String() string {
	if !l.Known() {
		return "unknown TLS library"
	}
	name := "OpenSSL"
	if l.Kind == LibreSSL {
		name = "LibreSSL"
	}
	s := fmt.Sprintf("%s %s (/%s", name, l.Version, l.Prog)
	if l.Assumed {
		s += ", assumed: not from the server's install prefix"
	}
	return s + ")"
}

// Finding returns an info finding that explains an unknown library or a
// failed capability listing, or nil if there is nothing to report.
func (l *Library) Finding(checker string) *checks.Finding {
	if l.Reason == "" {
		return nil
	}
	reason := "TLS library: " + l.Reason
	if l.Known() {
		reason = l.String() + ": " + l.Reason
	}
	return &checks.Finding{Checker: checker, Path: l.Prog, Rating: rules.Info, Outcome: checks.OK, Reason: reason}
}

func tristate(b bool) checks.Tristate {
	if b {
		return checks.Yes
	}
	return checks.No
}

func firstLine(b []byte) string {
	line, _, _ := bytes.Cut(b, []byte("\n"))
	return strings.TrimSpace(string(line))
}

// describe turns a failed program run into a short reason.
func describe(err error, stderr []byte) string {
	if s := firstLine(stderr); s != "" {
		return fmt.Sprintf("%s (%v)", s, err)
	}
	return err.Error()
}
