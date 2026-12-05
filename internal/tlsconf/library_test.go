package tlsconf

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/steffenfritz/pqcchecker/internal/checks"
)

func TestParseVersion(t *testing.T) {
	tests := []struct{ out, kind, version string }{
		{"OpenSSL 4.1.1 1 Dec 2026 (Library: OpenSSL 4.1.1 1 Dec 2026)\n", OpenSSL, "4.1.1"},
		{"OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.15 3 Sep 2024)\n", OpenSSL, "3.0.15"},
		{"OpenSSL 3.5.1-fips 1 Jul 2025\n", OpenSSL, "3.5.1"},
		{"OpenSSL 1.1.1w  11 Sep 2023\n", OpenSSL, "1.1.1w"},
		{"LibreSSL 3.3.6\n", LibreSSL, "3.3.6"},
		{"LibreSSL 4.4.0\n", LibreSSL, "4.4.0"},
		{"BoringSSL\n", "", ""},
		{"", "", ""},
	}
	for _, tt := range tests {
		if k, v := parseVersion([]byte(tt.out)); k != tt.kind || v != tt.version {
			t.Errorf("parseVersion(%q) = %q %q, want %q %q", tt.out, k, v, tt.kind, tt.version)
		}
	}
}

// Spec "TLS library detection" and "Safe program execution for TLS".
func TestDetect(t *testing.T) {
	db := embedded(t)
	tests := []struct {
		name     string
		files    []string
		answers  map[string]fakeResult
		server   string
		kind     string
		version  string
		prog     string
		assumed  bool
		reason   string // substring, "" = no reason
		noRunFor string // a program that must never be run
	}{
		{
			name:    "server and library from the same prefix",
			files:   []string{"usr/local/sbin/postfix", "usr/local/bin/openssl", "usr/bin/openssl"},
			answers: map[string]fakeResult{"/usr/local/bin/openssl version": {out: "OpenSSL 3.5.4 30 Sep 2025\n"}},
			server:  "usr/local/sbin/postfix",
			kind:    OpenSSL, version: "3.5.4", prog: "usr/local/bin/openssl",
			reason:   "list -tls-groups", // the fake answers nothing else
			noRunFor: "/usr/bin/openssl",
		},
		{
			name:    "base system server and library",
			files:   []string{"usr/sbin/postfix", "usr/bin/openssl"},
			answers: openssl41(t, "/usr/bin/openssl"),
			server:  "usr/sbin/postfix",
			kind:    OpenSSL, version: "4.1.1", prog: "usr/bin/openssl",
		},
		{
			name:    "fallback to the base system",
			files:   []string{"opt/homebrew/sbin/dovecot", "usr/bin/openssl"},
			answers: libressl(t, "/usr/bin/openssl", "3.3.6"),
			server:  "opt/homebrew/sbin/dovecot",
			kind:    LibreSSL, version: "3.3.6", prog: "usr/bin/openssl", assumed: true,
		},
		{
			name:    "unknown server",
			files:   []string{"usr/bin/openssl"},
			answers: libressl(t, "/usr/bin/openssl", "3.3.6"),
			kind:    LibreSSL, version: "3.3.6", prog: "usr/bin/openssl", assumed: true,
		},
		{
			name:   "no openssl program",
			files:  []string{"usr/sbin/postfix"},
			server: "usr/sbin/postfix",
			reason: "no openssl program found",
		},
		{
			name:     "openssl only in a PATH directory",
			files:    []string{"usr/sbin/postfix", "home/alice/bin/openssl", "usr/local/bin/openssl"},
			answers:  openssl41(t, "/usr/local/bin/openssl"),
			server:   "usr/sbin/postfix",
			reason:   "no openssl program found",
			noRunFor: "/usr/local/bin/openssl",
		},
		{
			name:    "openssl version fails",
			files:   []string{"usr/bin/openssl"},
			answers: map[string]fakeResult{"/usr/bin/openssl version": {stderr: "Segmentation fault\n", err: errors.New("exit status 139")}},
			reason:  "openssl version: Segmentation fault (exit status 139)",
		},
		{
			name:    "openssl version times out",
			files:   []string{"usr/bin/openssl"},
			answers: map[string]fakeResult{"/usr/bin/openssl version": {err: errors.New("openssl timed out after 5s")}},
			reason:  "openssl timed out after 5s",
		},
		{
			name:    "unrecognized library",
			files:   []string{"usr/bin/openssl"},
			answers: map[string]fakeResult{"/usr/bin/openssl version": {out: "BoringSSL\n"}},
			prog:    "usr/bin/openssl", assumed: true,
			reason: `unrecognized output "BoringSSL"`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			run := newFakeRun(tt.answers)
			l := Detect(context.Background(), env(t, run, tt.files...), db, tt.server)
			if l.Kind != tt.kind || l.Version != tt.version || l.Prog != tt.prog || l.Assumed != tt.assumed {
				t.Errorf("got kind=%q version=%q prog=%q assumed=%v, want %q %q %q %v",
					l.Kind, l.Version, l.Prog, l.Assumed, tt.kind, tt.version, tt.prog, tt.assumed)
			}
			if (tt.reason == "") != (l.Reason == "") || !strings.Contains(l.Reason, tt.reason) {
				t.Errorf("reason %q, want %q", l.Reason, tt.reason)
			}
			if f := l.Finding("smtp"); (f != nil) != (tt.reason != "") {
				t.Errorf("Finding = %+v, want one only with a reason", f)
			} else if f != nil && (f.Rating != "info" || f.Checker != "smtp") {
				t.Errorf("Finding = %+v", f)
			}
			if tt.noRunFor != "" && slices.ContainsFunc(*run.calls, func(c string) bool { return strings.HasPrefix(c, tt.noRunFor+" ") }) {
				t.Errorf("ran %s: %v", tt.noRunFor, *run.calls)
			}
			for _, c := range *run.calls {
				sub := strings.Fields(c)[1]
				if sub != "version" && sub != "list" && sub != "ciphers" {
					t.Errorf("ran forbidden subcommand: %s", c)
				}
			}
			if !l.Known() {
				if s := l.SupportsGroup("X25519MLKEM768", "TLSv1.3"); s != checks.Unknown {
					t.Errorf("unknown library: SupportsGroup = %v, want unknown", s)
				}
			}
		})
	}
}

// Spec "Supported groups and cipher suites".
func TestSupports(t *testing.T) {
	db := embedded(t)
	const prog = "/usr/bin/openssl"
	openssl30 := map[string]fakeResult{
		prog + " version":           {out: "OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.13 30 Jan 2024)\n"},
		prog + " ciphers -s -v ALL": {out: fixture(t, "openssl-4.1-ciphers.txt")},
	} // list -tls-groups fails
	type check struct {
		group, version string
		want           checks.Tristate
	}
	tests := []struct {
		name    string
		answers map[string]fakeResult
		groups  []check
		ciphers map[string]checks.Tristate
		reason  string
	}{
		{
			name:    "OpenSSL 4.1 runtime listing",
			answers: openssl41(t, prog),
			groups: []check{
				{"X25519MLKEM768", "TLSv1.3", checks.Yes},
				{"x25519mlkem768", "TLSv1.3", checks.Yes},
				{"X25519MLKEM768", "TLSv1.2", checks.No},
				{"SecP384r1MLKEM1024", "TLSv1.3", checks.Yes},
				{"prime256v1", "TLSv1.3", checks.Yes}, // listed as secp256r1
				{"P-384", "TLSv1.2", checks.Yes},
				{"P-521", "TLSv1.3", checks.Yes},
				{"brainpoolP256r1", "TLSv1.3", checks.No}, // TLS 1.3 needs the tls13 variant
				{"nosuchgroup", "TLSv1.3", checks.No},
			},
			ciphers: map[string]checks.Tristate{
				"ECDHE-RSA-AES256-GCM-SHA384": checks.Yes,
				"TLS_AES_256_GCM_SHA384":      checks.Yes,
				"DES-CBC3-SHA":                checks.No,
				"TLS_AES_128_CCM_SHA256":      checks.Unknown, // not enabled by default, not listed
			},
		},
		{
			name:    "OpenSSL 3.0 without -tls-groups",
			answers: openssl30,
			groups: []check{
				{"X25519MLKEM768", "TLSv1.3", checks.No},
				{"x25519", "TLSv1.3", checks.Unknown}, // no default group data before 3.5
			},
			reason: "list -tls-groups -tls1_3",
		},
		{
			name:    "LibreSSL 3.3 from the rule database",
			answers: libressl(t, prog, "3.3.6"),
			groups: []check{
				{"X25519MLKEM768", "TLSv1.3", checks.No},
				{"SecP384r1MLKEM1024", "TLSv1.3", checks.No},
				{"x25519", "TLSv1.3", checks.Yes}, // in the default list
				{"brainpoolP256r1", "TLSv1.3", checks.Unknown},
			},
			ciphers: map[string]checks.Tristate{
				"AEAD-AES256-GCM-SHA384": checks.Yes,
				"DES-CBC3-SHA":           checks.Yes,
			},
		},
		{
			name:    "LibreSSL 4.4 from the rule database",
			answers: libressl(t, prog, "4.4.0"),
			groups: []check{
				{"X25519MLKEM768", "TLSv1.3", checks.Yes},
				{"X25519MLKEM768", "TLSv1.2", checks.No},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			l := Detect(context.Background(), env(t, newFakeRun(tt.answers), "usr/bin/openssl"), db, "usr/sbin/postfix")
			if !l.Known() {
				t.Fatalf("library unknown: %s", l.Reason)
			}
			if !strings.Contains(l.Reason, tt.reason) || (tt.reason == "") != (l.Reason == "") {
				t.Errorf("reason %q, want %q", l.Reason, tt.reason)
			}
			for _, c := range tt.groups {
				if got := l.SupportsGroup(c.group, c.version); got != c.want {
					t.Errorf("SupportsGroup(%s, %s) = %v, want %v", c.group, c.version, got, c.want)
				}
			}
			for name, want := range tt.ciphers {
				if got := l.SupportsCipher(name); got != want {
					t.Errorf("SupportsCipher(%s) = %v, want %v", name, got, want)
				}
			}
		})
	}
}

// Groups that share a rule entry must not count as the same group.
func TestGroupKey(t *testing.T) {
	same := [][2]string{{"prime256v1", "secp256r1"}, {"P-256", "secp256r1"}, {"X25519", "x25519"}, {"x25519mlkem768", "X25519MLKEM768"}}
	for _, p := range same {
		if groupKey(p[0]) != groupKey(p[1]) {
			t.Errorf("%s and %s should compare equal", p[0], p[1])
		}
	}
	different := [][2]string{{"secp384r1", "secp521r1"}, {"brainpoolP256r1", "brainpoolP256r1tls13"}, {"ffdhe3072", "ffdhe4096"}}
	for _, p := range different {
		if groupKey(p[0]) == groupKey(p[1]) {
			t.Errorf("%s and %s should differ", p[0], p[1])
		}
	}
}

func TestDefaultGroupsAndString(t *testing.T) {
	db := embedded(t)
	l := Detect(context.Background(), env(t, newFakeRun(libressl(t, "/usr/bin/openssl", "3.3.6")), "usr/bin/openssl", "opt/homebrew/sbin/dovecot"), db, "opt/homebrew/sbin/dovecot")
	if g, ok := l.DefaultGroups(); !ok || !slices.Equal(g, []string{"x25519", "secp256r1", "secp384r1"}) {
		t.Errorf("DefaultGroups = %v, %v", g, ok)
	}
	if s := l.String(); s != "LibreSSL 3.3.6 (/usr/bin/openssl, assumed: not from the server's install prefix)" {
		t.Errorf("String = %q", s)
	}
	var unknown Library
	if _, ok := unknown.DefaultGroups(); ok || unknown.String() != "unknown TLS library" {
		t.Errorf("zero Library: %v %q", ok, unknown.String())
	}
}
