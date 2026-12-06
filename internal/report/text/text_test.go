package text

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/steffenfritz/pqcchecker/internal/checks"
	"github.com/steffenfritz/pqcchecker/internal/rules"
)

var update = flag.Bool("update", false, "rewrite golden files")

func sample(rulesVersion string) Report {
	hint := "Put mlkem768x25519-sha256 first in KexAlgorithms."
	return Report{
		ToolVersion: "1.2.3", RulesVersion: rulesVersion, Profile: rules.NIST, OS: "openbsd",
		Findings: []checks.Finding{
			{Checker: "ssh", Component: rules.Kex, Rating: rules.Green, Outcome: checks.OK, Summary: true, Reason: "server: post-quantum key exchange offered"},
			{Checker: "ssh", Component: rules.Kex, Algorithm: "mlkem768x25519-sha256", Rating: rules.Green, Outcome: checks.OK, Reason: "server KexAlgorithms"},
			{Checker: "ssh", Component: rules.Kex, Algorithm: "curve25519-sha256", Rating: rules.Yellow, Outcome: checks.OK, Reason: "server KexAlgorithms", Hint: hint},
			{Checker: "ssh", Component: rules.Key, Algorithm: "ssh-rsa", KeySize: 1024, Path: "/home/u/.ssh/authorized_keys", Line: 3,
				Rating: rules.Red, Outcome: checks.OK, Reason: "user authorized key", Hint: "Use at least 3072-bit keys."},
			{Checker: "ssh", Path: "/usr/sbin/sshd", Rating: rules.Info, Outcome: checks.Skipped, Reason: "sshd -T: permission denied"},
			{Checker: "ssh", Component: rules.Kex, Algorithm: "ecdh-sha2-nistp256", Rating: rules.Yellow, Outcome: checks.OK, Reason: "server KexAlgorithms", Hint: hint},
			{Checker: "ssh", Component: rules.MAC, Rating: rules.Info, Outcome: checks.OK, Reason: "server MACs: built-in default"},
			{Checker: "tls", Rating: rules.Info, Outcome: checks.NotFound, Reason: "no TLS server found", Hint: "Ignore if no TLS server is expected."},
			{Checker: "ssh", Component: rules.Signature, Algorithm: "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com", Rating: rules.Yellow, Outcome: checks.OK, Reason: "client HostKeyAlgorithms (built-in default)"},
			{Checker: "tls", Component: rules.Key, Algorithm: "rsaEncryption", KeySize: 2048, Path: "/etc/ssl/mail.fullchain.pem#2",
				Rating: rules.Yellow, Outcome: checks.OK, Reason: "OpenSMTPD listen on 192.0.2.1 port 25 (STARTTLS offered)", Hint: "Use at least 3072-bit keys."},
			{Checker: "tls", Path: "/usr/local/etc/mail/a-very-long-directory-name-without-any-spaces-at-all/smtpd.conf",
				Rating: rules.Info, Outcome: checks.Skipped, Reason: "permission denied"},
		},
	}
}

func TestWriteGolden(t *testing.T) {
	tests := []struct {
		name string
		r    Report
		o    Options
	}{
		{"default", sample("2027.1.0"), Options{}},
		{"verbose", sample("2027.1.0"), Options{Verbose: true}},
		{"color", sample("2027.1.0"), Options{Color: true}},
		{"seed", sample("0.0.0-seed"), Options{}},
		{"wrap", sample("2027.1.0"), Options{Wrap: true}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var b bytes.Buffer
			if err := Write(&b, tt.r, tt.o); err != nil {
				t.Fatal(err)
			}
			golden := filepath.Join("testdata", tt.name+".golden")
			if *update {
				if err := os.WriteFile(golden, b.Bytes(), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(golden)
			if err != nil {
				t.Fatal(err)
			}
			if b.String() != string(want) {
				t.Errorf("output differs from %s:\n%s", golden, b.String())
			}
			if !tt.o.Color && strings.Contains(b.String(), "\x1b") {
				t.Error("escape sequence without Color")
			}
			checkTables(t, b.String())
		})
	}
}

var escapes = regexp.MustCompile("\x1b\\[[0-9;]*m")

// checkTables asserts that all lines of a table have the same length once
// colors are stripped, and that each footnote appears once per table.
func checkTables(t *testing.T, out string) {
	t.Helper()
	width := 0
	seen := map[string]bool{}
	for _, line := range strings.Split(escapes.ReplaceAllString(out, ""), "\n") {
		switch {
		case strings.HasPrefix(line, "+") || strings.HasPrefix(line, "|"):
			if width == 0 {
				width = len(line)
			} else if len(line) != width {
				t.Errorf("table line has length %d, want %d: %q", len(line), width, line)
			}
		case strings.HasPrefix(line, "["):
			if seen[line] {
				t.Errorf("footnote printed twice: %q", line)
			}
			seen[line] = true
		default:
			// A new table starts after a non-table line; footnotes are
			// numbered per checker.
			width, seen = 0, map[string]bool{}
		}
	}
}

func TestColorSameLayout(t *testing.T) {
	var plain, colored bytes.Buffer
	if err := Write(&plain, sample("2027.1.0"), Options{Verbose: true}); err != nil {
		t.Fatal(err)
	}
	if err := Write(&colored, sample("2027.1.0"), Options{Verbose: true, Color: true}); err != nil {
		t.Fatal(err)
	}
	if got := escapes.ReplaceAllString(colored.String(), ""); got != plain.String() {
		t.Errorf("colored output without escapes differs:\n%s\nwant:\n%s", got, plain.String())
	}
}

func TestLabelEmptyRating(t *testing.T) {
	if got := label(checks.Finding{}); got != "INFO" {
		t.Errorf("label of empty finding = %q, want INFO", got)
	}
}

// Spec "Wrapped WHERE cells".
func TestWrap(t *testing.T) {
	long := strings.Repeat("x", 25)
	tests := []struct {
		in   string
		n    int
		want []string
	}{
		{"", 60, []string{""}},
		{"short reason", 60, []string{"short reason"}},
		{"aaaa bbbb cccc", 10, []string{"aaaa bbbb", "cccc"}},
		{"aaaa bbbb cccc", 9, []string{"aaaa bbbb", "cccc"}},
		{"aaaa bbbb cccc", 8, []string{"aaaa", "bbbb", "cccc"}},
		{long, 10, []string{long[:10], long[10:20], long[20:]}},
		{"ab " + long[:12] + " cd", 10, []string{"ab", long[:10], long[10:12] + " cd"}},
	}
	for _, tt := range tests {
		got := wrap(tt.in, tt.n)
		if strings.Join(got, "|") != strings.Join(tt.want, "|") {
			t.Errorf("wrap(%q, %d) = %q, want %q", tt.in, tt.n, got, tt.want)
		}
		for _, line := range got {
			if len(line) > tt.n {
				t.Errorf("wrap(%q, %d): line %q longer than %d", tt.in, tt.n, line, tt.n)
			}
		}
	}
}

func TestSplitAlgorithm(t *testing.T) {
	for in, want := range map[string]string{
		"sk-ecdsa-sha2-nistp256-cert-v01@openssh.com": "sk-ecdsa-sha2-nistp256-cert-v01|@openssh.com",
		"sk-ssh-ed25519@openssh.com 256 bit":          "sk-ssh-ed25519|@openssh.com 256 bit",
		"chacha20-poly1305@openssh.com":               "chacha20-poly1305@openssh.com",        // short enough
		"diffie-hellman-group-exchange-sha256":        "diffie-hellman-group-exchange-sha256", // no @
		"@openssh.com-is-not-split-at-position-zero":  "@openssh.com-is-not-split-at-position-zero",
	} {
		if got := strings.Join(splitAlgorithm(in, 32), "|"); got != want {
			t.Errorf("splitAlgorithm(%q) = %q, want %q", in, got, want)
		}
	}
}
