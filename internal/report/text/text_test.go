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
// colors are stripped, and that each footnote appears once.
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
			width = 0 // a new table starts after a non-table line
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
