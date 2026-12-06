package main

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/steffenfritz/pqcchecker/internal/checks"
	"github.com/steffenfritz/pqcchecker/internal/rules"
)

// fakeChecker reports the rating of mlkem768x25519-sha256 under the
// profile it gets, plus fixed findings.
type fakeChecker struct {
	name  string
	fixed []checks.Finding
	ran   *bool
}

func (f fakeChecker) Name() string { return f.name }
func (f fakeChecker) OS() []string { return []string{"linux", "darwin"} }
func (f fakeChecker) Run(_ context.Context, db *rules.DB, p rules.Profile) []checks.Finding {
	if f.ran != nil {
		*f.ran = true
	}
	r := db.Lookup(rules.SSHKex, "mlkem768x25519-sha256", 0, p)
	out := []checks.Finding{{Checker: f.name, Algorithm: "mlkem768x25519-sha256", Rating: r.Rating, Outcome: checks.OK}}
	return append(out, f.fixed...)
}

func testDeps(terminal bool, env map[string]string, cs ...checks.Checker) deps {
	return deps{checkers: cs, isTerminal: func() bool { return terminal }, getenv: func(k string) string { return env[k] }, goos: "linux"}
}

func ok(r rules.Rating) checks.Finding {
	return checks.Finding{Checker: "ssh", Rating: r, Outcome: checks.OK}
}

// long has a WHERE cell the terminal output wraps.
var long = checks.Finding{Checker: "ssh", Rating: rules.Info, Outcome: checks.OK,
	Reason: "OpenSMTPD listen on 192.0.2.1 port 25 (STARTTLS offered): local only, no TLS at all"}

func TestRun(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		fixed      []checks.Finding
		terminal   bool
		env        map[string]string
		goos       string // default linux
		wantCode   int
		wantOut    []string
		notOut     []string
		wantErr    string
		wantNotRun bool
	}{
		{name: "default profile", args: []string{"--verbose"}, wantCode: 0,
			wantOut: []string{"profile nist", "GREEN", "mlkem768x25519-sha256"}},
		{name: "profile cnsa2", args: []string{"--profile", "cnsa2"}, wantCode: 1,
			wantOut: []string{"profile cnsa2", "YELLOW", "mlkem768x25519-sha256"}},
		{name: "invalid profile", args: []string{"--profile", "fips"}, wantCode: 3,
			wantErr: "nist, bsi, cnsa2", wantNotRun: true},
		{name: "unknown checker", args: []string{"--only", "tls"}, wantCode: 3,
			wantErr: `unknown checker "tls" (available: ssh)`, wantNotRun: true},
		{name: "only ssh", args: []string{"--only", "ssh"}, wantCode: 0},
		{name: "version", args: []string{"--version"}, wantCode: 0,
			wantOut: []string{"pqcchecker dev", "rules "}, wantNotRun: true},
		{name: "green hidden by default", wantCode: 0, notOut: []string{"GREEN"},
			wantOut: []string{"summary: 1 green"}},
		{name: "green summary shown by default", fixed: []checks.Finding{{Checker: "ssh", Rating: rules.Green, Outcome: checks.OK, Summary: true, Reason: "server: post-quantum key exchange offered"}},
			wantOut: []string{"GREEN", "server: post-quantum key exchange offered"}},
		{name: "red", fixed: []checks.Finding{ok(rules.Red), ok(rules.Yellow)}, wantCode: 2},
		{name: "skipped keeps 0", fixed: []checks.Finding{{Checker: "ssh", Rating: rules.Info, Outcome: checks.Skipped, Reason: "permission denied"}},
			wantCode: 0, wantOut: []string{"SKIPPED", "permission denied"}},
		{name: "checker failed", fixed: []checks.Finding{{Checker: "ssh", Rating: rules.Info, Outcome: checks.Error, Reason: "boom"}}, wantCode: 3},
		{name: "color on terminal", args: []string{"--verbose"}, terminal: true, wantOut: []string{"\x1b[32m"}},
		{name: "NO_COLOR", args: []string{"--verbose"}, terminal: true, env: map[string]string{"NO_COLOR": "1"}, notOut: []string{"\x1b"}},
		{name: "--no-color", args: []string{"--verbose", "--no-color"}, terminal: true, notOut: []string{"\x1b"}},
		{name: "pipe has no color", args: []string{"--verbose"}, terminal: false, notOut: []string{"\x1b"}},
		{name: "terminal wraps long cells", args: []string{"--no-color"}, terminal: true, fixed: []checks.Finding{long},
			notOut: []string{long.Reason}, wantOut: []string{"OpenSMTPD listen on 192.0.2.1 port 25"}},
		{name: "pipe keeps whole lines", terminal: false, fixed: []checks.Finding{long}, wantOut: []string{long.Reason}},
		{name: "unsupported OS", goos: "netbsd", wantCode: 3,
			wantErr: "no selected checker supports netbsd (supported: darwin, linux)", wantNotRun: true},
		{name: "unexpected argument", args: []string{"extra"}, wantCode: 3, wantErr: `unexpected argument "extra"`, wantNotRun: true},
		{name: "help", args: []string{"-h"}, wantCode: 0, wantErr: "Exit codes:", wantNotRun: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ran := false
			var stdout, stderr bytes.Buffer
			d := testDeps(tt.terminal, tt.env, fakeChecker{"ssh", tt.fixed, &ran})
			if tt.goos != "" {
				d.goos = tt.goos
			}
			code := run(tt.args, &stdout, &stderr, d)
			if code != tt.wantCode {
				t.Errorf("exit code %d, want %d\nstdout:\n%s\nstderr:\n%s", code, tt.wantCode, &stdout, &stderr)
			}
			for _, w := range tt.wantOut {
				if !strings.Contains(stdout.String(), w) {
					t.Errorf("stdout lacks %q:\n%s", w, &stdout)
				}
			}
			for _, w := range tt.notOut {
				if strings.Contains(stdout.String(), w) {
					t.Errorf("stdout contains %q:\n%s", w, &stdout)
				}
			}
			if tt.wantErr != "" && !strings.Contains(stderr.String(), tt.wantErr) {
				t.Errorf("stderr lacks %q:\n%s", tt.wantErr, &stderr)
			}
			if ran == tt.wantNotRun {
				t.Errorf("checker ran = %v", ran)
			}
		})
	}
}
