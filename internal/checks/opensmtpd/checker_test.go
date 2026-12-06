package opensmtpd

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/steffenfritz/pqcchecker/internal/checks"
	"github.com/steffenfritz/pqcchecker/internal/rules"
	"github.com/steffenfritz/pqcchecker/internal/sysenv"
)

func runChecker(t *testing.T, files map[string]string, p rules.Profile) []checks.Finding {
	return runWith(t, files, nil, p)
}

// runWith answers program runs from answers ("path arg arg" -> stdout);
// everything else fails like a program exiting non-zero.
func runWith(t *testing.T, files, answers map[string]string, p rules.Profile) []checks.Finding {
	t.Helper()
	db, err := rules.Embedded()
	if err != nil {
		t.Fatal(err)
	}
	run := func(_ context.Context, prog string, args ...string) ([]byte, []byte, error) {
		if out, ok := answers[strings.Join(append([]string{prog}, args...), " ")]; ok {
			return []byte(out), nil, nil
		}
		return nil, nil, errors.New("exit status 1")
	}
	return New(sysenv.Env{FS: os.DirFS(tree(t, files)), Run: run}).Run(context.Background(), db, p)
}

// Spec "Missing installation and unreadable configuration".
func TestLocate(t *testing.T) {
	const listen = "listen on em0 nosuchoption\n" // gives one finding naming the file
	tests := []struct {
		name    string
		files   map[string]string
		path    string // file the problem finding names; "" = expect not_found
		reason  string
		outcome checks.Outcome
	}{
		{"OpenBSD", map[string]string{"usr/sbin/smtpd": "", "etc/mail/smtpd.conf": listen}, "/etc/mail/smtpd.conf", "unknown listen option", checks.OK},
		{"FreeBSD ports", map[string]string{"usr/local/sbin/smtpd": "", "usr/local/etc/mail/smtpd.conf": listen, "etc/mail/smtpd.conf": "x"}, "/usr/local/etc/mail/smtpd.conf", "unknown listen option", checks.OK},
		{"Debian", map[string]string{"usr/sbin/smtpd": "", "etc/smtpd.conf": listen}, "/etc/smtpd.conf", "unknown listen option", checks.OK},
		{"Arch", map[string]string{"usr/sbin/smtpd": "", "etc/smtpd/smtpd.conf": listen}, "/etc/smtpd/smtpd.conf", "unknown listen option", checks.OK},
		{"Homebrew", map[string]string{"opt/homebrew/sbin/smtpd": "", "opt/homebrew/etc/mail/smtpd.conf": listen}, "/opt/homebrew/etc/mail/smtpd.conf", "unknown listen option", checks.OK},
		{"not installed", map[string]string{"etc/mail/smtpd.conf": listen}, "", "OpenSMTPD (smtpd) not found", checks.NotFound},
		{"no configuration", map[string]string{"usr/sbin/smtpd": ""}, "", "smtpd.conf not found (tried /etc/mail/smtpd.conf, /etc/smtpd.conf, /etc/smtpd/smtpd.conf)", checks.NotFound},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fs := runChecker(t, tt.files, rules.NIST)
			if len(fs) != 1 || fs[0].Path != tt.path || !strings.Contains(fs[0].Reason, tt.reason) || fs[0].Outcome != tt.outcome || fs[0].Checker != "opensmtpd" {
				t.Errorf("got %+v", fs)
			}
		})
	}
}

func TestUnreadableConfig(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read files with mode 0000")
	}
	fs := runChecker(t, map[string]string{"usr/sbin/smtpd": "", "etc/mail/smtpd.conf": "\x00"}, rules.NIST)
	if len(fs) != 1 || fs[0].Path != "/etc/mail/smtpd.conf" || fs[0].Outcome != checks.Skipped || fs[0].Reason != "permission denied" {
		t.Errorf("got %+v", fs)
	}
}

func TestRegistry(t *testing.T) {
	db, err := rules.Embedded()
	if err != nil {
		t.Fatal(err)
	}
	var reg checks.Registry
	env := sysenv.Env{FS: os.DirFS(tree(t, map[string]string{"usr/sbin/smtpd": "", "etc/mail/smtpd.conf": "listen on em0\n"}))}
	if err := reg.Register(New(env)); err != nil {
		t.Fatal(err)
	}
	for _, goos := range []string{"linux", "freebsd", "openbsd", "darwin"} {
		if fs := reg.Run(context.Background(), db, rules.NIST, goos); len(fs) == 0 || fs[0].Checker != "opensmtpd" {
			t.Errorf("%s: got %v", goos, fs)
		}
	}
}
