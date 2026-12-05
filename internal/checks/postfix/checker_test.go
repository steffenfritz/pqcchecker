package postfix

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/steffenfritz/pqcchecker/internal/checks"
	"github.com/steffenfritz/pqcchecker/internal/rules"
	"github.com/steffenfritz/pqcchecker/internal/sysenv"
)

func TestLoad(t *testing.T) {
	fr := postfixRun(t, "3.2", nil)
	env := sysenv.Env{FS: os.DirFS(tree(t, map[string]string{"usr/sbin/postconf": ""})), Run: fr.run}
	c, err := load(context.Background(), env, "usr/sbin/postconf")
	if err != nil {
		t.Fatal(err)
	}
	if c.version != "3.2.2" || c.dir != "etc/postfix" {
		t.Errorf("version %q dir %q", c.version, c.dir)
	}
	if c.values["tls_eecdh_auto_curves"] != "X25519 X448 prime256v1 secp521r1 secp384r1" || c.values["smtpd_tls_security_level"] != "" {
		t.Errorf("values %v", c.values)
	}
	if _, ok := c.values["smtpd_tls_chain_files"]; ok {
		t.Error("unknown parameter smtpd_tls_chain_files should be absent")
	}
	if !c.set["smtpd_tls_ciphers"] || c.set["smtpd_tls_protocols"] {
		t.Errorf("set %v", c.set)
	}
	if len(c.service) != 1 || c.service["submission/inet"]["smtpd_tls_security_level"] != "encrypt" {
		t.Errorf("services %v (pickup/fifo content_filter must be ignored)", c.service)
	}
	// Spec "Safe program execution for Postfix".
	allowed := map[string]bool{"-h": true, "-x": true, "-n": true, "-P": true, "mail_version": true, "config_directory": true}
	for _, n := range paramNames() {
		allowed[n] = true
	}
	for _, call := range *fr.calls {
		args := strings.Fields(call)
		if args[0] != postconf {
			t.Errorf("ran %s", call)
		}
		for _, a := range args[1:] {
			if !allowed[a] {
				t.Errorf("argument %q in %s", a, call)
			}
		}
	}
}

func TestEndpoints(t *testing.T) {
	c := conf{service: map[string]map[string]string{
		"submission/inet": {"smtpd_tls_security_level": "encrypt"},
		"smtpd/pass":      {"tls_high_cipherlist": "HIGH"},
		"relay/unix":      {"smtp_tls_security_level": "verify"},
	}}
	var got []string
	for _, e := range c.endpoints() {
		got = append(got, e.label+"="+e.prefix)
	}
	want := []string{serverLabel + "=smtpd_", "Postfix relay/unix (client)=smtp_", "Postfix smtpd/pass=smtpd_",
		"Postfix submission/inet=smtpd_", clientLabel + "=smtp_"}
	if !slices.Equal(got, want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}
}

func TestLevel(t *testing.T) {
	server := endpoint{prefix: "smtpd_"}
	client := endpoint{prefix: "smtp_"}
	tests := []struct {
		name      string
		e         endpoint
		values    map[string]string
		level     string
		mandatory bool
	}{
		{"server default without TLS", server, map[string]string{"smtpd_tls_security_level": "", "smtpd_use_tls": "no"}, "none", false},
		{"obsolete smtpd_use_tls", server, map[string]string{"smtpd_use_tls": "yes"}, "may", false},
		{"obsolete smtpd_enforce_tls", server, map[string]string{"smtpd_use_tls": "yes", "smtpd_enforce_tls": "yes"}, "encrypt", true},
		{"level overrides obsolete", server, map[string]string{"smtpd_tls_security_level": "none", "smtpd_use_tls": "yes"}, "none", false},
		{"server may", server, map[string]string{"smtpd_tls_security_level": "may"}, "may", false},
		{"wrappermode service", endpoint{prefix: "smtpd_", over: map[string]string{"smtpd_tls_wrappermode": "yes"}},
			map[string]string{"smtpd_tls_security_level": "may"}, "encrypt", true},
		{"master.cf override", endpoint{prefix: "smtpd_", over: map[string]string{"smtpd_tls_security_level": "encrypt"}},
			map[string]string{"smtpd_tls_security_level": "may"}, "encrypt", true},
		{"client verify", client, map[string]string{"smtp_tls_security_level": "verify"}, "verify", true},
		{"client dane", client, map[string]string{"smtp_tls_security_level": "dane"}, "dane", true},
		{"client may", client, map[string]string{"smtp_tls_security_level": "may"}, "may", false},
		{"client default without TLS", client, map[string]string{"smtp_tls_security_level": ""}, "none", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := conf{values: tt.values}
			if l, _, m := c.level(tt.e); l != tt.level || m != tt.mandatory {
				t.Errorf("got %s %v, want %s %v", l, m, tt.level, tt.mandatory)
			}
		})
	}
}

// Spec "TLS security level": the macOS default has TLS off for server
// and client; the submission service from master.cf wants TLS.
func TestDefaultWithoutTLS(t *testing.T) {
	for _, p := range rules.Profiles {
		fs := run(t, nil, postfixRun(t, "3.2", nil), p)
		for _, label := range []string{serverLabel, clientLabel} {
			got := byEndpoint(fs, label)
			if len(got) != 1 || got[0].Algorithm != "none" || got[0].Component != rules.Protocol ||
				got[0].Rating != rules.Red || !strings.Contains(got[0].Reason, "TLS disabled") || got[0].Hint == "" {
				t.Errorf("%s %s: %+v", p, label, got)
			}
			if got[0].Configured != checks.No || got[0].Path != "" {
				t.Errorf("%s: default level should be unconfigured without path: %+v", label, got[0])
			}
		}
		// Without a certificate there is no STARTTLS: an info, never a summary.
		sub := byEndpoint(fs, "Postfix submission/inet")
		noCert := slices.ContainsFunc(sub, func(f checks.Finding) bool { return strings.Contains(f.Reason, "no server certificate configured") })
		if !noCert || slices.ContainsFunc(sub, func(f checks.Finding) bool { return f.Summary }) {
			t.Errorf("%s submission: %+v", p, sub)
		}
	}
}

func TestMissingAndFailing(t *testing.T) {
	db, err := rules.Embedded()
	if err != nil {
		t.Fatal(err)
	}
	t.Run("Postfix not installed", func(t *testing.T) {
		env := sysenv.Env{FS: os.DirFS(tree(t, nil)), Run: postfixRun(t, "3.2", nil).run}
		fs := New(env).Run(context.Background(), db, rules.NIST)
		if len(fs) != 1 || fs[0].Outcome != checks.NotFound {
			t.Errorf("got %+v", fs)
		}
	})
	failing := []struct {
		name, key string
		res       fakeResult
		reason    string
	}{
		{"postconf -h fails", postconf + " -h mail_version config_directory",
			fakeResult{stderr: "postconf: fatal: open /etc/postfix/main.cf: Permission denied\n", err: errors.New("exit status 1")}, "Permission denied"},
		{"postconf -x times out", postconf + " -x " + strings.Join(paramNames(), " "),
			fakeResult{err: errors.New("postconf timed out after 5s")}, "timed out"},
	}
	for _, tt := range failing {
		t.Run(tt.name, func(t *testing.T) {
			fr := postfixRun(t, "3.2", nil)
			fr.answers[tt.key] = tt.res
			fs := run(t, nil, fr, rules.NIST)
			if len(fs) != 1 || fs[0].Outcome != checks.Skipped || !strings.Contains(fs[0].Reason, tt.reason) {
				t.Errorf("got %+v", fs)
			}
		})
	}
}

func TestCertFiles(t *testing.T) {
	c := conf{values: map[string]string{
		"smtpd_tls_cert_file":   "/etc/postfix/rsa.pem",
		"smtpd_tls_eccert_file": "/etc/postfix/ec.pem",
		"smtpd_tls_chain_files": "/etc/postfix/key.pem, /etc/postfix/rsa.pem",
		"smtpd_tls_key_file":    "/etc/postfix/key.pem",
	}}
	got := c.certFiles(endpoint{prefix: "smtpd_"})
	if want := []string{"etc/postfix/rsa.pem", "etc/postfix/ec.pem", "etc/postfix/key.pem"}; !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestRegistry(t *testing.T) {
	db, err := rules.Embedded()
	if err != nil {
		t.Fatal(err)
	}
	var reg checks.Registry
	env := sysenv.Env{FS: os.DirFS(tree(t, map[string]string{"usr/sbin/postconf": ""})), Run: postfixRun(t, "3.2", nil).run}
	if err := reg.Register(New(env)); err != nil {
		t.Fatal(err)
	}
	for _, goos := range []string{"linux", "freebsd", "openbsd", "darwin"} {
		if fs := reg.Run(context.Background(), db, rules.NIST, goos); len(fs) == 0 || fs[0].Checker != "postfix" {
			t.Errorf("%s: got %v", goos, fs)
		}
	}
}
