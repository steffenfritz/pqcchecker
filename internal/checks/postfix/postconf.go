// Package postfix checks the TLS configuration of the local Postfix: the
// SMTP server, the SMTP client and master.cf services with TLS overrides.
//
// All values come from postconf (read-only options -h, -x, -n, -P), so
// Postfix itself resolves defaults, compatibility levels and $name
// expansion. Postfix is never started.
package postfix

import (
	"context"
	"fmt"
	"strings"

	"github.com/steffenfritz/pqcchecker/internal/sysenv"
)

// endpointParams are the per-endpoint parameters, without the "smtpd_" or
// "smtp_" prefix.
var endpointParams = []string{
	"tls_security_level", "use_tls", "enforce_tls", "tls_wrappermode",
	"tls_protocols", "tls_mandatory_protocols", "tls_ciphers", "tls_mandatory_ciphers",
	"tls_exclude_ciphers", "tls_mandatory_exclude_ciphers",
	"tls_cert_file", "tls_eccert_file", "tls_dcert_file", "tls_chain_files",
}

// globalParams apply to all endpoints.
var globalParams = []string{
	"tls_export_cipherlist", "tls_low_cipherlist", "tls_medium_cipherlist", "tls_high_cipherlist",
	"tls_null_cipherlist", "tls_eecdh_auto_curves", "tls_ffdhe_auto_groups",
}

// paramNames is the fixed list of parameters the checker asks postconf for.
func paramNames() []string {
	var names []string
	for _, prefix := range []string{"smtpd_", "smtp_"} {
		for _, p := range endpointParams {
			names = append(names, prefix+p)
		}
	}
	return append(names, globalParams...)
}

// conf is the Postfix configuration as postconf reports it.
type conf struct {
	version string
	dir     string                       // config_directory, FS path without leading "/"
	values  map[string]string            // effective main.cf values; unknown parameters are absent
	set     map[string]bool              // names set explicitly in main.cf
	service map[string]map[string]string // "submission/inet" -> master.cf overrides of our parameters
}

func load(ctx context.Context, env sysenv.Env, prog string) (conf, error) {
	run := func(args ...string) ([]byte, error) {
		out, stderr, err := env.Run(ctx, "/"+prog, args...)
		if err != nil {
			return nil, fmt.Errorf("postconf %s: %s", args[0], sysenv.Describe(err, stderr))
		}
		// stderr carries "unknown parameter" warnings on older Postfix; the
		// parameter is simply missing from stdout then.
		return out, nil
	}
	var c conf
	out, err := run("-h", "mail_version", "config_directory")
	if err != nil {
		return c, err
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) != 2 {
		return c, fmt.Errorf("postconf -h: unexpected output %q", sysenv.FirstLine(out))
	}
	c.version, c.dir = strings.TrimSpace(lines[0]), strings.TrimPrefix(strings.TrimSpace(lines[1]), "/")

	if out, err = run(append([]string{"-x"}, paramNames()...)...); err != nil {
		return c, err
	}
	c.values = parseKV(out)

	if out, err = run("-n"); err != nil {
		return c, err
	}
	c.set = map[string]bool{}
	for name := range parseKV(out) {
		c.set[name] = true
	}

	if out, err = run("-P", "-x"); err != nil {
		return c, err
	}
	known := map[string]bool{}
	for _, n := range paramNames() {
		known[n] = true
	}
	c.service = map[string]map[string]string{}
	for key, v := range parseKV(out) {
		i := strings.LastIndex(key, "/")
		if i < 0 || !known[key[i+1:]] {
			continue
		}
		svc, name := key[:i], key[i+1:]
		if c.service[svc] == nil {
			c.service[svc] = map[string]string{}
		}
		c.service[svc][name] = v
	}
	return c, nil
}

// parseKV parses "name = value" lines; "name =" has an empty value.
func parseKV(out []byte) map[string]string {
	m := map[string]string{}
	for line := range strings.Lines(string(out)) {
		k, v, ok := strings.Cut(line, "=")
		if k = strings.TrimSpace(k); ok && k != "" {
			m[k] = strings.TrimSpace(v)
		}
	}
	return m
}
