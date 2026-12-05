package postfix

import (
	"context"
	"slices"
	"sort"
	"strings"

	"github.com/steffenfritz/pqcchecker/internal/checks"
	"github.com/steffenfritz/pqcchecker/internal/rules"
	"github.com/steffenfritz/pqcchecker/internal/sysenv"
	"github.com/steffenfritz/pqcchecker/internal/tlsconf"
)

// Checker is the Postfix checker.
type Checker struct{ env sysenv.Env }

// New returns a checker that reads the system through env.
func New(env sysenv.Env) *Checker { return &Checker{env: env} }

func (c *Checker) Name() string { return "postfix" }
func (c *Checker) OS() []string { return []string{"linux", "freebsd", "openbsd", "darwin"} }

// endpoint is one place where Postfix speaks TLS (design D3).
type endpoint struct {
	label  string            // e.g. "Postfix submission/inet"
	prefix string            // "smtpd_" (server) or "smtp_" (client)
	over   map[string]string // master.cf overrides
}

// The main.cf endpoints hold the defaults for every service without its
// own overrides; the label says so, because a master.cf override (e.g. on
// smtp/inet) can enable TLS where the main.cf default has none.
const (
	serverLabel = "Postfix SMTP server (main.cf defaults)"
	clientLabel = "Postfix SMTP client (main.cf defaults)"
)

func (e endpoint) server() bool { return e.prefix == "smtpd_" }

// value returns the effective value of name for e, where it is set (FS
// path, "" for a built-in default) and whether it exists in this Postfix.
func (c conf) value(e endpoint, name string) (v, path string, ok bool) {
	if v, ok := e.over[name]; ok {
		return v, c.dir + "/master.cf", true
	}
	v, ok = c.values[name]
	if c.set[name] {
		path = c.dir + "/main.cf"
	}
	return v, path, ok
}

// endpoints lists the server, each master.cf service with TLS overrides,
// and the client. A service overriding smtpd_* parameters is a server,
// one overriding only smtp_* parameters a client; tls_* overrides alone
// count as a server for inet and pass services.
func (c conf) endpoints() []endpoint {
	eps := []endpoint{{label: serverLabel, prefix: "smtpd_"}}
	svcs := make([]string, 0, len(c.service))
	for s := range c.service {
		svcs = append(svcs, s)
	}
	sort.Strings(svcs)
	for _, s := range svcs {
		over := c.service[s]
		has := func(prefix string) bool {
			for name := range over {
				if strings.HasPrefix(name, prefix) {
					return true
				}
			}
			return false
		}
		e := endpoint{label: "Postfix " + s, over: over}
		_, typ, _ := strings.Cut(s, "/")
		switch {
		case has("smtpd_"), !has("smtp_") && (typ == "inet" || typ == "pass"):
			e.prefix = "smtpd_"
		default:
			e.prefix = "smtp_"
			e.label += " (client)"
		}
		eps = append(eps, e)
	}
	return append(eps, endpoint{label: clientLabel, prefix: "smtp_"})
}

// clientMandatory are the client levels that require TLS.
var clientMandatory = []string{"encrypt", "dane", "dane-only", "fingerprint", "verify", "secure"}

// level returns the effective security level (design D4) and where it
// comes from. The obsolete *_use_tls/*_enforce_tls apply when the level
// is empty; wrapper mode always means mandatory TLS.
func (c conf) level(e endpoint) (level, path string, mandatory bool) {
	level, path, _ = c.value(e, e.prefix+"tls_security_level")
	if level == "" {
		enforce, p1, _ := c.value(e, e.prefix+"enforce_tls")
		use, p2, _ := c.value(e, e.prefix+"use_tls")
		switch {
		case enforce == "yes":
			level, path = "encrypt", p1
		case use == "yes":
			level, path = "may", p2
		default:
			level = "none"
		}
	}
	if w, p, _ := c.value(e, e.prefix+"tls_wrappermode"); w == "yes" && (level == "none" || level == "may") {
		level, path = "encrypt", p
	}
	mandatory = level == "encrypt" || (!e.server() && slices.Contains(clientMandatory, level))
	return level, path, mandatory
}

// certFiles returns the distinct certificate files of a server endpoint.
// Key files (*_key_file) are never read.
func (c conf) certFiles(e endpoint) []string {
	var files []string
	for _, p := range []string{"tls_cert_file", "tls_eccert_file", "tls_dcert_file", "tls_chain_files"} {
		v, _, _ := c.value(e, e.prefix+p)
		for f := range strings.FieldsFuncSeq(v, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
			if f = strings.TrimPrefix(f, "/"); !slices.Contains(files, f) {
				files = append(files, f)
			}
		}
	}
	return files
}

func (c *Checker) Run(ctx context.Context, db *rules.DB, p rules.Profile) []checks.Finding {
	prog := sysenv.FindProg(c.env.FS, "sbin/postconf", sysenv.Prefixes)
	if prog == "" {
		return []checks.Finding{{Checker: "postfix", Rating: rules.Info, Outcome: checks.NotFound, Reason: "Postfix not installed (no postconf found)"}}
	}
	cf, err := load(ctx, c.env, prog)
	if err != nil {
		return []checks.Finding{{Checker: "postfix", Path: "/" + prog, Rating: rules.Info, Outcome: checks.Skipped, Reason: err.Error()}}
	}
	r := tlsconf.Rater{DB: db, Profile: p, Lib: tlsconf.Detect(ctx, c.env, db, prog)}
	var out []checks.Finding
	if f := r.Lib.Finding("postfix"); f != nil {
		out = append(out, *f)
	}
	for _, e := range cf.endpoints() {
		out = append(out, cf.rate(ctx, c.env, r, e)...)
	}
	return out
}

// rate reports one endpoint.
func (c conf) rate(ctx context.Context, env sysenv.Env, r tlsconf.Rater, e endpoint) []checks.Finding {
	level, path, mandatory := c.level(e)
	w := tlsconf.Where{Checker: "postfix", Endpoint: e.label, Path: path, Configured: configured(path)}
	if level == "none" {
		return []checks.Finding{r.NoTLS(w)}
	}
	return c.rateTLS(ctx, env, r, e, mandatory)
}

func info(e endpoint, path, reason string) checks.Finding {
	f := checks.Finding{Checker: "postfix", Rating: rules.Info, Outcome: checks.OK, Reason: e.label + ": " + reason}
	if path != "" {
		f.Path = "/" + path
	}
	return f
}

func configured(path string) checks.Tristate {
	if path == "" {
		return checks.No
	}
	return checks.Yes
}

// rateTLS reports protocols, cipher suites, groups, certificates and the
// summary of an endpoint with TLS enabled (design D5, D6).
func (c conf) rateTLS(ctx context.Context, env sysenv.Env, r tlsconf.Rater, e endpoint, mandatory bool) []checks.Finding {
	where := func(name string) (tlsconf.Where, string) {
		v, path, _ := c.value(e, name)
		return tlsconf.Where{Checker: "postfix", Endpoint: e.label, Path: path, Configured: configured(path)}, v
	}
	opt := func(name string) string { // opportunistic or mandatory variant
		if mandatory {
			return e.prefix + "tls_mandatory_" + name
		}
		return e.prefix + "tls_" + name
	}

	w, v := where(opt("protocols"))
	versions, err := tlsconf.ParsePostfixProtocols(v, r.Lib.SupportedVersions())
	out := r.Protocols(w, versions, err)
	if err != nil {
		versions = nil
	}

	w, grade := where(opt("ciphers"))
	if list, _, ok := c.value(e, "tls_"+grade+"_cipherlist"); ok {
		excl, _, _ := c.value(e, e.prefix+"tls_exclude_ciphers")
		if mandatory {
			more, _, _ := c.value(e, e.prefix+"tls_mandatory_exclude_ciphers")
			excl += " " + more
		}
		for x := range strings.FieldsFuncSeq(excl, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
			list += ":!" + x
		}
		out = append(out, r.CipherString(ctx, w, list)...)
	} else {
		out = append(out, info(e, w.Path, "unknown cipher grade "+grade))
	}
	out = append(out, r.TLS13Suites(tlsconf.Where{Checker: "postfix", Endpoint: e.label}, nil)...)

	gw, curves := where("tls_eecdh_auto_curves")
	_, _, haveCurves := c.value(e, "tls_eecdh_auto_curves")
	fw, ffdhe := where("tls_ffdhe_auto_groups")
	if gw.Configured != checks.Yes {
		gw = fw
	}
	value := strings.TrimSpace(curves + " " + ffdhe)
	if value == "" {
		reason := "TLS groups left to OpenSSL; an OpenSSL configuration (tls_config_file) may override the library default"
		if !haveCurves {
			reason = "this Postfix has no tls_eecdh_auto_curves; the library default groups are assumed"
		}
		out = append(out, info(e, "", reason))
	}
	gf, groups := r.Groups(gw, value)
	out = append(out, gf...)

	if e.server() {
		certs := c.certFiles(e)
		if len(certs) == 0 {
			// Without a certificate Postfix offers no STARTTLS, so there is
			// no key exchange to summarize; the settings above show intent.
			return append(out, info(e, "", "no server certificate configured: Postfix cannot offer TLS"))
		}
		cw := tlsconf.Where{Checker: "postfix", Endpoint: e.label}
		for _, f := range certs {
			out = append(out, r.Certificates(env.FS, cw, f)...)
		}
	}
	return append(out, r.Summary(tlsconf.Where{Checker: "postfix", Endpoint: e.label}, groups, versions))
}
