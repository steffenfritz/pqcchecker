package opensmtpd

import (
	"context"
	"errors"
	"io/fs"
	"net"
	"path"
	"slices"
	"strings"

	"github.com/steffenfritz/pqcchecker/internal/checks"
	"github.com/steffenfritz/pqcchecker/internal/rules"
	"github.com/steffenfritz/pqcchecker/internal/sysenv"
	"github.com/steffenfritz/pqcchecker/internal/tlsconf"
)

// Checker is the OpenSMTPD checker.
type Checker struct{ env sysenv.Env }

// New returns a checker that reads the system through env.
func New(env sysenv.Env) *Checker { return &Checker{env: env} }

func (c *Checker) Name() string { return "opensmtpd" }
func (c *Checker) OS() []string { return []string{"linux", "freebsd", "openbsd", "darwin"} }

const name = "opensmtpd"

// confCandidates returns the configuration paths to try for smtpd at prog
// (design D2): OpenBSD, FreeBSD and Homebrew use etc/mail, Debian etc,
// Arch etc/smtpd.
func confCandidates(prog string) []string {
	return []string{
		path.Join(sysenv.ConfDir(prog, "mail"), "smtpd.conf"),
		path.Join(sysenv.ConfDir(prog, ""), "smtpd.conf"),
		path.Join(sysenv.ConfDir(prog, "smtpd"), "smtpd.conf"),
	}
}

func (c *Checker) Run(ctx context.Context, db *rules.DB, p rules.Profile) []checks.Finding {
	prog := sysenv.FindProg(c.env.FS, "sbin/smtpd", sysenv.Prefixes)
	if prog == "" {
		return []checks.Finding{{Checker: name, Rating: rules.Info, Outcome: checks.NotFound, Reason: "OpenSMTPD (smtpd) not found"}}
	}
	conf := ""
	tried := confCandidates(prog)
	for _, cand := range tried {
		// A permission error still means the file is there; reading reports it.
		if _, err := fs.Stat(c.env.FS, cand); !errors.Is(err, fs.ErrNotExist) {
			conf = cand
			break
		}
	}
	if conf == "" {
		return []checks.Finding{{Checker: name, Rating: rules.Info, Outcome: checks.NotFound,
			Reason: "smtpd.conf not found (tried /" + strings.Join(tried, ", /") + ")"}}
	}
	cfg := parseConfig(c.env.FS, conf)
	var out []checks.Finding
	for _, e := range cfg.errs {
		reason := e.err.Error()
		if errors.Is(e.err, fs.ErrPermission) {
			reason = "permission denied"
		}
		out = append(out, checks.Finding{Checker: name, Path: "/" + e.path, Rating: rules.Info, Outcome: checks.Skipped, Reason: reason})
	}
	for _, pr := range cfg.problems {
		out = append(out, checks.Finding{Checker: name, Path: "/" + pr.file, Line: pr.line, Rating: rules.Info, Outcome: checks.OK, Reason: pr.msg})
	}
	eps := cfg.endpoints()
	if len(eps) == 0 {
		return out
	}
	r := tlsconf.Rater{DB: db, Profile: p, Lib: tlsconf.Detect(ctx, c.env, db, prog)}
	if f := r.Lib.Finding(name); f != nil {
		out = append(out, *f)
	}
	// The generic advice is to change the group setting, which OpenSMTPD
	// does not have; only a newer libtls helps.
	libtls := db.Hint("libtls-group-add-pq", rules.TLSGroup)
	generic := []string{db.Hint("tls-group-add-pq", rules.TLSGroup), db.Hint("ec-small-kex", rules.TLSGroup)}
	for _, e := range eps {
		for _, f := range cfg.rate(ctx, c.env.FS, r, e) {
			if slices.Contains(generic, f.Hint) {
				f.Hint = libtls
			}
			out = append(out, f)
		}
	}
	return out
}

// endpoint is a listener or relay (design D3) with its TLS mode (D4).
type endpoint struct {
	pos
	label              string // starts every reason, includes the mode
	server             bool
	tls                bool   // TLS is used at all
	local              bool   // only loopback or a local socket
	refused            string // why smtpd refuses this endpoint; not rated
	pkis               []string
	ciphers, protocols string
}

var listenModes = map[string]string{"tls": "STARTTLS offered", "tls-require": "STARTTLS required", "smtps": "implicit TLS"}

func (c *config) endpoints() []endpoint {
	var eps []endpoint
	for _, l := range c.listeners {
		e := endpoint{pos: l.pos, server: true, pkis: l.pkis, ciphers: l.ciphers, protocols: l.protocols,
			label: "OpenSMTPD listen on " + l.iface, local: loopback(l.iface)}
		if l.port != "" {
			e.label += " port " + l.port
		}
		mode, ok := listenModes[l.mode]
		e.tls = ok
		if !ok {
			mode = "no TLS"
		}
		e.label += " (" + mode + ")"
		if e.tls && len(l.pkis) == 0 {
			e.refused = "no pki: smtpd refuses this configuration"
		}
		eps = append(eps, c.checkPKIs(e))
	}
	for _, rl := range c.relays {
		e := endpoint{pos: rl.pos, ciphers: rl.ciphers, protocols: rl.protocols, label: `OpenSMTPD action "` + rl.name + `"`}
		if rl.pki != "" {
			e.pkis = []string{rl.pki}
		}
		mode := "opportunistic STARTTLS"
		e.tls = true
		switch scheme, host := splitURL(rl.host); {
		case strings.HasPrefix(rl.host, "<"):
			mode = "TLS mode from the host table unknown"
			if rl.tls {
				mode = "TLS required"
			}
		case scheme == "smtp+notls" || scheme == "lmtp":
			e.tls, mode, e.local = false, "no TLS", host == "" || loopback(host)
			if rl.tls {
				e.refused = "tls with " + scheme + ": smtpd refuses this configuration"
			}
		case scheme == "smtp+tls" || scheme == "smtps" || rl.tls:
			mode = "TLS required"
		case scheme != "smtp":
			e.refused = "unknown relay protocol " + scheme
		}
		e.label += " (" + mode + ")"
		eps = append(eps, c.checkPKIs(e))
	}
	return eps
}

// checkPKIs marks an endpoint that names an undefined pki; smtpd exits.
func (c *config) checkPKIs(e endpoint) endpoint {
	for _, p := range e.pkis {
		if c.pkis[p] == nil && e.refused == "" {
			e.refused = "pki " + p + " not defined: smtpd refuses this configuration"
		}
	}
	return e
}

// splitURL returns the scheme and host of a relay URL
// "[proto://[label@]]host[:port]"; the scheme defaults to smtp.
func splitURL(u string) (scheme, host string) {
	scheme, rest, ok := strings.Cut(u, "://")
	if !ok {
		scheme, rest = "smtp", u
	}
	if i := strings.LastIndex(rest, "@"); i >= 0 {
		rest = rest[i+1:]
	}
	if h, _, err := net.SplitHostPort(rest); err == nil {
		rest = h
	}
	return strings.ToLower(scheme), strings.Trim(rest, "[]")
}

// loopback reports whether an interface, host name or address is loopback.
// shortcut: interface groups and host names other than lo, lo0 and
// localhost are not resolved; upgrade if users report loopback aliases.
func loopback(s string) bool {
	switch strings.ToLower(s) {
	case "lo", "lo0", "localhost":
		return true
	}
	ip := net.ParseIP(s)
	return ip != nil && ip.IsLoopback()
}

// rate reports one endpoint.
func (c *config) rate(ctx context.Context, fsys fs.FS, r tlsconf.Rater, e endpoint) []checks.Finding {
	w := tlsconf.Where{Checker: name, Endpoint: e.label, Path: e.file, Line: e.line, Configured: checks.Yes}
	switch {
	case e.refused != "":
		return []checks.Finding{info(w, e.refused)}
	case !e.tls && e.local:
		return []checks.Finding{info(w, "local only, no TLS")}
	case !e.tls:
		return []checks.Finding{r.NoTLS(w)}
	}
	// at returns the Where for a value set at p, or a built-in default.
	at := func(p pos, set bool) tlsconf.Where {
		if !set {
			return tlsconf.Where{Checker: name, Endpoint: e.label, Configured: checks.No}
		}
		return tlsconf.Where{Checker: name, Endpoint: e.label, Path: p.file, Line: p.line, Configured: checks.Yes}
	}

	versions, err := tlsconf.ParseLibtlsProtocols(e.protocols, r.Lib.SupportedVersions())
	out := r.Protocols(at(e.pos, e.protocols != ""), versions, err)
	if err != nil {
		versions = nil
	}

	cw, ciphers := at(e.pos, e.ciphers != ""), e.ciphers
	if ciphers == "" && c.ciphers != "" {
		cw, ciphers = at(c.ciphersAt, true), c.ciphers
	}
	suites := r.CipherString(ctx, cw, tlsconf.LibtlsCiphers(ciphers))
	if e.server && !c.dhe(e) {
		// libtls disables DHE unless a pki sets dhe auto or legacy; a
		// client offers DHE suites regardless.
		all := len(suites)
		suites = slices.DeleteFunc(suites, func(f checks.Finding) bool { return strings.HasPrefix(f.Algorithm, "DHE-") })
		if all > 0 && len(suites) == 0 {
			suites = append(suites, info(cw, "the cipher string selects only DHE suites, which libtls disables without pki … dhe"))
		}
	}
	out = append(out, suites...)
	out = append(out, r.TLS13Suites(at(pos{}, false), nil)...)

	gf, groups := r.LibtlsGroups(at(pos{}, false))
	out = append(out, gf...)

	for _, p := range e.pkis {
		if cert := c.pkis[p].cert; cert != "" {
			out = append(out, r.Certificates(fsys, at(pos{}, false), strings.TrimPrefix(cert, "/"))...)
		}
	}
	return append(out, r.Summary(at(pos{}, false), groups, versions))
}

// dhe reports whether one of the endpoint's pki entries enables DHE.
func (c *config) dhe(e endpoint) bool {
	return slices.ContainsFunc(e.pkis, func(p string) bool { return c.pkis[p].dhe == "auto" || c.pkis[p].dhe == "legacy" })
}

func info(w tlsconf.Where, reason string) checks.Finding {
	f := checks.Finding{Checker: name, Line: w.Line, Rating: rules.Info, Outcome: checks.OK, Reason: w.Endpoint + ": " + reason}
	if w.Path != "" {
		f.Path = "/" + w.Path
	}
	return f
}
