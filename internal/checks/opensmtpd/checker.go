package opensmtpd

import (
	"context"
	"errors"
	"io/fs"
	"path"
	"strings"

	"github.com/steffenfritz/pqcchecker/internal/checks"
	"github.com/steffenfritz/pqcchecker/internal/rules"
	"github.com/steffenfritz/pqcchecker/internal/sysenv"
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
	return out
}
