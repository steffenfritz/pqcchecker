package tlsconf

import (
	"github.com/steffenfritz/pqcchecker/internal/checks"
	"github.com/steffenfritz/pqcchecker/internal/rules"
)

// Where says which endpoint a value belongs to and where it was found.
type Where struct {
	Checker  string // checker name, e.g. "smtp"
	Endpoint string // e.g. "Postfix SMTP server"; starts every reason
	Path     string // FS path of the config file (without leading "/"); "" if unknown
	Line     int    // 0 = unknown
	// Configured is Yes when the value is set explicitly in the config and
	// No when it is the server's or library's built-in default.
	Configured checks.Tristate
}

// Rater rates TLS values of one server through the rule database.
type Rater struct {
	DB      *rules.DB
	Profile rules.Profile
	Lib     *Library // never nil; use &Library{} if unknown
}

// rate builds a finding for name in ctx. The rating always comes from the
// rule database.
func (r Rater) rate(w Where, ctx rules.Context, name string, keySize int, supported, effective checks.Tristate) checks.Finding {
	res := r.DB.Lookup(ctx, name, keySize, r.Profile)
	comp := res.Component
	if comp == "" {
		comp = rules.Contexts[ctx]
	}
	reason := w.Endpoint
	if res.Reason != "" {
		reason += ": " + res.Reason
	}
	f := w.base()
	f.Component, f.Algorithm, f.KeySize = comp, name, keySize
	f.Rating, f.Reason, f.Hint, f.Sources = res.Rating, reason, res.Hint, res.Sources
	f.Supported, f.Effective = supported, effective
	return f
}

// info builds an info finding whose reason starts with the endpoint.
func (w Where) info(component rules.Component, algorithm, reason string) checks.Finding {
	f := w.base()
	f.Component, f.Algorithm = component, algorithm
	f.Rating, f.Reason = rules.Info, w.Endpoint+": "+reason
	return f
}

func (w Where) base() checks.Finding {
	f := checks.Finding{Checker: w.Checker, Line: w.Line, Outcome: checks.OK, Configured: w.Configured}
	if w.Path != "" {
		f.Path = "/" + w.Path
	}
	return f
}

// NoTLS reports an endpoint that does not use TLS at all (rule name "none"
// in context tls-version).
func (r Rater) NoTLS(w Where) checks.Finding {
	f := r.rate(w, rules.TLSVersion, "none", 0, checks.Unknown, checks.Yes)
	f.Reason = w.Endpoint + ": TLS disabled"
	return f
}
