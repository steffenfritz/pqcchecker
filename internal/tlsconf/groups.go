package tlsconf

import (
	"slices"
	"strings"

	"github.com/steffenfritz/pqcchecker/internal/checks"
	"github.com/steffenfritz/pqcchecker/internal/rules"
)

// Groups reports one kex finding per TLS group (design D7) and returns the
// group names for Summary. An empty value means the
// library default. The value may use the OpenSSL >= 3.5 syntax: "/"
// separates tuples, "?" marks ignorable and "*" key-share groups, "-"
// removes a group and DEFAULT expands to the built-in list. Commas and
// whitespace (Postfix) separate like colons.
func (r Rater) Groups(w Where, value string) (fs []checks.Finding, groups []string) {
	defaults, haveDefaults := r.Lib.DefaultGroups()
	if strings.TrimSpace(value) == "" {
		if !haveDefaults {
			return []checks.Finding{w.info(rules.Kex, "", "default TLS groups unknown: "+r.Lib.String())}, nil
		}
		w.Configured = checks.No
		value = strings.Join(defaults, ":")
	}

	var names []string // in order, without duplicates
	var removed []string
	add := func(n string) {
		if !slices.ContainsFunc(names, func(x string) bool { return groupKey(x) == groupKey(n) }) {
			names = append(names, n)
		}
	}
	for tok := range strings.FieldsFuncSeq(value, func(c rune) bool { return strings.ContainsRune(":/, \t", c) }) {
		tok = strings.TrimLeft(tok, "?*")
		switch {
		case strings.HasPrefix(tok, "-"):
			removed = append(removed, groupKey(tok[1:]))
		case strings.EqualFold(tok, "DEFAULT"):
			if !haveDefaults {
				fs = append(fs, w.info(rules.Kex, "DEFAULT", "default TLS groups unknown: "+r.Lib.String()))
				continue
			}
			for _, d := range defaults {
				add(d)
			}
		case tok != "":
			add(tok)
		}
	}

	for _, n := range names {
		if slices.Contains(removed, groupKey(n)) {
			continue
		}
		name := n
		if c, ok := r.DB.Canonical(rules.TLSGroup, n); ok {
			name = c
		}
		sup := r.supportsGroup(name)
		eff := checks.Yes
		if sup == checks.No {
			eff = checks.No
		}
		groups = append(groups, name)
		fs = append(fs, r.rate(w, rules.TLSGroup, name, 0, sup, eff))
	}
	return fs, groups
}

// supportsGroup is yes if the library supports the group in TLS 1.3 or
// TLS 1.2.
func (r Rater) supportsGroup(name string) checks.Tristate {
	s13, s12 := r.Lib.SupportsGroup(name, "TLSv1.3"), r.Lib.SupportsGroup(name, "TLSv1.2")
	switch {
	case s13 == checks.Yes || s12 == checks.Yes:
		return checks.Yes
	case s13 == checks.No && s12 == checks.No:
		return checks.No
	}
	return checks.Unknown
}

// Summary says whether the endpoint offers a post-quantum key exchange
// (design D8): TLS 1.3 enabled, an effective post-quantum group, and a
// library that supports it. Its rating is the best one offered, as for SSH.
// groups and versions are nil when unknown.
func (r Rater) Summary(w Where, groups, versions []string) checks.Finding {
	f := w.base()
	f.Component, f.Rating, f.Summary = rules.Kex, rules.Info, true
	if groups == nil || versions == nil {
		f.Reason = w.Endpoint + ": key exchange unknown"
		return f
	}
	tls13 := slices.Contains(versions, "TLSv1.3")
	var pq, classical []rules.Result
	var unsupportedPQ string
	confirmed := false // the library is known to support an offered PQ group
	for _, g := range groups {
		res := r.DB.Lookup(rules.TLSGroup, g, 0, r.Profile)
		switch {
		case !res.PQ && r.supportsGroup(g) != checks.No:
			classical = append(classical, res)
		case !res.PQ:
		case r.Lib.SupportsGroup(g, "TLSv1.3") == checks.No:
			unsupportedPQ = g
		default:
			pq = append(pq, res)
			confirmed = confirmed || r.Lib.SupportsGroup(g, "TLSv1.3") == checks.Yes
		}
	}
	best := func(rs []rules.Result) rules.Rating {
		b := rules.Info
		for _, res := range rs {
			if rules.Rank[res.Rating] > rules.Rank[b] {
				b = res.Rating
			}
		}
		return b
	}

	switch {
	case tls13 && len(pq) > 0:
		f.Rating = best(pq)
		f.Reason = w.Endpoint + ": post-quantum key exchange offered"
		if !confirmed {
			f.Reason += " (TLS library support unknown)"
		}
	case len(pq) > 0:
		f.Rating = best(classical)
		f.Reason = w.Endpoint + ": no post-quantum key exchange: TLS 1.3 is disabled, post-quantum groups need TLS 1.3"
		f.Hint = r.DB.Hint("tls-enable-13", rules.TLSVersion)
	case unsupportedPQ != "":
		f.Rating = best(classical)
		f.Reason = w.Endpoint + ": no post-quantum key exchange: " + r.Lib.String() + " does not support " + unsupportedPQ
		f.Hint = r.DB.Hint("tls-group-add-pq", rules.TLSGroup)
	default:
		f.Rating = best(classical)
		f.Reason = w.Endpoint + ": no post-quantum key exchange offered"
		f.Hint = r.DB.Hint("tls-group-add-pq", rules.TLSGroup)
	}
	if r.Lib.Assumed {
		f.Reason += " (library match assumed: " + r.Lib.String() + ")"
	}
	return f
}

// LibtlsGroups rates the default groups of libtls, which sets its own list
// instead of the libssl default (OpenSMTPD has no group setting). Only
// LibreSSL's libtls defaults are known; libtls on OpenSSL (libretls) is
// reported as unknown.
func (r Rater) LibtlsGroups(w Where) (fs []checks.Finding, groups []string) {
	var defaults []string
	ok := false
	if r.Lib.Kind == LibreSSL {
		defaults, ok = r.DB.Default(LibreSSL, "LibtlsGroups", r.Lib.Version)
	}
	if !ok {
		return []checks.Finding{w.info(rules.Kex, "", "libtls default groups unknown: "+r.Lib.String())}, nil
	}
	w.Configured = checks.No
	return r.Groups(w, strings.Join(defaults, ":"))
}
