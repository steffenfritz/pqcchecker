package rules

import (
	"strconv"
	"strings"
	"unicode"
)

// CompareVersions compares two program versions such as "9.9p1", "3.5.0"
// or "4.3". It returns -1, 0 or +1. Versions are split into runs of digits
// and runs of letters; digit runs compare numerically, letter runs
// lexically, and a digit run sorts after a letter run. Missing trailing
// numeric parts count as zero, so "3.5" equals "3.5.0", and a trailing
// letter suffix makes a version newer ("9.9p1" > "9.9"). This is
// deliberately not SemVer: OpenSSH and distribution versions do not
// follow it.
func CompareVersions(a, b string) int {
	ta, tb := versionTokens(a), versionTokens(b)
	for i := range max(len(ta), len(tb)) {
		// A suffix such as "p1" or "w" makes a version newer than the
		// same version without it.
		switch {
		case i >= len(ta) && !isNumber(tb[i]):
			return -1
		case i >= len(tb) && !isNumber(ta[i]):
			return 1
		}
		x, y := tokenAt(ta, i), tokenAt(tb, i)
		xn, xNum := strconv.Atoi(x)
		yn, yNum := strconv.Atoi(y)
		switch {
		case xNum == nil && yNum == nil:
			if xn != yn {
				return cmp(xn, yn)
			}
		case xNum == nil:
			return 1
		case yNum == nil:
			return -1
		case x != y:
			return strings.Compare(x, y)
		}
	}
	return 0
}

func cmp(a, b int) int {
	if a < b {
		return -1
	}
	return 1
}

func isNumber(s string) bool { _, err := strconv.Atoi(s); return err == nil }

func tokenAt(t []string, i int) string {
	if i < len(t) {
		return t[i]
	}
	return "0"
}

func versionTokens(v string) []string {
	var toks []string
	cur, digit := "", false
	flush := func() {
		if cur != "" {
			toks = append(toks, cur)
		}
		cur = ""
	}
	for _, r := range v {
		switch {
		case unicode.IsDigit(r):
			if !digit {
				flush()
			}
			digit = true
			cur += string(r)
		case unicode.IsLetter(r):
			if digit {
				flush()
			}
			digit = false
			cur += string(r)
		default: // separator
			flush()
		}
	}
	flush()
	return toks
}

func (db *DB) software(id string) *Software {
	for i := range db.Software {
		if db.Software[i].ID == id {
			return &db.Software[i]
		}
	}
	return nil
}

// Supports reports whether version of software supports the algorithm with
// the given ID, according to the feature list. known is false if the
// database has no feature entry for that pair.
func (db *DB) Supports(software, algorithmID, version string) (supported, known bool) {
	sw := db.software(software)
	if sw == nil {
		return false, false
	}
	for _, f := range sw.Features {
		if f.Feature == algorithmID {
			return CompareVersions(version, f.MinVersion) >= 0, true
		}
	}
	return false, false
}

// Default returns the built-in value of setting for version of software:
// the entry with the highest from_version that is not above version. ok is
// false if no entry applies.
func (db *DB) Default(software, setting, version string) (value []string, ok bool) {
	sw := db.software(software)
	if sw == nil {
		return nil, false
	}
	best := ""
	for _, d := range sw.Defaults {
		if d.Setting != setting || CompareVersions(version, d.FromVersion) < 0 {
			continue
		}
		if !ok || CompareVersions(d.FromVersion, best) > 0 {
			value, best, ok = d.Value, d.FromVersion, true
		}
	}
	return value, ok
}

// Names returns all names of the algorithm with the given ID in ctx.
func (db *DB) Names(ctx Context, algorithmID string) []string {
	for _, a := range db.Algorithms {
		if a.ID == algorithmID {
			return a.Names[ctx]
		}
	}
	return nil
}

// Canonical returns the name in ctx that matches name case-insensitively,
// e.g. "X25519" for "x25519" if only one spelling is listed. ok is false if
// no name matches.
func (db *DB) Canonical(ctx Context, name string) (string, bool) {
	if _, ok := db.index[ctx][name]; ok {
		return name, true
	}
	for n := range db.index[ctx] {
		if strings.EqualFold(n, name) {
			return n, true
		}
	}
	return "", false
}
