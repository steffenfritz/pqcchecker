// Package rules loads, validates and queries the PQC rule database.
//
// Ratings live only here. Checkers map the names they find in configs to
// algorithm entries through Lookup and never hard-code a rating.
package rules

import (
	"bytes"
	_ "embed"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
)

// SchemaVersion is the rule database format version this code understands.
const SchemaVersion = 1

// maxSize limits how much input Load reads.
const maxSize = 16 << 20

// Rating is the traffic-light rating of a finding.
type Rating string

const (
	Green  Rating = "green"
	Yellow Rating = "yellow"
	Red    Rating = "red"
	Info   Rating = "info"
)

var ratings = []Rating{Green, Yellow, Red, Info}

// Rank orders ratings for summaries, which take the best rating offered:
// green beats yellow beats red beats info.
var Rank = map[Rating]int{Info: 0, Red: 1, Yellow: 2, Green: 3}

// Component is the cryptographic role of an algorithm.
type Component string

const (
	Kex       Component = "kex"
	Signature Component = "signature"
	Cipher    Component = "cipher"
	MAC       Component = "mac"
	Hash      Component = "hash"
	Key       Component = "key"
	Protocol  Component = "protocol" // protocol versions, e.g. TLSv1.2
)

var components = []Component{Kex, Signature, Cipher, MAC, Hash, Key, Protocol}

// Profile selects which guidance the ratings follow.
type Profile string

const (
	NIST  Profile = "nist"
	BSI   Profile = "bsi"
	CNSA2 Profile = "cnsa2"
)

// Profiles lists all supported profiles.
var Profiles = []Profile{NIST, BSI, CNSA2}

// DefaultProfile is used when no profile is selected.
const DefaultProfile = NIST

// ParseProfile accepts exactly the names in Profiles.
func ParseProfile(s string) (Profile, error) {
	if p := Profile(s); slices.Contains(Profiles, p) {
		return p, nil
	}
	return "", fmt.Errorf("unknown profile %q (valid: nist, bsi, cnsa2)", s)
}

// Context is a program plus the role a name has there. The same name can
// mean different things in different contexts: "ssh-rsa" is a key type in
// ssh-key and an RSA/SHA-1 signature in ssh-sig.
type Context string

const (
	SSHKex     Context = "ssh-kex"     // KexAlgorithms
	SSHSig     Context = "ssh-sig"     // HostKeyAlgorithms, PubkeyAcceptedAlgorithms, CASignatureAlgorithms
	SSHKey     Context = "ssh-key"     // key files, authorized_keys, known_hosts
	SSHCipher  Context = "ssh-cipher"  // Ciphers
	SSHMAC     Context = "ssh-mac"     // MACs
	TLSGroup   Context = "tls-group"   // supported groups
	TLSSigAlg  Context = "tls-sigalg"  // signature algorithms
	TLSCipher  Context = "tls-cipher"  // cipher suites
	TLSVersion Context = "tls-version" // SSL/TLS protocol versions
	X509Sig    Context = "x509-sig"    // certificate signature algorithm
	X509Key    Context = "x509-key"    // certificate public key algorithm
	GPGKey     Context = "gpg-key"     // GnuPG key algorithms
)

// Contexts maps every known context to the component of its names.
var Contexts = map[Context]Component{
	SSHKex: Kex, SSHSig: Signature, SSHKey: Key, SSHCipher: Cipher, SSHMAC: MAC,
	TLSGroup: Kex, TLSSigAlg: Signature, TLSCipher: Cipher, TLSVersion: Protocol,
	X509Sig: Signature, X509Key: Key,
	GPGKey: Key,
}

// DB is a loaded and validated rule database.
type DB struct {
	Meta       Meta                         `json:"meta"`
	Algorithms []Algorithm                  `json:"algorithms"`
	Software   []Software                   `json:"software,omitempty"`
	Hints      map[string]map[string]string `json:"hints"` // hint ID -> context or "default" -> text

	index map[Context]map[string]*Algorithm
}

type Meta struct {
	SchemaVersion int               `json:"schema_version"`
	RulesVersion  string            `json:"rules_version"`
	Published     string            `json:"published,omitempty"`
	Sources       map[string]string `json:"sources"`
}

type Algorithm struct {
	ID              string               `json:"id"`
	Component       Component            `json:"component"`
	PQ              bool                 `json:"pq,omitempty"`
	Hybrid          bool                 `json:"hybrid,omitempty"`
	Names           map[Context][]string `json:"names"`
	Rating          ProfileRating        `json:"rating,omitempty"`
	RatingByKeySize []KeySizeRange       `json:"rating_by_keysize,omitempty"`
	Hint            string               `json:"hint,omitempty"`
	Sources         []string             `json:"sources"`
}

// KeySizeRange rates key sizes from Min to Max bits inclusive. A nil Max
// means no upper bound.
type KeySizeRange struct {
	Min    int           `json:"min"`
	Max    *int          `json:"max,omitempty"`
	Rating ProfileRating `json:"rating"`
	Hint   string        `json:"hint,omitempty"`
}

type Software struct {
	ID       string    `json:"id"`
	Features []Feature `json:"features,omitempty"`
	Defaults []Default `json:"defaults,omitempty"`
}

type Feature struct {
	Feature    string `json:"feature"`
	MinVersion string `json:"min_version"`
}

type Default struct {
	FromVersion string   `json:"from_version"`
	Setting     string   `json:"setting"`
	Value       []string `json:"value"`
}

// ProfileRating maps profiles to ratings. In JSON it is either one rating
// for all profiles ("red") or an object keyed by profile. After validation
// every profile has an entry: profiles missing from an object get the nist
// rating.
type ProfileRating map[Profile]Rating

func (pr *ProfileRating) UnmarshalJSON(b []byte) error {
	var s string
	if json.Unmarshal(b, &s) == nil {
		*pr = ProfileRating{}
		for _, p := range Profiles {
			(*pr)[p] = Rating(s)
		}
		return nil
	}
	var m map[Profile]Rating
	if err := json.Unmarshal(b, &m); err != nil {
		return err
	}
	*pr = m
	return nil
}

//go:embed rules.json
var embedded []byte

// Embedded loads the rule database compiled into the binary.
func Embedded() (*DB, error) {
	return Load(bytes.NewReader(embedded))
}

// LoadFile loads an external rule database. It does not verify signatures.
func LoadFile(path string) (*DB, error) {
	f, err := os.Open(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, fmt.Errorf("rule file %s does not exist", path)
	case errors.Is(err, fs.ErrPermission):
		return nil, fmt.Errorf("rule file %s: permission denied", path)
	case err != nil:
		return nil, fmt.Errorf("rule file %s: %w", path, err)
	}
	defer f.Close()
	db, err := Load(f)
	if err != nil {
		return nil, fmt.Errorf("rule file %s: %w", path, err)
	}
	return db, nil
}

// Load reads, strictly decodes and validates a rule database.
func Load(r io.Reader) (*DB, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxSize+1))
	if err != nil {
		return nil, fmt.Errorf("read rules: %w", err)
	}
	if len(data) > maxSize {
		return nil, fmt.Errorf("rules exceed %d bytes", maxSize)
	}

	// Check the version before strict decoding, so a file from a newer
	// format reports the version mismatch instead of an unknown field.
	var head struct {
		Meta struct {
			SchemaVersion int `json:"schema_version"`
		} `json:"meta"`
	}
	if err := json.Unmarshal(data, &head); err != nil {
		return nil, fmt.Errorf("parse rules: %w", err)
	}
	if v := head.Meta.SchemaVersion; v != SchemaVersion {
		return nil, fmt.Errorf("unsupported schema_version %d (supported: %d)", v, SchemaVersion)
	}

	// json/v2 rejects duplicate keys, which v1 silently resolves to the
	// last value. A duplicate "rating" in a reviewed diff must not hide.
	var db DB
	if err := jsonv2.Unmarshal(data, &db, jsonv2.RejectUnknownMembers(true)); err != nil {
		return nil, fmt.Errorf("parse rules: %w", err)
	}
	if err := db.validate(); err != nil {
		return nil, fmt.Errorf("invalid rules: %w", err)
	}
	return &db, nil
}

// validate checks consistency, normalizes ratings and builds the name index.
// It reports all problems at once, since the input is often generated.
func (db *DB) validate() error {
	var errs []error
	fail := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	hintOK := func(h string) bool { _, ok := db.Hints[h]; return h == "" || ok }

	if db.Meta.RulesVersion == "" {
		fail("meta: rules_version is empty")
	}
	for id, texts := range db.Hints {
		if _, ok := texts["default"]; !ok {
			fail("hint %q: missing \"default\" text", id)
		}
		for k := range texts {
			if _, ok := Contexts[Context(k)]; !ok && k != "default" {
				fail("hint %q: unknown context %q", id, k)
			}
		}
	}
	db.index = map[Context]map[string]*Algorithm{}
	seen := map[string]bool{}
	for i := range db.Algorithms {
		a := &db.Algorithms[i]
		where := fmt.Sprintf("algorithm %q", a.ID)
		switch {
		case a.ID == "":
			fail("algorithm #%d: empty id", i)
		case seen[a.ID]:
			fail("%s: duplicate id", where)
		}
		seen[a.ID] = true

		if !slices.Contains(components, a.Component) {
			fail("%s: invalid component %q", where, a.Component)
		}

		switch {
		case (a.Rating == nil) == (len(a.RatingByKeySize) == 0):
			fail("%s: needs exactly one of rating and rating_by_keysize", where)
		case a.Rating != nil:
			errs = append(errs, a.Rating.check(where)...)
		default:
			errs = append(errs, checkRanges(where, a.RatingByKeySize)...)
		}

		if !hintOK(a.Hint) {
			fail("%s: unknown hint %q", where, a.Hint)
		}
		for j, r := range a.RatingByKeySize {
			if !hintOK(r.Hint) {
				fail("%s: rating_by_keysize[%d]: unknown hint %q", where, j, r.Hint)
			}
		}
		for _, s := range a.Sources {
			if _, ok := db.Meta.Sources[s]; !ok {
				fail("%s: unknown source %q", where, s)
			}
		}

		for ctx, names := range a.Names {
			comp, ok := Contexts[ctx]
			switch {
			case !ok:
				fail("%s: unknown context %q", where, ctx)
				continue
			case comp != a.Component:
				fail("%s: context %q is for component %q, entry has %q", where, ctx, comp, a.Component)
				continue
			}
			if db.index[ctx] == nil {
				db.index[ctx] = map[string]*Algorithm{}
			}
			for _, n := range names {
				if n == "" {
					fail("%s: empty name in context %q", where, ctx)
					continue
				}
				if prev, ok := db.index[ctx][n]; ok {
					fail("%s: name %q in context %q is already used by %q", where, n, ctx, prev.ID)
					continue
				}
				db.index[ctx][n] = a
			}
		}
	}
	for _, sw := range db.Software {
		for _, f := range sw.Features {
			if !seen[f.Feature] {
				fail("software %q: feature %q is not an algorithm id", sw.ID, f.Feature)
			}
		}
	}
	return errors.Join(errs...)
}

// check validates the profiles and ratings and fills profiles missing from
// an object with the nist rating.
func (pr ProfileRating) check(where string) []error {
	var errs []error
	for p, r := range pr {
		if !slices.Contains(Profiles, p) {
			errs = append(errs, fmt.Errorf("%s: unknown profile %q", where, p))
		}
		if !slices.Contains(ratings, r) {
			errs = append(errs, fmt.Errorf("%s: invalid rating %q", where, r))
		}
	}
	nist, ok := pr[NIST]
	if !ok {
		return append(errs, fmt.Errorf("%s: rating has no %q entry", where, NIST))
	}
	for _, p := range Profiles {
		if _, ok := pr[p]; !ok {
			pr[p] = nist
		}
	}
	return errs
}

// checkRanges requires ranges that start at 0, have no gaps or overlaps and
// end with an open range, so every key size maps to exactly one range.
func checkRanges(where string, rs []KeySizeRange) []error {
	var errs []error
	fail := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	next := 0
	for i, r := range rs {
		w := fmt.Sprintf("%s: rating_by_keysize[%d]", where, i)
		if r.Min != next {
			fail("%s: min is %d, want %d (ranges must start at 0 without gaps or overlaps)", w, r.Min, next)
		}
		last := i == len(rs)-1
		switch {
		case r.Max == nil && !last:
			fail("%s: only the last range may omit max", w)
		case r.Max != nil && last:
			fail("%s: the last range must omit max", w)
		case r.Max != nil && *r.Max < r.Min:
			fail("%s: max %d is below min %d", w, *r.Max, r.Min)
		case r.Max != nil:
			next = *r.Max + 1
		}
		errs = append(errs, r.Rating.check(w)...)
	}
	return errs
}

// Result is the outcome of a Lookup.
type Result struct {
	AlgorithmID string
	Name        string // the name as passed to Lookup
	Component   Component
	PQ          bool // the algorithm is post-quantum or a PQ hybrid
	Rating      Rating
	Hint        string
	Sources     []string
	Reason      string // why the rating is Info, if it is
}

// Lookup rates the algorithm called name in ctx under profile p. keySize is
// in bits (RSA/DSA/DH modulus, elliptic curve size, symmetric key length),
// 0 means unknown. Lookup never fails: anything it cannot rate comes back as
// Info with a Reason.
func (db *DB) Lookup(ctx Context, name string, keySize int, p Profile) Result {
	res := Result{Name: name, Rating: Info}
	if _, ok := Contexts[ctx]; !ok {
		res.Reason = fmt.Sprintf("unknown context %q", ctx)
		return res
	}
	a, ok := db.index[ctx][name]
	if !ok {
		res.Reason = "unknown algorithm"
		return res
	}
	res.AlgorithmID, res.Component, res.Sources, res.PQ = a.ID, a.Component, a.Sources, a.PQ
	res.Hint = db.hintText(a.Hint, ctx)

	pr := a.Rating
	if pr == nil {
		if keySize <= 0 {
			res.Reason = "key size unknown"
			return res
		}
		r := findRange(a.RatingByKeySize, keySize)
		pr = r.Rating
		if r.Hint != "" {
			res.Hint = db.hintText(r.Hint, ctx)
		}
	}
	rating, ok := pr[p]
	if !ok {
		res.Reason = fmt.Sprintf("unknown profile %q", p)
		return res
	}
	res.Rating = rating
	return res
}

// findRange returns the range containing size. Validation guarantees one
// exists for any positive size.
func findRange(rs []KeySizeRange, size int) KeySizeRange {
	for _, r := range rs {
		if size >= r.Min && (r.Max == nil || size <= *r.Max) {
			return r
		}
	}
	return rs[len(rs)-1]
}

// Hint returns the text of hint id for ctx, falling back to its default.
func (db *DB) Hint(id string, ctx Context) string { return db.hintText(id, ctx) }

func (db *DB) hintText(id string, ctx Context) string {
	m := db.Hints[id]
	if t, ok := m[string(ctx)]; ok {
		return t
	}
	return m["default"]
}
