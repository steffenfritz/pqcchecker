package tlsconf

import (
	"slices"
	"strings"
	"testing"

	"github.com/steffenfritz/pqcchecker/internal/checks"
	"github.com/steffenfritz/pqcchecker/internal/rules"
)

func summarize(fs []checks.Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.Algorithm+":"+string(f.Rating))
	}
	return out
}

// Spec "Effective TLS groups".
func TestGroups(t *testing.T) {
	openssl30 := map[string]fakeResult{prog + " version": {out: "OpenSSL 3.0.13 30 Jan 2024\n"}}
	tests := []struct {
		name       string
		answers    map[string]fakeResult
		profile    rules.Profile
		value      string
		want       []string        // algorithm:rating
		configured checks.Tristate // of the group findings
		check      func(t *testing.T, fs []checks.Finding)
	}{
		{
			name: "configured groups", answers: openssl41(t, prog), profile: rules.NIST,
			value:      "X25519MLKEM768:X25519:prime256v1",
			want:       []string{"X25519MLKEM768:green", "X25519:red", "prime256v1:red"},
			configured: checks.Yes,
		},
		{
			name: "configured groups under cnsa2", answers: openssl41(t, prog), profile: rules.CNSA2,
			value:      "X25519MLKEM768:X25519",
			want:       []string{"X25519MLKEM768:yellow", "X25519:red"},
			configured: checks.Yes,
		},
		{
			name: "configured groups under bsi", answers: openssl41(t, prog), profile: rules.BSI,
			value:      "X25519MLKEM768:X25519",
			want:       []string{"X25519MLKEM768:green", "X25519:yellow"},
			configured: checks.Yes,
		},
		{
			name: "library default groups", answers: openssl41(t, prog), profile: rules.NIST,
			value: "",
			want: []string{"X25519MLKEM768:green", "SecP256r1MLKEM768:green", "curveSM2MLKEM768:green", "x25519:red",
				"secp256r1:red", "x448:red", "secp384r1:yellow", "secp521r1:yellow", "curveSM2:red",
				"ffdhe2048:yellow", "ffdhe3072:yellow"},
			configured: checks.No,
		},
		{
			name: "unknown default groups", answers: openssl30, profile: rules.NIST,
			value: "",
			check: func(t *testing.T, fs []checks.Finding) {
				if len(fs) != 1 || fs[0].Rating != rules.Info || !strings.Contains(fs[0].Reason, "default TLS groups unknown") {
					t.Errorf("%+v", fs)
				}
			},
		},
		{
			name: "OpenSSL 3.5 group list syntax", answers: openssl41(t, prog), profile: rules.NIST,
			value: "?*SecP384r1MLKEM1024 / DEFAULT:-ffdhe2048",
			want: []string{"SecP384r1MLKEM1024:green", "X25519MLKEM768:green", "SecP256r1MLKEM768:green", "curveSM2MLKEM768:green",
				"x25519:red", "secp256r1:red", "x448:red", "secp384r1:yellow", "secp521r1:yellow", "curveSM2:red",
				"ffdhe3072:yellow"},
			configured: checks.Yes,
		},
		{
			name: "duplicates and Postfix separators", answers: openssl41(t, prog), profile: rules.NIST,
			value:      "X25519, x25519 P-256 secp256r1",
			want:       []string{"X25519:red", "P-256:red"},
			configured: checks.Yes,
		},
		{
			name: "DEFAULT unknown keeps the other groups", answers: openssl30, profile: rules.NIST,
			value:      "X25519MLKEM768:DEFAULT",
			want:       []string{"DEFAULT:info", "X25519MLKEM768:green"},
			configured: checks.Yes,
		},
		{
			name: "ignorable group not supported", answers: libressl(t, prog, "3.3.6"), profile: rules.NIST,
			value:      "?X25519MLKEM768:X25519",
			want:       []string{"X25519MLKEM768:green", "X25519:red"},
			configured: checks.Yes,
			check: func(t *testing.T, fs []checks.Finding) {
				if fs[0].Supported != checks.No || fs[0].Effective != checks.No {
					t.Errorf("X25519MLKEM768: %+v", fs[0])
				}
				if fs[1].Supported != checks.Yes || fs[1].Effective != checks.Yes {
					t.Errorf("X25519: %+v", fs[1])
				}
			},
		},
		{
			name: "unknown group name", answers: openssl41(t, prog), profile: rules.NIST,
			value:      "X25519:nosuchgroup",
			want:       []string{"X25519:red", "nosuchgroup:info"},
			configured: checks.Yes,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, _ := rater(t, tt.answers, tt.profile)
			fs, groups := r.Groups(where, tt.value)
			if tt.want != nil {
				if got := summarize(fs); !slices.Equal(got, tt.want) {
					t.Errorf("got %v\nwant %v", got, tt.want)
				}
				for _, f := range fs {
					if f.Algorithm == "DEFAULT" {
						continue
					}
					if strings.ContainsAny(f.Algorithm, "?*/") || f.Component != rules.Kex || f.Configured != tt.configured {
						t.Errorf("finding %+v", f)
					}
					if !slices.Contains(groups, f.Algorithm) {
						t.Errorf("%s missing from returned groups %v", f.Algorithm, groups)
					}
				}
			}
			if tt.check != nil {
				tt.check(t, fs)
			}
		})
	}
}

// Spec "Post-quantum key exchange summary".
func TestSummary(t *testing.T) {
	both := []string{"TLSv1.2", "TLSv1.3"}
	tests := []struct {
		name     string
		answers  map[string]fakeResult
		profile  rules.Profile
		groups   []string
		versions []string
		rating   rules.Rating
		reason   string
		hint     bool
	}{
		{"hybrid group offered", openssl41(t, prog), rules.BSI,
			[]string{"X25519MLKEM768", "x25519"}, both, rules.Green, "post-quantum key exchange offered", false},
		{"best post-quantum group under cnsa2", openssl41(t, prog), rules.CNSA2,
			[]string{"X25519MLKEM768", "SecP384r1MLKEM1024"}, both, rules.Green, "post-quantum key exchange offered", false},
		{"TLS 1.3 disabled", openssl41(t, prog), rules.NIST,
			[]string{"X25519MLKEM768", "x25519"}, []string{"TLSv1.2"}, rules.Red, "TLS 1.3 is disabled", true},
		{"library too old", libressl(t, prog, "3.3.6"), rules.NIST,
			[]string{"X25519MLKEM768", "x25519"}, both, rules.Red, "does not support X25519MLKEM768", true},
		{"classical only", openssl41(t, prog), rules.NIST,
			[]string{"x25519", "secp256r1"}, both, rules.Red, "no post-quantum key exchange offered", true},
		{"classical only under bsi", openssl41(t, prog), rules.BSI,
			[]string{"x25519", "secp256r1"}, both, rules.Yellow, "no post-quantum key exchange offered", true},
		{"classical only under cnsa2", openssl41(t, prog), rules.CNSA2,
			[]string{"x25519"}, both, rules.Red, "no post-quantum key exchange offered", true},
		{"unknown groups", openssl41(t, prog), rules.NIST,
			nil, both, rules.Info, "key exchange unknown", false},
		{"unknown versions", openssl41(t, prog), rules.NIST,
			[]string{"X25519MLKEM768"}, nil, rules.Info, "key exchange unknown", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, _ := rater(t, tt.answers, tt.profile)
			f := r.Summary(where, tt.groups, tt.versions)
			if f.Rating != tt.rating || !strings.Contains(f.Reason, tt.reason) || (f.Hint != "") != tt.hint ||
				!f.Summary || f.Component != rules.Kex || !strings.HasPrefix(f.Reason, where.Endpoint) {
				t.Errorf("got %+v", f)
			}
		})
	}

	t.Run("no green claim without library evidence", func(t *testing.T) {
		r := Rater{DB: embedded(t), Profile: rules.NIST, Lib: &Library{}}
		f := r.Summary(where, []string{"X25519MLKEM768"}, both)
		if !strings.Contains(f.Reason, "TLS library support unknown") {
			t.Errorf("got %+v", f)
		}
		r, _ = rater(t, openssl41(t, prog), rules.NIST)
		if f := r.Summary(where, []string{"X25519MLKEM768"}, both); strings.Contains(f.Reason, "unknown") {
			t.Errorf("confirmed support: %+v", f)
		}
	})

	t.Run("assumed library is named", func(t *testing.T) {
		db := embedded(t)
		run := newFakeRun(libressl(t, prog, "4.4.0"))
		l := Detect(t.Context(), env(t, run, "usr/bin/openssl", "opt/homebrew/sbin/dovecot"), db, "opt/homebrew/sbin/dovecot")
		f := Rater{DB: db, Profile: rules.NIST, Lib: l}.Summary(where, []string{"X25519MLKEM768"}, []string{"TLSv1.3"})
		if f.Rating != rules.Green || !strings.Contains(f.Reason, "library match assumed") {
			t.Errorf("got %+v", f)
		}
	})
}

// Spec "libtls default groups".
func TestLibtlsGroups(t *testing.T) {
	tests := []struct {
		name    string
		answers map[string]fakeResult
		profile rules.Profile
		want    []string // algorithm:rating; nil = unknown
	}{
		{"LibreSSL 4.4", libressl(t, prog, "4.4.0"), rules.NIST,
			[]string{"X25519MLKEM768:green", "x25519:red", "secp256r1:red", "secp384r1:yellow"}},
		{"LibreSSL 4.4 under cnsa2", libressl(t, prog, "4.4.0"), rules.CNSA2,
			[]string{"X25519MLKEM768:yellow", "x25519:red", "secp256r1:red", "secp384r1:yellow"}},
		{"LibreSSL 4.3", libressl(t, prog, "4.3.0"), rules.NIST,
			[]string{"x25519:red", "secp256r1:red", "secp384r1:yellow"}},
		{"OpenSSL", openssl41(t, prog), rules.NIST, nil},
		{"LibreSSL too old", libressl(t, prog, "2.9.0"), rules.NIST, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, _ := rater(t, tt.answers, tt.profile)
			fs, groups := r.LibtlsGroups(where)
			if tt.want == nil {
				if len(fs) != 1 || fs[0].Rating != rules.Info || !strings.Contains(fs[0].Reason, "libtls default groups unknown") || groups != nil {
					t.Errorf("want one unknown finding, got %+v, groups %v", fs, groups)
				}
				return
			}
			if got := summarize(fs); !slices.Equal(got, tt.want) {
				t.Errorf("got %v\nwant %v", got, tt.want)
			}
			for _, f := range fs {
				if f.Configured != checks.No || f.Effective != checks.Yes {
					t.Errorf("finding %+v", f)
				}
			}
			if len(groups) != len(tt.want) {
				t.Errorf("groups %v", groups)
			}
		})
	}
}
