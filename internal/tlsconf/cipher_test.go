package tlsconf

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/steffenfritz/pqcchecker/internal/checks"
	"github.com/steffenfritz/pqcchecker/internal/rules"
)

const prog = "/usr/bin/openssl"

var where = Where{Checker: "smtp", Endpoint: "Postfix SMTP server", Path: "etc/postfix/main.cf", Line: 12, Configured: checks.Yes}

func rater(t *testing.T, answers map[string]fakeResult, p rules.Profile) (Rater, fakeRun) {
	t.Helper()
	run := newFakeRun(answers)
	db := embedded(t)
	l := Detect(context.Background(), env(t, run, "usr/bin/openssl"), db, "usr/sbin/postfix")
	*run.calls = nil
	return Rater{DB: db, Profile: p, Lib: l}, run
}

const expanded = `TLS_AES_256_GCM_SHA384         TLSv1.3 Kx=any      Au=any   Enc=AESGCM(256)            Mac=AEAD
TLS_AES_128_GCM_SHA256         TLSv1.3 Kx=any      Au=any   Enc=AESGCM(128)            Mac=AEAD
ECDHE-ECDSA-AES256-GCM-SHA384  TLSv1.2 Kx=ECDH     Au=ECDSA Enc=AESGCM(256)            Mac=AEAD
ECDHE-RSA-AES128-GCM-SHA256    TLSv1.2 Kx=ECDH     Au=RSA   Enc=AESGCM(128)            Mac=AEAD
`

// Spec "Cipher string expansion".
func TestCipherString(t *testing.T) {
	ctx := context.Background()
	answers := merge(openssl41(t, prog), map[string]fakeResult{
		prog + " ciphers -s -v ECDHE+AESGCM:!aNULL": {out: expanded},
		prog + " ciphers -s -v 3DES":                {out: "DES-CBC3-SHA SSLv3 Kx=RSA Au=RSA Enc=3DES(168) Mac=SHA1\n"},
		prog + " ciphers -s -v NOSUCH":              {stderr: "Error in cipher list\n", err: errors.New("exit status 1")},
		prog + " ciphers -s -v SLOW":                {err: errors.New("openssl timed out after 5s")},
		prog + " ciphers -s -v TLSONLY":             {out: "TLS_AES_256_GCM_SHA384 TLSv1.3 Kx=any Au=any Enc=AESGCM(256) Mac=AEAD\n"},
	})

	t.Run("expanded cipher string", func(t *testing.T) {
		r, _ := rater(t, answers, rules.NIST)
		fs := r.CipherString(ctx, where, "ECDHE+AESGCM:!aNULL")
		var got []string
		for _, f := range fs {
			got = append(got, f.Algorithm)
			if f.Component != rules.Cipher || f.Effective != checks.Yes || f.Supported != checks.Yes ||
				f.Configured != checks.Yes || f.Rating != rules.Yellow || f.Checker != "smtp" ||
				f.Path != "/etc/postfix/main.cf" || f.Line != 12 || f.Reason != "Postfix SMTP server" || f.Hint == "" {
				t.Errorf("finding %+v", f)
			}
		}
		if want := []string{"ECDHE-ECDSA-AES256-GCM-SHA384", "ECDHE-RSA-AES128-GCM-SHA256"}; !slices.Equal(got, want) {
			t.Errorf("suites %v, want %v (TLS 1.3 suites are not part of a cipher string)", got, want)
		}
	})

	t.Run("longest allowed string is passed on", func(t *testing.T) {
		r, run := rater(t, answers, rules.NIST)
		r.CipherString(ctx, where, strings.Repeat("A", maxCipherString))
		if len(*run.calls) != 1 {
			t.Errorf("calls %v", *run.calls)
		}
	})

	t.Run("weak suite under each profile", func(t *testing.T) {
		for _, p := range rules.Profiles {
			r, _ := rater(t, answers, p)
			fs := r.CipherString(ctx, where, "3DES")
			if len(fs) != 1 || fs[0].Algorithm != "DES-CBC3-SHA" || fs[0].Rating != rules.Red {
				t.Errorf("%s: %+v", p, fs)
			}
		}
	})

	rejected := []struct{ name, s string }{
		{"shell metacharacters", "HIGH;rm -rf /"},
		{"quote", `HIGH'`},
		{"newline", "HIGH\n-engine x"},
		{"empty", ""},
		{"leading dash would be an option", "-engine"},
		{"over-long", strings.Repeat("A", maxCipherString+1)},
	}
	for _, tt := range rejected {
		t.Run("rejected "+tt.name, func(t *testing.T) {
			r, run := rater(t, answers, rules.NIST)
			fs := r.CipherString(ctx, where, tt.s)
			if len(*run.calls) != 0 {
				t.Errorf("ran %v", *run.calls)
			}
			if len(fs) != 1 || fs[0].Rating != rules.Info || !strings.Contains(fs[0].Reason, "unparsable cipher string") || fs[0].Algorithm != "" {
				t.Errorf("findings %+v", fs)
			}
		})
	}

	infos := []struct{ name, s, reason string }{
		{"openssl error", "NOSUCH", "Error in cipher list (exit status 1)"},
		{"timeout", "SLOW", "timed out"},
		{"no TLS 1.2 suite", "TLSONLY", "selects no TLS 1.2 cipher suite"},
	}
	for _, tt := range infos {
		t.Run(tt.name, func(t *testing.T) {
			r, _ := rater(t, answers, rules.NIST)
			fs := r.CipherString(ctx, where, tt.s)
			if len(fs) != 1 || fs[0].Rating != rules.Info || !strings.Contains(fs[0].Reason, tt.reason) {
				t.Errorf("findings %+v", fs)
			}
		})
	}

	t.Run("unknown library", func(t *testing.T) {
		r := Rater{DB: embedded(t), Profile: rules.NIST, Lib: &Library{}}
		fs := r.CipherString(ctx, where, "HIGH")
		if len(fs) != 1 || fs[0].Rating != rules.Info || !strings.Contains(fs[0].Reason, "unknown TLS library") {
			t.Errorf("findings %+v", fs)
		}
	})

	t.Run("LibreSSL has no -s", func(t *testing.T) {
		r, run := rater(t, merge(libressl(t, prog, "3.3.6"), map[string]fakeResult{
			prog + " ciphers -v HIGH": {out: "ECDHE-RSA-AES256-GCM-SHA384 TLSv1.2 Kx=ECDH Au=RSA Enc=AESGCM(256) Mac=AEAD\n"},
		}), rules.NIST)
		if fs := r.CipherString(ctx, where, "HIGH"); len(fs) != 1 || fs[0].Rating != rules.Yellow {
			t.Errorf("findings %+v, calls %v", fs, *run.calls)
		}
	})
}

func TestTLS13Suites(t *testing.T) {
	r, _ := rater(t, openssl41(t, prog), rules.CNSA2)
	fs := r.TLS13Suites(where, nil)
	var got []string
	for _, f := range fs {
		got = append(got, f.Algorithm+":"+string(f.Rating))
		if f.Configured != checks.No || f.Effective != checks.Yes || f.Supported != checks.Yes {
			t.Errorf("default suite %+v", f)
		}
	}
	want := []string{"TLS_AES_256_GCM_SHA384:green", "TLS_CHACHA20_POLY1305_SHA256:yellow", "TLS_AES_128_GCM_SHA256:yellow"}
	if !slices.Equal(got, want) {
		t.Errorf("default suites %v, want %v", got, want)
	}

	fs = r.TLS13Suites(where, []string{"TLS_AES_128_CCM_SHA256"})
	if len(fs) != 1 || fs[0].Configured != checks.Yes || fs[0].Supported != checks.Unknown || fs[0].Effective != checks.Yes {
		t.Errorf("configured suite %+v", fs)
	}

	empty := Rater{DB: embedded(t), Profile: rules.NIST, Lib: &Library{}}
	if fs := empty.TLS13Suites(where, nil); len(fs) != 1 || fs[0].Rating != rules.Info {
		t.Errorf("unknown library %+v", fs)
	}
}

func TestLibtlsCiphers(t *testing.T) {
	for in, want := range map[string]string{
		"":             "TLSv1.3:TLSv1.2+AEAD+ECDHE:TLSv1.2+AEAD+DHE",
		"SECURE":       "TLSv1.3:TLSv1.2+AEAD+ECDHE:TLSv1.2+AEAD+DHE",
		"compat":       "HIGH:!aNULL",
		"legacy":       "HIGH:MEDIUM:!aNULL",
		"insecure":     "ALL:!aNULL:!eNULL",
		"ECDHE+AESGCM": "ECDHE+AESGCM",
	} {
		if got := LibtlsCiphers(in); got != want {
			t.Errorf("LibtlsCiphers(%q) = %q, want %q", in, got, want)
		}
	}
}
