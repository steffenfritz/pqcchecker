package opensmtpd

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/steffenfritz/pqcchecker/internal/checks"
	"github.com/steffenfritz/pqcchecker/internal/rules"
)

const openssl = "/usr/bin/openssl"

func fixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// libressl answers like LibreSSL of the given version.
func libressl(t *testing.T, version string) map[string]string {
	return map[string]string{
		openssl + " version":        "LibreSSL " + version + "\n",
		openssl + " ciphers -v ALL": fixture(t, "libressl-ciphers-all.txt"),
		openssl + " ciphers -v TLSv1.3:TLSv1.2+AEAD+ECDHE:TLSv1.2+AEAD+DHE": fixture(t, "libressl-ciphers-secure.txt"),
		openssl + " ciphers -v ECDHE+AESGCM":                                fixture(t, "libressl-ciphers-ecdhe-aesgcm.txt"),
	}
}

// system has smtpd and openssl in the base system and smtpd.conf conf.
func system(conf string, extra map[string]string) map[string]string {
	m := map[string]string{"usr/sbin/smtpd": "", "usr/bin/openssl": "", "etc/mail/smtpd.conf": conf}
	for k, v := range extra {
		m[k] = v
	}
	return m
}

// of returns the findings whose reason starts with endpoint.
func of(fs []checks.Finding, endpoint string) []checks.Finding {
	var out []checks.Finding
	for _, f := range fs {
		if strings.HasPrefix(f.Reason, endpoint) {
			out = append(out, f)
		}
	}
	return out
}

func algs(fs []checks.Finding, c rules.Component) []string {
	var out []string
	for _, f := range fs {
		if f.Component == c && !f.Summary && f.Algorithm != "" {
			out = append(out, f.Algorithm)
		}
	}
	return out
}

func summary(t *testing.T, fs []checks.Finding) checks.Finding {
	t.Helper()
	for _, f := range fs {
		if f.Summary {
			return f
		}
	}
	t.Fatalf("no summary in\n%s", dump(fs))
	return checks.Finding{}
}

func dump(fs []checks.Finding) string {
	var b strings.Builder
	for _, f := range fs {
		fmt.Fprintf(&b, "%s | %s | %s | %s | %s:%d | %s\n", f.Outcome, f.Rating, f.Component, f.Algorithm, f.Path, f.Line, f.Reason)
	}
	return b.String()
}

const certs = `pki mail cert "/etc/ssl/mail.crt"
pki mail key "/etc/ssl/private/mail.key"
`

// Spec "OpenSMTPD endpoints" and "OpenSMTPD TLS mode".
func TestEndpointsAndMode(t *testing.T) {
	def := fixture(t, "openbsd-default.conf")
	t.Run("OpenBSD default", func(t *testing.T) {
		fs := runWith(t, system(def, nil), libressl(t, "4.4.0"), rules.NIST)
		lo := of(fs, "OpenSMTPD listen on lo0 (no TLS)")
		if len(lo) != 1 || lo[0].Rating != rules.Info || !strings.HasSuffix(lo[0].Reason, "local only, no TLS") || lo[0].Line != 12 {
			t.Errorf("lo0: %s", dump(lo))
		}
		out := of(fs, `OpenSMTPD action "outbound" (opportunistic STARTTLS)`)
		if len(algs(out, rules.Protocol)) == 0 || len(algs(out, rules.Kex)) == 0 {
			t.Errorf("outbound not rated:\n%s", dump(fs))
		}
		var labels []string
		for _, f := range fs {
			if l, _, ok := strings.Cut(f.Reason, ")"); ok && strings.HasPrefix(l, "OpenSMTPD ") && !slices.Contains(labels, l) {
				labels = append(labels, l)
			}
		}
		if want := []string{"OpenSMTPD listen on lo0 (no TLS", `OpenSMTPD action "outbound" (opportunistic STARTTLS`}; !slices.Equal(labels, want) {
			t.Errorf("endpoints %v, want %v", labels, want)
		}
	})

	for _, p := range []rules.Profile{rules.NIST, rules.BSI, rules.CNSA2} {
		t.Run("public listener without TLS under "+string(p), func(t *testing.T) {
			fs := of(runWith(t, system("listen on em0\n", nil), libressl(t, "4.4.0"), p), "OpenSMTPD listen on em0")
			if len(fs) != 1 || fs[0].Rating != rules.Red || !strings.HasSuffix(fs[0].Reason, "TLS disabled") || fs[0].Path != "/etc/mail/smtpd.conf" {
				t.Errorf("got\n%s", dump(fs))
			}
		})
	}

	tests := []struct {
		name, conf, endpoint string
		rating               rules.Rating
		reason               string // suffix of the single finding; "" = TLS rated
	}{
		{"relay without TLS", `action "out" relay host "smtp+notls://mx.example.org"` + "\n", `OpenSMTPD action "out" (no TLS)`, rules.Red, "TLS disabled"},
		{"local LMTP relay", `action "lmtp" relay host "lmtp://127.0.0.1:24"` + "\n", `OpenSMTPD action "lmtp" (no TLS)`, rules.Info, "local only, no TLS"},
		{"loopback address listener", "listen on ::1 port 2525\n", "OpenSMTPD listen on ::1 port 2525 (no TLS)", rules.Info, "local only, no TLS"},
		{"TLS listener without pki", "listen on em0 tls\n", "OpenSMTPD listen on em0 (STARTTLS offered)", rules.Info, "no pki: smtpd refuses this configuration"},
		{"undefined relay pki", `action "p" relay pki nothere` + "\n", `OpenSMTPD action "p" (opportunistic STARTTLS)`, rules.Info, "pki nothere not defined: smtpd refuses this configuration"},
		{"host table with tls", `action "ht" relay host <relays> tls` + "\n", `OpenSMTPD action "ht" (TLS required)`, "", ""},
		{"tls with notls", `action "x" relay host "smtp+notls://mx" tls` + "\n", `OpenSMTPD action "x" (no TLS)`, rules.Info, "tls with smtp+notls: smtpd refuses this configuration"},
		{"required relay", `action "s" relay host "smtps://mx.example.org"` + "\n", `OpenSMTPD action "s" (TLS required)`, "", ""},
		{"relay with tls", `action "t" relay tls no-verify` + "\n", `OpenSMTPD action "t" (TLS required)`, "", ""},
		{"host table", `action "h" relay host <relays>` + "\n", `OpenSMTPD action "h" (TLS mode from the host table unknown)`, "", ""},
		{"required listener", certs + "listen on em0 port 587 tls-require pki mail\n", "OpenSMTPD listen on em0 port 587 (STARTTLS required)", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fs := of(runWith(t, system(tt.conf, nil), libressl(t, "4.4.0"), rules.NIST), tt.endpoint)
			if tt.reason == "" {
				if len(algs(fs, rules.Protocol)) == 0 {
					t.Errorf("not rated:\n%s", dump(fs))
				}
				return
			}
			if len(fs) != 1 || fs[0].Rating != tt.rating || !strings.HasSuffix(fs[0].Reason, tt.reason) {
				t.Errorf("got\n%s", dump(fs))
			}
		})
	}
}

// Spec "OpenSMTPD protocols and cipher suites" and "OpenSMTPD TLS groups".
func TestTLSSettings(t *testing.T) {
	const listener = "OpenSMTPD listen on em0 (STARTTLS offered)"
	t.Run("defaults with LibreSSL 4.4", func(t *testing.T) {
		for _, tt := range []struct {
			p     rules.Profile
			mlkem rules.Rating
		}{{rules.NIST, rules.Green}, {rules.BSI, rules.Green}, {rules.CNSA2, rules.Yellow}} {
			fs := of(runWith(t, system(certs+"listen on em0 tls pki mail\n", nil), libressl(t, "4.4.0"), tt.p), listener)
			if got := algs(fs, rules.Protocol); !slices.Equal(got, []string{"TLSv1.2", "TLSv1.3"}) {
				t.Errorf("%s protocols %v", tt.p, got)
			}
			var tls12, tls13 []string
			for _, f := range fs {
				if f.Component != rules.Cipher || f.Algorithm == "" {
					continue
				}
				if strings.HasPrefix(f.Algorithm, "AEAD-") {
					tls13 = append(tls13, f.Algorithm)
				} else {
					tls12 = append(tls12, f.Algorithm)
				}
				if f.Configured != checks.No {
					t.Errorf("default cipher marked configured: %+v", f)
				}
			}
			if want := []string{"ECDHE-ECDSA-CHACHA20-POLY1305", "ECDHE-RSA-AES256-GCM-SHA384", "ECDHE-ECDSA-AES256-GCM-SHA384"}; !slices.Equal(tls12, want) {
				t.Errorf("%s TLS 1.2 suites %v, want %v (no DHE)", tt.p, tls12, want)
			}
			if len(tls13) != 3 {
				t.Errorf("%s TLS 1.3 suites %v", tt.p, tls13)
			}
			groups := algs(fs, rules.Kex)
			if len(groups) != 4 || groups[0] != "X25519MLKEM768" {
				t.Errorf("%s groups %v", tt.p, groups)
			}
			for _, f := range fs {
				if f.Algorithm == "X25519MLKEM768" && (f.Rating != tt.mlkem || f.Configured != checks.No) {
					t.Errorf("%s X25519MLKEM768: %+v", tt.p, f)
				}
			}
			if s := summary(t, fs); !strings.HasSuffix(s.Reason, "post-quantum key exchange offered") || s.Rating != tt.mlkem {
				t.Errorf("%s summary %+v", tt.p, s)
			}
		}
	})

	t.Run("global cipher setting and relay DHE", func(t *testing.T) {
		conf := `smtp ciphers "ECDHE+AESGCM"` + "\n" + `action "out" relay` + "\n" + `action "sec" relay ciphers secure` + "\n"
		fs := runWith(t, system(conf, nil), libressl(t, "4.4.0"), rules.NIST)
		out := of(fs, `OpenSMTPD action "out"`)
		var tls12 []checks.Finding
		for _, f := range out {
			if f.Component == rules.Cipher && !strings.HasPrefix(f.Algorithm, "AEAD-") && f.Algorithm != "" {
				tls12 = append(tls12, f)
			}
		}
		if len(tls12) != 2 || tls12[0].Line != 1 || tls12[0].Configured != checks.Yes {
			t.Errorf("relay suites from smtp ciphers:\n%s", dump(tls12))
		}
		if !slices.Contains(algs(of(fs, `OpenSMTPD action "sec"`), rules.Cipher), "DHE-RSA-AES256-GCM-SHA384") {
			t.Errorf("a client keeps DHE suites:\n%s", dump(fs))
		}
	})

	t.Run("listener protocols and dhe", func(t *testing.T) {
		conf := "pki mail cert \"/etc/ssl/mail.crt\" dhe auto\nlisten on em0 smtps pki mail protocols \"tlsv1.3\"\n"
		fs := of(runWith(t, system(conf, nil), libressl(t, "4.4.0"), rules.NIST), "OpenSMTPD listen on em0 (implicit TLS)")
		if got := algs(fs, rules.Protocol); !slices.Equal(got, []string{"TLSv1.3"}) {
			t.Errorf("protocols %v", got)
		}
		if !slices.Contains(algs(fs, rules.Cipher), "DHE-RSA-AES256-GCM-SHA384") {
			t.Errorf("dhe auto keeps DHE suites:\n%s", dump(fs))
		}
	})

	t.Run("only DHE suites on a listener", func(t *testing.T) {
		answers := libressl(t, "4.4.0")
		answers[openssl+" ciphers -v DHE-RSA-AES256-GCM-SHA384"] = "DHE-RSA-AES256-GCM-SHA384 TLSv1.2 Kx=DH       Au=RSA  Enc=AESGCM(256) Mac=AEAD\n"
		fs := of(runWith(t, system(certs+"listen on em0 tls pki mail ciphers \"DHE-RSA-AES256-GCM-SHA384\"\n", nil), answers, rules.NIST), listener)
		if !slices.ContainsFunc(fs, func(f checks.Finding) bool {
			return strings.Contains(f.Reason, "selects only DHE suites") && f.Line == 3
		}) {
			t.Errorf("no DHE-only finding:\n%s", dump(fs))
		}
	})

	t.Run("older LibreSSL", func(t *testing.T) {
		fs := of(runWith(t, system(certs+"listen on em0 tls pki mail\n", nil), libressl(t, "4.3.0"), rules.NIST), listener)
		if s := summary(t, fs); !strings.HasSuffix(s.Reason, "no post-quantum key exchange offered") || !strings.Contains(s.Hint, "LibreSSL >= 4.4") {
			t.Errorf("summary %+v", s)
		}
		for _, f := range fs {
			if f.Component == rules.Kex && f.Hint != "" && !strings.Contains(f.Hint, "libtls") {
				t.Errorf("group hint suggests a setting OpenSMTPD lacks: %+v", f)
			}
		}
	})

	t.Run("libtls on OpenSSL", func(t *testing.T) {
		answers := map[string]string{openssl + " version": "OpenSSL 3.5.0 8 Apr 2025\n"}
		fs := of(runWith(t, system(certs+"listen on em0 tls pki mail\n", nil), answers, rules.NIST), listener)
		if !slices.ContainsFunc(fs, func(f checks.Finding) bool { return strings.Contains(f.Reason, "libtls default groups unknown") }) {
			t.Errorf("no unknown groups finding:\n%s", dump(fs))
		}
		if s := summary(t, fs); !strings.HasSuffix(s.Reason, "key exchange unknown") {
			t.Errorf("summary %+v", s)
		}
	})
}

func cert(t *testing.T, key crypto.Signer) string {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "mail.example"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// Spec "OpenSMTPD certificates".
func TestCertificates(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	conf := `pki a cert "/etc/ssl/a.crt"
pki a key "/etc/ssl/private/a.key"
pki b cert "/etc/ssl/b.crt"
pki b key "/etc/ssl/private/b.key"
listen on em0 tls pki a pki b
action "out" relay pki b
`
	files := system(conf, map[string]string{
		"etc/ssl/a.crt":         cert(t, rsaKey),
		"etc/ssl/b.crt":         cert(t, ecKey),
		"etc/ssl/private/a.key": "\x00",
		"etc/ssl/private/b.key": "\x00",
	})
	fs := runWith(t, files, libressl(t, "4.4.0"), rules.NIST)
	keys := func(endpoint string) []string {
		var out []string
		for _, f := range of(fs, endpoint) {
			if f.Component == rules.Key {
				out = append(out, f.Path+" "+f.Algorithm)
			}
		}
		return out
	}
	if got, want := keys("OpenSMTPD listen on em0"), []string{"/etc/ssl/a.crt#1 rsaEncryption", "/etc/ssl/b.crt#1 id-ecPublicKey"}; !slices.Equal(got, want) {
		t.Errorf("listener keys %v, want %v", got, want)
	}
	if got, want := keys(`OpenSMTPD action "out"`), []string{"/etc/ssl/b.crt#1 id-ecPublicKey"}; !slices.Equal(got, want) {
		t.Errorf("relay keys %v, want %v", got, want)
	}
	for _, f := range fs {
		if strings.Contains(f.Path, ".key") || f.Outcome == checks.Skipped {
			t.Errorf("key file touched or skipped finding: %+v", f)
		}
	}

	t.Run("unreadable certificate", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root can read files with mode 0000")
		}
		files := system(certs+"listen on em0 tls pki mail\n", map[string]string{"etc/ssl/mail.crt": "\x00"})
		fs := runWith(t, files, libressl(t, "4.4.0"), rules.NIST)
		if !slices.ContainsFunc(fs, func(f checks.Finding) bool {
			return f.Path == "/etc/ssl/mail.crt" && f.Outcome == checks.Skipped && f.Reason == "permission denied"
		}) {
			t.Errorf("want skipped permission denied:\n%s", dump(fs))
		}
	})
}
