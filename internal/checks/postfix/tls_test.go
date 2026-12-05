package postfix

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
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

// withOpenSSL adds answers of OpenSSL 4.1 (recorded) and the given cipher
// string expansions to fr.
func withOpenSSL(t *testing.T, fr fakeRun, expand map[string]string) fakeRun {
	t.Helper()
	fr.answers[openssl+" version"] = fakeResult{out: fixture(t, "openssl-4.1-version.txt")}
	fr.answers[openssl+" list -tls-groups -tls1_3"] = fakeResult{out: fixture(t, "openssl-4.1-groups-tls13.txt")}
	fr.answers[openssl+" list -tls-groups -tls1_2"] = fakeResult{out: fixture(t, "openssl-4.1-groups-tls12.txt")}
	fr.answers[openssl+" ciphers -s -v ALL"] = fakeResult{out: fixture(t, "openssl-4.1-ciphers.txt")}
	for s, out := range expand {
		fr.answers[openssl+" ciphers -s -v "+s] = fakeResult{out: out}
	}
	return fr
}

const ecdheSuites = "ECDHE-RSA-AES256-GCM-SHA384 TLSv1.2 Kx=ECDH Au=RSA Enc=AESGCM(256) Mac=AEAD\n" +
	"ECDHE-RSA-AES128-SHA SSLv3 Kx=ECDH Au=RSA Enc=AES(128) Mac=SHA1\n"

func files(extra map[string]string) map[string]string {
	m := map[string]string{"usr/bin/openssl": ""}
	for k, v := range extra {
		m[k] = v
	}
	return m
}

func algs(fs []checks.Finding, comp rules.Component) []string {
	var out []string
	for _, f := range fs {
		if f.Component == comp && !f.Summary && f.Algorithm != "" {
			out = append(out, f.Algorithm+":"+string(f.Rating))
		}
	}
	return out
}

func summaryOf(t *testing.T, fs []checks.Finding) checks.Finding {
	t.Helper()
	for _, f := range fs {
		if f.Summary {
			return f
		}
	}
	t.Fatalf("no summary in %+v", fs)
	return checks.Finding{}
}

// Spec "Protocols and cipher suites by level", scenario "Opportunistic
// server on Postfix 3.2", and spec "Postfix TLS groups", scenario
// "Classical groups only".
func TestPostfix32WithTLS(t *testing.T) {
	const medium = "HIGH:MEDIUM:+RC4:@STRENGTH"
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	withCert := files(map[string]string{"etc/postfix/cert.pem": cert(t, key)})
	tlsOn := map[string]string{"smtpd_use_tls": "yes", "smtpd_tls_cert_file": "/etc/postfix/cert.pem"}
	fr := withOpenSSL(t, postfixRun(t, "3.2", tlsOn), map[string]string{medium: ecdheSuites})

	fs := byEndpoint(run(t, withCert, fr, rules.NIST), serverLabel)
	if got, want := algs(fs, rules.Protocol), []string{"TLSv1:red", "TLSv1.1:red", "TLSv1.2:yellow", "TLSv1.3:green"}; !slices.Equal(got, want) {
		t.Errorf("protocols %v, want %v", got, want)
	}
	if !slices.Contains(*fr.calls, openssl+" ciphers -s -v "+medium) {
		t.Errorf("cipher string not expanded: %v", *fr.calls)
	}
	ciphers := algs(fs, rules.Cipher)
	for _, want := range []string{"ECDHE-RSA-AES256-GCM-SHA384:yellow", "ECDHE-RSA-AES128-SHA:red", "TLS_AES_256_GCM_SHA384:green"} {
		if !slices.Contains(ciphers, want) {
			t.Errorf("ciphers %v lack %s", ciphers, want)
		}
	}

	fs = byEndpoint(run(t, withCert, withOpenSSL(t, postfixRun(t, "3.2", tlsOn), map[string]string{medium: ecdheSuites}), rules.CNSA2), serverLabel)
	if got, want := algs(fs, rules.Kex), []string{"X25519:red", "X448:yellow", "prime256v1:red", "secp521r1:yellow", "secp384r1:yellow"}; !slices.Equal(got, want) {
		t.Errorf("groups %v, want %v", got, want)
	}
	if s := summaryOf(t, fs); !strings.Contains(s.Reason, "no post-quantum key exchange offered") {
		t.Errorf("summary %+v", s)
	}
	for _, f := range fs {
		if f.Component == rules.Kex && !f.Summary && f.Configured != checks.No {
			t.Errorf("default curves must be unconfigured: %+v", f)
		}
	}
}

// Spec scenario "Exclusions".
func TestExclusions(t *testing.T) {
	want := "HIGH:@STRENGTH:!aNULL:!kRSA+aRSA"
	fr := withOpenSSL(t, postfixRun(t, "3.2", map[string]string{
		"smtpd_use_tls": "yes", "smtpd_tls_ciphers": "high", "smtpd_tls_exclude_ciphers": "aNULL, kRSA+aRSA",
	}), map[string]string{want: ecdheSuites})
	run(t, files(nil), fr, rules.NIST)
	if !slices.Contains(*fr.calls, openssl+" ciphers -s -v "+want) {
		t.Errorf("calls %v lack %q", *fr.calls, want)
	}
}

// Spec scenarios "Mandatory client", "Submission service with an
// override", "Postfix default groups with OpenSSL 3.5".
func TestPostfix311(t *testing.T) {
	const medium = "aNULL:-aNULL:HIGH:MEDIUM:+RC4:@STRENGTH"
	const high = "aNULL:-aNULL:HIGH:@STRENGTH"
	newRun := func(values map[string]string) fakeRun {
		return withOpenSSL(t, postfixRun(t, "3.11", values), map[string]string{medium: ecdheSuites, high: ecdheSuites})
	}

	all := run(t, files(nil), newRun(map[string]string{"smtp_tls_security_level": "verify"}), rules.BSI)
	client := byEndpoint(all, clientLabel)
	if got, want := algs(client, rules.Protocol), []string{"TLSv1.2:yellow", "TLSv1.3:green"}; !slices.Equal(got, want) {
		t.Errorf("mandatory client protocols %v, want %v", got, want)
	}

	server := byEndpoint(all, serverLabel)
	if got := algs(server, rules.Protocol); len(got) != 4 {
		t.Errorf("opportunistic server protocols %v", got)
	}
	sub := byEndpoint(all, "Postfix submission/inet")
	if got, want := algs(sub, rules.Protocol), []string{"TLSv1.2:yellow", "TLSv1.3:green"}; !slices.Equal(got, want) {
		t.Errorf("submission protocols %v, want %v", got, want)
	}
	for _, f := range sub {
		if f.Component == rules.Protocol && (f.Path != "/etc/postfix/master.cf" && f.Path != "") {
			t.Errorf("submission protocol path %q", f.Path)
		}
	}
	if smtps := byEndpoint(all, "Postfix smtps/inet"); len(algs(smtps, rules.Protocol)) != 2 {
		t.Errorf("wrapper mode service must use mandatory protocols: %v", algs(smtps, rules.Protocol))
	}
	if relay := byEndpoint(all, "Postfix relay/unix (client)"); len(algs(relay, rules.Protocol)) != 2 {
		t.Errorf("relay client override: %v", algs(relay, rules.Protocol))
	}

	groups := algs(server, rules.Kex)
	if len(groups) == 0 || groups[0] != "X25519MLKEM768:green" {
		t.Errorf("groups %v", groups)
	}
	if s := summaryOf(t, server); s.Rating != rules.Green || !strings.Contains(s.Reason, "post-quantum key exchange offered") {
		t.Errorf("summary %+v", s)
	}
	if !slices.Contains(groups, "ffdhe2048:red") {
		t.Errorf("tls_ffdhe_auto_groups missing from %v", groups)
	}

	// Spec scenario "Groups left to OpenSSL".
	empty := byEndpoint(run(t, files(nil), newRun(map[string]string{"tls_eecdh_auto_curves": "", "tls_ffdhe_auto_groups": ""}), rules.NIST), serverLabel)
	found := false
	for _, f := range empty {
		if strings.Contains(f.Reason, "tls_config_file") {
			found = true
		}
		if f.Component == rules.Kex && !f.Summary && f.Configured != checks.No {
			t.Errorf("library default group must be unconfigured: %+v", f)
		}
	}
	if !found || len(algs(empty, rules.Kex)) == 0 {
		t.Errorf("empty groups: %+v", empty)
	}
}

func cert(t *testing.T, key crypto.Signer) string {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "mx.example"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// Spec "Server certificates".
func TestCertificates(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	fr := withOpenSSL(t, postfixRun(t, "3.2", map[string]string{
		"smtpd_tls_security_level": "may",
		"smtpd_tls_cert_file":      "/etc/postfix/rsa.pem",
		"smtpd_tls_eccert_file":    "/etc/postfix/ec.pem",
		"smtpd_tls_dcert_file":     "/etc/postfix/rsa.pem", // duplicate
		"smtpd_tls_chain_files":    "/etc/postfix/locked.pem",
		"smtpd_tls_key_file":       "/etc/postfix/key.pem", // not in the fixed list: never asked for, never read
	}), map[string]string{"HIGH:MEDIUM:+RC4:@STRENGTH": ecdheSuites})
	all := run(t, files(map[string]string{
		"etc/postfix/rsa.pem":    cert(t, rsaKey),
		"etc/postfix/ec.pem":     cert(t, ecKey),
		"etc/postfix/locked.pem": "\x00",
		"etc/postfix/key.pem":    "\x00",
	}), fr, rules.BSI)
	fs := byEndpoint(all, serverLabel)

	keys := algs(fs, rules.Key)
	if want := []string{"rsaEncryption:red", "id-ecPublicKey:yellow"}; !slices.Equal(keys, want) {
		t.Errorf("certificate keys %v, want %v (duplicate path once)", keys, want)
	}
	for _, f := range all {
		if strings.Contains(f.Path, "key.pem") {
			t.Errorf("key file in a finding: %+v", f)
		}
	}
	if os.Geteuid() != 0 {
		skipped := false
		for _, f := range all { // a skipped file's reason is just "permission denied"
			skipped = skipped || (f.Outcome == checks.Skipped && f.Reason == "permission denied" && strings.HasPrefix(f.Path, "/etc/postfix/locked.pem"))
		}
		if !skipped {
			t.Errorf("unreadable certificate not skipped: %+v", fs)
		}
	}
	for _, call := range *fr.calls {
		if strings.Contains(call, "key_file") {
			t.Errorf("asked postconf for a key file: %s", call)
		}
	}
}
