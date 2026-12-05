package tlsconf

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/steffenfritz/pqcchecker/internal/checks"
	"github.com/steffenfritz/pqcchecker/internal/rules"
	"github.com/steffenfritz/pqcchecker/internal/sysenv"
)

// realCert creates a self-signed certificate with crypto/x509.
func realCert(t *testing.T, key crypto.Signer) []byte {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "mail.example"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// fakeCert builds a certificate structure with arbitrary algorithm OIDs,
// for algorithms crypto/x509 cannot create (SHA-1, ML-DSA, unknown OIDs).
// The signature is not valid; the tool never verifies it.
func fakeCert(t *testing.T, keyOID, sigOID asn1.ObjectIdentifier, keyParams, pub []byte) []byte {
	t.Helper()
	var c certificate
	raw := func(tag int, compound bool, b []byte) asn1.RawValue {
		return asn1.RawValue{Tag: tag, IsCompound: compound, Bytes: b}
	}
	c.TBS.Version = 2
	c.TBS.Serial = raw(asn1.TagInteger, false, []byte{1})
	c.TBS.SigAlg.Algorithm = sigOID
	c.TBS.Issuer = raw(asn1.TagSequence, true, nil)
	c.TBS.Validity = raw(asn1.TagSequence, true, nil)
	c.TBS.Subject = raw(asn1.TagSequence, true, nil)
	c.TBS.SPKI.Algorithm.Algorithm = keyOID
	if keyParams != nil {
		c.TBS.SPKI.Algorithm.Parameters = asn1.RawValue{FullBytes: keyParams}
	}
	c.TBS.SPKI.PublicKey = asn1.BitString{Bytes: pub, BitLength: 8 * len(pub)}
	c.SigAlg.Algorithm = sigOID
	der, err := asn1.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func oid(t *testing.T, s string) asn1.ObjectIdentifier {
	t.Helper()
	var o asn1.ObjectIdentifier
	for p := range strings.SplitSeq(s, ".") {
		var n int
		for _, c := range p {
			n = n*10 + int(c-'0')
		}
		o = append(o, n)
	}
	return o
}

func pemOf(blocks ...*pem.Block) string {
	var b strings.Builder
	for _, bl := range blocks {
		b.Write(pem.EncodeToMemory(bl))
	}
	return b.String()
}

func certBlock(der []byte) *pem.Block { return &pem.Block{Type: "CERTIFICATE", Bytes: der} }

// Spec "Certificate inspection".
func TestCertificates(t *testing.T) {
	rsa2048, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	rsaPub, _ := asn1.Marshal(struct {
		N *big.Int
		E int
	}{new(big.Int).Lsh(big.NewInt(1), 3071), 65537})
	brainpool384, _ := asn1.Marshal(oid(t, "1.3.36.3.3.2.8.1.1.11"))

	keyDER, err := x509.MarshalPKCS8PrivateKey(rsa2048)
	if err != nil {
		t.Fatal(err)
	}
	keyBlock := &pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}

	tests := []struct {
		name    string
		pem     string
		profile rules.Profile
		want    []string // path suffix, algorithm, key size, rating
	}{
		{"RSA certificate under bsi", pemOf(certBlock(realCert(t, rsa2048))), rules.BSI,
			[]string{"#1 rsaEncryption 2048 red", "#1 sha256WithRSAEncryption 0 yellow"}},
		{"ECDSA P-384 under cnsa2", pemOf(certBlock(realCert(t, p384))), rules.CNSA2,
			[]string{"#1 id-ecPublicKey 384 yellow", "#1 ecdsa-with-SHA384 0 yellow"}},
		{"Ed25519 under cnsa2", pemOf(certBlock(realCert(t, ed))), rules.CNSA2,
			[]string{"#1 id-Ed25519 0 red", "#1 id-Ed25519 0 red"}},
		{"private key and chain", pemOf(keyBlock, certBlock(realCert(t, p384)), certBlock(realCert(t, rsa2048))), rules.NIST,
			[]string{"#1 id-ecPublicKey 384 yellow", "#1 ecdsa-with-SHA384 0 yellow",
				"#2 rsaEncryption 2048 yellow", "#2 sha256WithRSAEncryption 0 yellow"}},
		{"SHA-1 signature", pemOf(certBlock(fakeCert(t, oid(t, "1.2.840.113549.1.1.1"), oid(t, "1.2.840.113549.1.1.5"), nil, rsaPub))), rules.NIST,
			[]string{"#1 rsaEncryption 3072 yellow", "#1 sha1WithRSAEncryption 0 red"}},
		{"ML-DSA-65", pemOf(certBlock(fakeCert(t, oid(t, "2.16.840.1.101.3.4.3.18"), oid(t, "2.16.840.1.101.3.4.3.18"), nil, []byte{1, 2, 3}))), rules.BSI,
			[]string{"#1 id-ml-dsa-65 0 green", "#1 id-ml-dsa-65 0 green"}},
		{"brainpool curve", pemOf(certBlock(fakeCert(t, oid(t, "1.2.840.10045.2.1"), oid(t, "1.2.840.10045.4.3.3"), brainpool384, []byte{4, 1, 2}))), rules.NIST,
			[]string{"#1 id-ecPublicKey 384 yellow", "#1 ecdsa-with-SHA384 0 yellow"}},
		{"unknown key algorithm", pemOf(certBlock(fakeCert(t, oid(t, "1.2.3.4.5"), oid(t, "1.2.840.113549.1.1.11"), nil, []byte{1}))), rules.NIST,
			[]string{"#1 1.2.3.4.5 0 info", "#1 sha256WithRSAEncryption 0 yellow"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "cert.pem"), []byte(tt.pem), 0o644); err != nil {
				t.Fatal(err)
			}
			r := Rater{DB: embedded(t), Profile: tt.profile, Lib: &Library{}}
			fs := r.Certificates(os.DirFS(dir), where, "cert.pem")
			var got []string
			for _, f := range fs {
				_, pos, _ := strings.Cut(f.Path, "cert.pem")
				got = append(got, strings.Join([]string{pos, f.Algorithm, strconv.Itoa(f.KeySize), string(f.Rating)}, " "))
				if f.Line != 0 || f.Effective != checks.Yes || !strings.HasPrefix(f.Path, "/cert.pem#") {
					t.Errorf("finding %+v", f)
				}
				// No private key material in any field (spec "File with private key and certificate chain").
				dump := strings.Join([]string{f.Path, f.Algorithm, f.Reason, f.Hint}, "|")
				for i := 0; i+16 <= len(keyDER); i += 16 {
					if strings.Contains(dump, string(keyDER[i:i+16])) {
						t.Fatalf("private key bytes in finding %+v", f)
					}
				}
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("got  %v\nwant %v", got, tt.want)
			}
		})
	}
}

func TestCertificateFileProblems(t *testing.T) {
	dir := t.TempDir()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.WriteFile(filepath.Join(dir, "secret.pem"), []byte("x"), 0))
	must(os.WriteFile(filepath.Join(dir, "big.pem"), []byte(strings.Repeat("x", sysenv.MaxFileSize+1)), 0o644))
	must(os.WriteFile(filepath.Join(dir, "key.pem"), []byte(pemOf(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1, 2, 3}})), 0o644))
	must(os.WriteFile(filepath.Join(dir, "garbage.pem"), []byte(pemOf(certBlock([]byte{0x30, 0x01}))), 0o644))
	must(syscall.Mkfifo(filepath.Join(dir, "fifo.pem"), 0o644))

	r := Rater{DB: embedded(t), Profile: rules.NIST, Lib: &Library{}}
	tests := []struct {
		path    string
		outcome checks.Outcome
		reason  string
	}{
		{"missing.pem", checks.NotFound, "certificate file not found"},
		{"secret.pem", checks.Skipped, "permission denied"},
		{"big.pem", checks.OK, "larger than"},
		{"fifo.pem", checks.OK, "not a regular file"},
		{"key.pem", checks.OK, "no certificate in file"},
		{"garbage.pem", checks.OK, "unparsable certificate"},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			if tt.path == "secret.pem" && os.Geteuid() == 0 {
				t.Skip("root can read mode 0000 files")
			}
			fs := r.Certificates(os.DirFS(dir), where, tt.path)
			if len(fs) != 1 || fs[0].Outcome != tt.outcome || fs[0].Rating != rules.Info ||
				!strings.Contains(fs[0].Reason, tt.reason) || !strings.HasPrefix(fs[0].Path, "/"+tt.path) {
				t.Errorf("got %+v", fs)
			}
		})
	}
}
