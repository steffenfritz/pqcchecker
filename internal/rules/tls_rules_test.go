package rules

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestTLSNamesKnown checks that every TLS group and cipher suite printed by
// the recorded OpenSSL 4.1 and LibreSSL 3.3 output has a rule entry.
func TestTLSNamesKnown(t *testing.T) {
	db, err := Embedded()
	if err != nil {
		t.Fatal(err)
	}
	read := func(name string) string {
		data, err := os.ReadFile(filepath.Join("testdata", name))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	for _, f := range []string{"openssl-4.1-groups-tls13.txt", "openssl-4.1-groups-tls12.txt"} {
		for g := range strings.SplitSeq(strings.TrimSpace(read(f)), ":") {
			if r := db.Lookup(TLSGroup, g, 0, NIST); r.Reason == "unknown algorithm" {
				t.Errorf("%s: group %q has no rule entry", f, g)
			}
		}
	}
	for _, f := range []string{"openssl-4.1-ciphers.txt", "libressl-3.3-ciphers.txt"} {
		for line := range strings.Lines(read(f)) {
			fields := strings.Fields(line)
			if len(fields) == 0 {
				continue
			}
			if r := db.Lookup(TLSCipher, fields[0], 0, NIST); r.Reason == "unknown algorithm" {
				t.Errorf("%s: cipher suite %q has no rule entry", f, fields[0])
			}
		}
	}
}

// TestTLSRatings checks one name per row of the rating table in the
// add-tls-foundation design (D14) and the spec scenarios, under all
// profiles.
func TestTLSRatings(t *testing.T) {
	db, err := Embedded()
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		ctx              Context
		name             string
		keySize          int
		nist, bsi, cnsa2 Rating
		pq               bool
		comp             Component
	}{
		{TLSGroup, "X25519MLKEM768", 0, Green, Green, Yellow, true, Kex},
		{TLSGroup, "SecP256r1MLKEM768", 0, Green, Green, Yellow, true, Kex},
		{TLSGroup, "SecP384r1MLKEM1024", 0, Green, Green, Green, true, Kex},
		{TLSGroup, "curveSM2MLKEM768", 0, Green, Green, Yellow, true, Kex},
		{TLSGroup, "MLKEM512", 0, Green, Yellow, Yellow, true, Kex},
		{TLSGroup, "MLKEM768", 0, Green, Yellow, Yellow, true, Kex},
		{TLSGroup, "MLKEM1024", 0, Green, Yellow, Green, true, Kex},
		{TLSGroup, "x25519", 0, Red, Yellow, Red, false, Kex},
		{TLSGroup, "X25519", 0, Red, Yellow, Red, false, Kex},
		{TLSGroup, "x448", 0, Red, Yellow, Yellow, false, Kex},
		{TLSGroup, "secp256r1", 0, Red, Yellow, Red, false, Kex},
		{TLSGroup, "prime256v1", 0, Red, Yellow, Red, false, Kex},
		{TLSGroup, "P-384", 0, Yellow, Yellow, Yellow, false, Kex},
		{TLSGroup, "secp521r1", 0, Yellow, Yellow, Yellow, false, Kex},
		{TLSGroup, "brainpoolP256r1", 0, Red, Yellow, Red, false, Kex},
		{TLSGroup, "brainpoolP256r1tls13", 0, Red, Yellow, Red, false, Kex},
		{TLSGroup, "brainpoolP384r1", 0, Yellow, Yellow, Yellow, false, Kex},
		{TLSGroup, "curveSM2", 0, Red, Yellow, Red, false, Kex},
		{TLSGroup, "ffdhe2048", 0, Yellow, Red, Red, false, Kex},
		{TLSGroup, "ffdhe4096", 0, Yellow, Yellow, Yellow, false, Kex},
		{TLSCipher, "TLS_AES_256_GCM_SHA384", 0, Green, Green, Green, false, Cipher},
		{TLSCipher, "AEAD-AES256-GCM-SHA384", 0, Green, Green, Green, false, Cipher},
		{TLSCipher, "TLS_AES_128_GCM_SHA256", 0, Green, Green, Yellow, false, Cipher},
		{TLSCipher, "TLS_AES_128_CCM_SHA256", 0, Green, Green, Yellow, false, Cipher},
		{TLSCipher, "TLS_AES_128_CCM_8_SHA256", 0, Yellow, Red, Red, false, Cipher},
		{TLSCipher, "TLS_CHACHA20_POLY1305_SHA256", 0, Yellow, Yellow, Yellow, false, Cipher},
		{TLSCipher, "ECDHE-RSA-AES256-GCM-SHA384", 0, Yellow, Yellow, Yellow, false, Cipher},
		{TLSCipher, "DHE-RSA-AES128-CCM", 0, Yellow, Yellow, Yellow, false, Cipher},
		{TLSCipher, "ECDHE-ECDSA-CHACHA20-POLY1305", 0, Yellow, Yellow, Yellow, false, Cipher},
		{TLSCipher, "AES256-GCM-SHA384", 0, Red, Red, Yellow, false, Cipher},
		{TLSCipher, "CAMELLIA128-SHA256", 0, Red, Red, Yellow, false, Cipher},
		{TLSCipher, "ECDHE-RSA-AES128-SHA", 0, Red, Red, Red, false, Cipher},
		{TLSCipher, "DHE-DSS-AES256-GCM-SHA384", 0, Red, Red, Red, false, Cipher},
		{TLSCipher, "ADH-AES256-GCM-SHA384", 0, Red, Red, Red, false, Cipher},
		{TLSCipher, "DES-CBC3-SHA", 0, Red, Red, Red, false, Cipher},
		{TLSCipher, "RC4-MD5", 0, Red, Red, Red, false, Cipher},
		{TLSCipher, "NULL-SHA256", 0, Red, Red, Red, false, Cipher},
		{TLSVersion, "TLSv1.3", 0, Green, Green, Green, false, Protocol},
		{TLSVersion, "TLSv1.2", 0, Yellow, Yellow, Yellow, false, Protocol},
		{TLSVersion, "TLSv1.1", 0, Red, Red, Red, false, Protocol},
		{TLSVersion, "TLSv1", 0, Red, Red, Red, false, Protocol},
		{TLSVersion, "SSLv3", 0, Red, Red, Red, false, Protocol},
		{TLSVersion, "none", 0, Red, Red, Red, false, Protocol}, // no TLS at all (add-postfix-checker D7)
		{X509Key, "rsaEncryption", 2048, Yellow, Red, Red, false, Key},
		{X509Key, "rsaEncryption", 3072, Yellow, Yellow, Yellow, false, Key},
		{X509Key, "id-ecPublicKey", 224, Red, Red, Red, false, Key},
		{X509Key, "id-ecPublicKey", 256, Red, Yellow, Red, false, Key},
		{X509Key, "id-ecPublicKey", 383, Red, Yellow, Red, false, Key},
		{X509Key, "id-ecPublicKey", 384, Yellow, Yellow, Yellow, false, Key},
		{X509Key, "id-Ed25519", 0, Red, Yellow, Red, false, Key},
		{X509Key, "id-Ed448", 0, Yellow, Yellow, Yellow, false, Key},
		{X509Key, "id-dsa", 0, Red, Red, Red, false, Key},
		{X509Key, "id-ml-dsa-44", 0, Green, Yellow, Yellow, true, Key},
		{X509Key, "id-ml-dsa-65", 0, Green, Green, Yellow, true, Key},
		{X509Key, "id-ml-dsa-87", 0, Green, Green, Green, true, Key},
		{X509Sig, "sha256WithRSAEncryption", 0, Yellow, Yellow, Yellow, false, Signature},
		{X509Sig, "rsassaPss", 0, Yellow, Yellow, Yellow, false, Signature},
		{X509Sig, "ecdsa-with-SHA384", 0, Yellow, Yellow, Yellow, false, Signature},
		{X509Sig, "id-Ed25519", 0, Red, Yellow, Red, false, Signature},
		{X509Sig, "id-Ed448", 0, Yellow, Yellow, Yellow, false, Signature},
		{X509Sig, "sha1WithRSAEncryption", 0, Red, Red, Red, false, Signature},
		{X509Sig, "ecdsa-with-SHA1", 0, Red, Red, Red, false, Signature},
		{X509Sig, "md5WithRSAEncryption", 0, Red, Red, Red, false, Signature},
		{X509Sig, "id-ml-dsa-65", 0, Green, Green, Yellow, true, Signature},
	}
	for _, tt := range tests {
		for p, want := range map[Profile]Rating{NIST: tt.nist, BSI: tt.bsi, CNSA2: tt.cnsa2} {
			r := db.Lookup(tt.ctx, tt.name, tt.keySize, p)
			if r.Rating != want || r.PQ != tt.pq || r.Component != tt.comp {
				t.Errorf("%s %s %d %s: rating %q pq %v component %q, want %q pq %v component %q",
					tt.ctx, tt.name, tt.keySize, p, r.Rating, r.PQ, r.Component, want, tt.pq, tt.comp)
			}
		}
	}

	// Spec "Group alias".
	if a, b := db.Lookup(TLSGroup, "prime256v1", 0, NIST), db.Lookup(TLSGroup, "secp256r1", 0, NIST); a.AlgorithmID != b.AlgorithmID {
		t.Errorf("prime256v1 -> %q, secp256r1 -> %q", a.AlgorithmID, b.AlgorithmID)
	}
	// Every rated TLS name needs a hint unless it is green.
	for _, ctx := range []Context{TLSGroup, TLSCipher, TLSVersion, X509Key, X509Sig} {
		for name := range db.index[ctx] {
			r := db.Lookup(ctx, name, 2048, NIST)
			if r.Rating != Green && r.Rating != Info && r.Hint == "" {
				t.Errorf("%s %q: rated %s without a hint", ctx, name, r.Rating)
			}
		}
	}
}
