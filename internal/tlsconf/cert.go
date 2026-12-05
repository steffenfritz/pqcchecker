package tlsconf

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"

	"github.com/steffenfritz/pqcchecker/internal/checks"
	"github.com/steffenfritz/pqcchecker/internal/rules"
	"github.com/steffenfritz/pqcchecker/internal/sysenv"
)

// OID descriptors (RFC 3279, 4055, 5480, 5758, 8410, 9881) as used in the
// rule database contexts x509-key and x509-sig.
var keyNames = map[string]string{
	"1.2.840.113549.1.1.1":    "rsaEncryption",
	"1.2.840.113549.1.1.10":   "rsassaPss",
	"1.2.840.10045.2.1":       "id-ecPublicKey",
	"1.2.840.10040.4.1":       "id-dsa",
	"1.3.101.112":             "id-Ed25519",
	"1.3.101.113":             "id-Ed448",
	"2.16.840.1.101.3.4.3.17": "id-ml-dsa-44",
	"2.16.840.1.101.3.4.3.18": "id-ml-dsa-65",
	"2.16.840.1.101.3.4.3.19": "id-ml-dsa-87",
}

var sigNames = map[string]string{
	"1.2.840.113549.1.1.4":    "md5WithRSAEncryption",
	"1.2.840.113549.1.1.5":    "sha1WithRSAEncryption",
	"1.2.840.113549.1.1.10":   "rsassaPss",
	"1.2.840.113549.1.1.11":   "sha256WithRSAEncryption",
	"1.2.840.113549.1.1.12":   "sha384WithRSAEncryption",
	"1.2.840.113549.1.1.13":   "sha512WithRSAEncryption",
	"1.2.840.10045.4.1":       "ecdsa-with-SHA1",
	"1.2.840.10045.4.3.2":     "ecdsa-with-SHA256",
	"1.2.840.10045.4.3.3":     "ecdsa-with-SHA384",
	"1.2.840.10045.4.3.4":     "ecdsa-with-SHA512",
	"1.2.840.10040.4.3":       "dsaWithSHA1",
	"2.16.840.1.101.3.4.3.2":  "dsa-with-SHA256",
	"1.3.101.112":             "id-Ed25519",
	"1.3.101.113":             "id-Ed448",
	"2.16.840.1.101.3.4.3.17": "id-ml-dsa-44",
	"2.16.840.1.101.3.4.3.18": "id-ml-dsa-65",
	"2.16.840.1.101.3.4.3.19": "id-ml-dsa-87",
}

// curveBits gives the size of named curves (RFC 5480, RFC 5639).
var curveBits = map[string]int{
	"1.2.840.10045.3.1.7":   256, // prime256v1
	"1.3.132.0.33":          224, // secp224r1
	"1.3.132.0.34":          384, // secp384r1
	"1.3.132.0.35":          521, // secp521r1
	"1.3.36.3.3.2.8.1.1.7":  256, // brainpoolP256r1
	"1.3.36.3.3.2.8.1.1.11": 384, // brainpoolP384r1
	"1.3.36.3.3.2.8.1.1.13": 512, // brainpoolP512r1
}

// certificate is the part of RFC 5280 Certificate the rating needs.
// Fields after subjectPublicKeyInfo are not parsed.
type certificate struct {
	TBS struct {
		Version  int `asn1:"optional,explicit,default:0,tag:0"`
		Serial   asn1.RawValue
		SigAlg   pkix.AlgorithmIdentifier
		Issuer   asn1.RawValue
		Validity asn1.RawValue
		Subject  asn1.RawValue
		SPKI     struct {
			Algorithm pkix.AlgorithmIdentifier
			PublicKey asn1.BitString
		}
	}
	SigAlg pkix.AlgorithmIdentifier
}

// Certificates reports the key and signature algorithm of every
// certificate in the PEM file at path (design D9). Blocks that are not
// certificates, such as private keys, are skipped; the file buffer is
// cleared before returning.
func (r Rater) Certificates(fsys fs.FS, w Where, path string) []checks.Finding {
	w.Path, w.Line = path, 0
	data, err := sysenv.ReadFile(fsys, path)
	defer clear(data)
	if err != nil {
		f := w.info(rules.Key, "", "certificate file: "+err.Error())
		switch {
		case errors.Is(err, fs.ErrNotExist):
			f.Outcome, f.Reason = checks.NotFound, w.Endpoint+": certificate file not found"
		case errors.Is(err, fs.ErrPermission):
			f.Outcome, f.Reason = checks.Skipped, "permission denied"
		}
		return []checks.Finding{f}
	}

	var out []checks.Finding
	n := 0
	for rest := data; ; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			clear(block.Bytes) // may be a private key
			continue
		}
		n++
		cw := w
		cw.Path = fmt.Sprintf("%s#%d", path, n)
		out = append(out, r.certificate(cw, block.Bytes)...)
	}
	if n == 0 {
		out = append(out, w.info(rules.Key, "", "no certificate in file"))
	}
	return out
}

func (r Rater) certificate(w Where, der []byte) []checks.Finding {
	var c certificate
	if _, err := asn1.Unmarshal(der, &c); err != nil {
		return []checks.Finding{w.info(rules.Key, "", "unparsable certificate: "+err.Error())}
	}
	keyOID := c.TBS.SPKI.Algorithm.Algorithm.String()
	key, ok := keyNames[keyOID]
	if !ok {
		key = keyOID
	}
	sigOID := c.SigAlg.Algorithm.String()
	sig, ok := sigNames[sigOID]
	if !ok {
		sig = sigOID
	}
	return []checks.Finding{
		r.rate(w, rules.X509Key, key, keyBits(c), checks.Unknown, checks.Yes),
		r.rate(w, rules.X509Sig, sig, 0, checks.Unknown, checks.Yes),
	}
}

// keyBits is the RSA modulus or EC curve size, 0 if unknown or not needed.
func keyBits(c certificate) int {
	spki := c.TBS.SPKI
	switch spki.Algorithm.Algorithm.String() {
	case "1.2.840.113549.1.1.1", "1.2.840.113549.1.1.10":
		var pub struct {
			N *big.Int
			E int
		}
		if _, err := asn1.Unmarshal(spki.PublicKey.RightAlign(), &pub); err == nil {
			return pub.N.BitLen()
		}
	case "1.2.840.10045.2.1":
		var curve asn1.ObjectIdentifier
		if _, err := asn1.Unmarshal(spki.Algorithm.Parameters.FullBytes, &curve); err == nil {
			return curveBits[curve.String()]
		}
	}
	return 0
}
