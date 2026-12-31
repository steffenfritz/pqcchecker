package rules

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func loadFixture(t *testing.T, name string) (*DB, error) {
	t.Helper()
	return LoadFile(filepath.Join("testdata", name))
}

func TestLoadValid(t *testing.T) {
	tests := []struct {
		file string
		want ProfileRating
	}{
		{"single_rating.json", ProfileRating{NIST: Red, BSI: Red, CNSA2: Red}},
		// bsi is missing from the object and falls back to nist.
		{"profile_object.json", ProfileRating{NIST: Green, BSI: Green, CNSA2: Yellow}},
	}
	for _, tt := range tests {
		t.Run(tt.file, func(t *testing.T) {
			db, err := loadFixture(t, tt.file)
			if err != nil {
				t.Fatal(err)
			}
			if got := db.Algorithms[0].Rating; !reflect.DeepEqual(got, tt.want) {
				t.Errorf("rating = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestLoadInvalid(t *testing.T) {
	tests := []struct {
		file string
		want []string // substrings the error must contain
	}{
		{"malformed.json", []string{"parse rules"}},
		{"unknown_field.json", []string{"unknown", `"extra"`}},
		{"duplicate_key.json", []string{"duplicate", `"rating"`}},
		{"hint_no_default.json", []string{`hint "h"`, `missing "default"`}},
		{"schema_too_new.json", []string{"schema_version 2", "supported: 1"}},
		{"missing_nist.json", []string{`algorithm "a"`, `no "nist" entry`}},
		{"duplicate_id.json", []string{`algorithm "a": duplicate id`}},
		{"duplicate_name.json", []string{`algorithm "b"`, `name "a"`, `already used by "a"`}},
		{"bad_rating.json", []string{`algorithm "a"`, `invalid rating "purple"`}},
		{"bad_component.json", []string{`algorithm "a"`, `invalid component "cpu"`}},
		{"unknown_profile.json", []string{`algorithm "a"`, `unknown profile "fips"`}},
		{"both_ratings.json", []string{`algorithm "a"`, "exactly one of"}},
		{"no_rating.json", []string{`algorithm "a"`, "exactly one of"}},
		{"range_gap.json", []string{`algorithm "a"`, "min is 2048, want 1024"}},
		{"range_overlap.json", []string{`algorithm "a"`, "min is 2048, want 2049"}},
		{"range_not_zero.json", []string{`algorithm "a"`, "min is 1, want 0"}},
		{"range_closed_end.json", []string{`algorithm "a"`, "last range must omit max"}},
		{"dangling_hint.json", []string{`algorithm "a"`, `unknown hint "nope"`}},
		{"dangling_source.json", []string{`algorithm "a"`, `unknown source "nope"`}},
		{"unknown_context.json", []string{`algorithm "a"`, `unknown context "ssh"`}},
		{"context_mismatch.json", []string{`algorithm "a"`, `context "ssh-mac" is for component "mac", entry has "kex"`}},
		{"protocol_wrong_context.json", []string{`algorithm "tls13"`, `context "tls-cipher" is for component "cipher", entry has "protocol"`}},
		{"unknown_feature.json", []string{`software "openssh"`, `feature "nope" is not an algorithm id`}},
		{"hint_bad_context.json", []string{`hint "h"`, `unknown context "sshh"`}},
	}
	for _, tt := range tests {
		t.Run(tt.file, func(t *testing.T) {
			_, err := loadFixture(t, tt.file)
			if err == nil {
				t.Fatal("want error, got nil")
			}
			for _, w := range tt.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("error %q does not contain %q", err, w)
				}
			}
		})
	}
}

func TestLoadFileErrors(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "nope.json")
	if _, err := LoadFile(missing); err == nil || !strings.Contains(err.Error(), missing+" does not exist") {
		t.Errorf("missing file: got %v", err)
	}

	if os.Geteuid() == 0 {
		t.Skip("root can read files with mode 0000")
	}
	locked := filepath.Join(t.TempDir(), "locked.json")
	if err := os.WriteFile(locked, []byte("{}"), 0o000); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFile(locked); err == nil || !strings.Contains(err.Error(), locked+": permission denied") {
		t.Errorf("unreadable file: got %v", err)
	}
}

func TestLookup(t *testing.T) {
	db, err := loadFixture(t, "lookup.json")
	if err != nil {
		t.Fatal(err)
	}
	const kex = "mlkem768x25519-sha256"
	tests := []struct {
		name    string
		ctx     Context
		alg     string
		keySize int
		profile Profile
		want    Rating
		hint    string
		reason  string
	}{
		{"per-profile nist", SSHKex, kex, 0, NIST, Green, "kex ssh", ""},
		{"per-profile bsi", SSHKex, kex, 0, BSI, Green, "kex ssh", ""},
		{"per-profile cnsa2", SSHKex, kex, 0, CNSA2, Yellow, "kex ssh", ""},
		{"name in other context is unknown", TLSGroup, kex, 0, NIST, Info, "", "unknown algorithm"},
		{"undefined context", "ssh", kex, 0, NIST, Info, "", `unknown context "ssh"`},
		{"single rating nist", SSHMAC, "hmac-sha1", 0, NIST, Red, "", ""},
		{"single rating bsi", SSHMAC, "hmac-sha1", 0, BSI, Red, "", ""},
		{"single rating cnsa2", SSHMAC, "hmac-sha1", 0, CNSA2, Red, "", ""},
		{"rsa key 1024 nist", SSHKey, "ssh-rsa", 1024, NIST, Red, "rsa default", ""},
		{"rsa key 1024 bsi", SSHKey, "ssh-rsa", 1024, BSI, Red, "rsa default", ""},
		{"rsa key 1024 cnsa2", SSHKey, "ssh-rsa", 1024, CNSA2, Red, "rsa default", ""},
		{"rsa key boundary 2048 uses range hint", SSHKey, "ssh-rsa", 2048, NIST, Yellow, "rsa small", ""},
		{"rsa key 4096 nist", SSHKey, "ssh-rsa", 4096, NIST, Yellow, "rsa default", ""},
		{"rsa key 4096 bsi", SSHKey, "ssh-rsa", 4096, BSI, Yellow, "rsa default", ""},
		{"rsa key 4096 cnsa2", SSHKey, "ssh-rsa", 4096, CNSA2, Yellow, "rsa default", ""},
		{"ssh-rsa signature 4096 nist", SSHSig, "ssh-rsa", 4096, NIST, Red, "", ""},
		{"ssh-rsa signature 4096 bsi", SSHSig, "ssh-rsa", 4096, BSI, Red, "", ""},
		{"ssh-rsa signature 4096 cnsa2", SSHSig, "ssh-rsa", 4096, CNSA2, Red, "", ""},
		{"rsa key without key size", SSHKey, "ssh-rsa", 0, NIST, Info, "rsa default", "key size unknown"},
		{"unknown name", SSHKex, "foo-kex@example.com", 0, NIST, Info, "", "unknown algorithm"},
		{"name match is case-sensitive", SSHMAC, "HMAC-SHA1", 0, NIST, Info, "", "unknown algorithm"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := db.Lookup(tt.ctx, tt.alg, tt.keySize, tt.profile)
			if r.Rating != tt.want || r.Hint != tt.hint || r.Reason != tt.reason || r.Name != tt.alg {
				t.Errorf("got rating=%q hint=%q reason=%q name=%q, want %q %q %q %q",
					r.Rating, r.Hint, r.Reason, r.Name, tt.want, tt.hint, tt.reason, tt.alg)
			}
		})
	}

	t.Run("provenance", func(t *testing.T) {
		r := db.Lookup(SSHKex, kex, 0, NIST)
		if r.AlgorithmID != "mlkem768-x25519" || r.Component != Kex || !slices.Equal(r.Sources, []string{"fips203", "cnsa2"}) {
			t.Errorf("got %+v", r)
		}
	})

	t.Run("component follows the context", func(t *testing.T) {
		if c := db.Lookup(SSHKey, "ssh-rsa", 4096, NIST).Component; c != Key {
			t.Errorf("ssh-key: component %q, want key", c)
		}
		if c := db.Lookup(SSHSig, "ssh-rsa", 4096, NIST).Component; c != Signature {
			t.Errorf("ssh-sig: component %q, want signature", c)
		}
	})
}

func TestEmbedded(t *testing.T) {
	db, err := Embedded()
	if err != nil {
		t.Fatal(err)
	}
	if v := db.Meta.RulesVersion; v == "" || strings.HasSuffix(v, "-seed") {
		t.Errorf("rules_version %q: empty or an unverified seed", v)
	}
	for id, text := range db.Meta.Sources {
		if strings.Contains(text, "unverified") || !strings.Contains(text, "https://") {
			t.Errorf("source %s is not named precisely: %q", id, text)
		}
	}
	tests := []struct {
		ctx     Context
		name    string
		keySize int
		profile Profile
		want    Rating
	}{
		{TLSGroup, "X25519MLKEM768", 0, NIST, Green},
		{TLSGroup, "X25519MLKEM768", 0, CNSA2, Yellow},
		{GPGKey, "rsa", 1024, NIST, Red},
		{SSHKey, "ssh-rsa", 4096, NIST, Yellow},
		{SSHSig, "ssh-rsa", 4096, NIST, Red},
		{SSHSig, "rsa-sha2-512", 4096, NIST, Yellow},
		{X509Sig, "sha1WithRSAEncryption", 4096, BSI, Red},
		{SSHMAC, "hmac-sha1", 0, BSI, Red},
	}
	for _, tt := range tests {
		if got := db.Lookup(tt.ctx, tt.name, tt.keySize, tt.profile).Rating; got != tt.want {
			t.Errorf("%s/%s/%s: got %q, want %q", tt.ctx, tt.name, tt.profile, got, tt.want)
		}
	}
}

func TestParseProfile(t *testing.T) {
	tests := []struct {
		in      string
		want    Profile
		wantErr bool
	}{
		{"nist", NIST, false},
		{"bsi", BSI, false},
		{"cnsa2", CNSA2, false},
		{"fips", "", true},
		{"NIST", "", true},
	}
	for _, tt := range tests {
		got, err := ParseProfile(tt.in)
		if got != tt.want || (err != nil) != tt.wantErr {
			t.Errorf("ParseProfile(%q) = %q, %v", tt.in, got, err)
		}
		if err != nil && !strings.Contains(err.Error(), "nist, bsi, cnsa2") {
			t.Errorf("error %q does not list the valid profiles", err)
		}
	}
	if DefaultProfile != NIST {
		t.Errorf("DefaultProfile = %q, want nist", DefaultProfile)
	}
}

// TestContextsInSchema keeps the context list in schema.json in sync.
func TestContextsInSchema(t *testing.T) {
	data, err := os.ReadFile("schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var s struct {
		Defs struct {
			Context struct {
				Enum []Context `json:"enum"`
			} `json:"context"`
		} `json:"$defs"`
	}
	if err := json.Unmarshal(data, &s); err != nil {
		t.Fatal(err)
	}
	got := map[Context]bool{}
	for _, c := range s.Defs.Context.Enum {
		got[c] = true
	}
	for c := range Contexts {
		if !got[c] {
			t.Errorf("context %q missing in schema.json", c)
		}
	}
	if len(got) != len(Contexts) {
		t.Errorf("schema.json has %d contexts, code has %d", len(got), len(Contexts))
	}
}

// TestSchemaMatchesStructs keeps schema.json and the Go types in sync.
func TestSchemaMatchesStructs(t *testing.T) {
	data, err := os.ReadFile("schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var schema map[string]any
	if err := json.Unmarshal(data, &schema); err != nil {
		t.Fatal(err)
	}
	fromSchema := map[string]bool{}
	schemaPaths(schema, schema, "", fromSchema)
	fromStructs := map[string]bool{}
	structPaths(reflect.TypeFor[DB](), "", fromStructs)

	for p := range fromStructs {
		if !fromSchema[p] {
			t.Errorf("field %s is missing in schema.json", p)
		}
	}
	for p := range fromSchema {
		if !fromStructs[p] {
			t.Errorf("schema.json property %s has no struct field", p)
		}
	}
}

// structPaths collects JSON field paths like "algorithms[].id". Maps are
// leaves.
func structPaths(t reflect.Type, prefix string, out map[string]bool) {
	for t.Kind() == reflect.Pointer || t.Kind() == reflect.Slice {
		if t.Kind() == reflect.Slice {
			prefix += "[]"
		}
		t = t.Elem()
	}
	if t.Kind() != reflect.Struct {
		return
	}
	for f := range t.Fields() {
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if !f.IsExported() || name == "" || name == "-" {
			continue
		}
		p := join(prefix, name)
		out[p] = true
		structPaths(f.Type, p, out)
	}
}

// schemaPaths collects property paths in the same form as structPaths.
func schemaPaths(root, node map[string]any, prefix string, out map[string]bool) {
	if ref, ok := node["$ref"].(string); ok {
		name := strings.TrimPrefix(ref, "#/$defs/")
		node = root["$defs"].(map[string]any)[name].(map[string]any)
	}
	if items, ok := node["items"].(map[string]any); ok {
		schemaPaths(root, items, prefix+"[]", out)
		return
	}
	props, _ := node["properties"].(map[string]any)
	// A rating is a string or a profile object; like ProfileRating it is a leaf.
	if _, isOneOf := node["oneOf"]; isOneOf && props == nil {
		return
	}
	for name, sub := range props {
		p := join(prefix, name)
		out[p] = true
		schemaPaths(root, sub.(map[string]any), p, out)
	}
}

func join(prefix, name string) string {
	if prefix == "" {
		return name
	}
	return prefix + "." + name
}

// TestDesignExampleLoads keeps the example in docs/DESIGN.md valid.
func TestDesignExampleLoads(t *testing.T) {
	doc, err := os.ReadFile(filepath.Join("..", "..", "docs", "DESIGN.md"))
	if err != nil {
		t.Fatal(err)
	}
	_, rest, ok := strings.Cut(string(doc), "### Example\n\n```json\n")
	example, _, ok2 := strings.Cut(rest, "```")
	if !ok || !ok2 {
		t.Fatal("example JSON block not found in docs/DESIGN.md")
	}
	if _, err := Load(strings.NewReader(example)); err != nil {
		t.Fatal(err)
	}
}

// TestOpenSSHNamesKnown checks that every name OpenSSH 10.6 lists in
// `ssh -Q` has a rule entry in the matching context.
func TestOpenSSHNamesKnown(t *testing.T) {
	db, err := Embedded()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join("testdata", "openssh-10.6-Q.txt"))
	if err != nil {
		t.Fatal(err)
	}
	ctxOf := map[string]Context{
		"kex": SSHKex, "cipher": SSHCipher, "mac": SSHMAC, "sig": SSHSig, "key": SSHKey,
		"HostKeyAlgorithms": SSHSig, "PubkeyAcceptedAlgorithms": SSHSig, "CASignatureAlgorithms": SSHSig,
	}
	var ctx Context
	for line := range strings.Lines(string(data)) {
		line = strings.TrimSpace(line)
		if q, ok := strings.CutPrefix(line, "# "); ok {
			ctx = ctxOf[q]
			continue
		}
		if r := db.Lookup(ctx, line, 3072, NIST); r.Reason == "unknown algorithm" {
			t.Errorf("%s: %q has no rule entry", ctx, line)
		}
	}
}

// TestOpenSSHRatings checks one name per row of the rating table in the
// add-openssh-checker design (D8), under all profiles.
func TestOpenSSHRatings(t *testing.T) {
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
	}{
		// One row per entry (design D7 of change verify-rule-database) plus the spec scenarios.
		{SSHKex, "mlkem768x25519-sha256", 0, Green, Green, Yellow, true},
		{SSHKex, "mlkem768nistp256-sha256", 0, Green, Green, Yellow, true},
		{SSHKex, "sntrup761x25519-sha512", 0, Yellow, Yellow, Yellow, true},
		{SSHKex, "sntrup761x25519-sha512@openssh.com", 0, Yellow, Yellow, Yellow, true},
		{SSHKex, "curve25519-sha256", 0, Red, Yellow, Red, false},
		{SSHKex, "ecdh-sha2-nistp256", 0, Red, Yellow, Red, false},
		{SSHKex, "ecdh-sha2-nistp384", 0, Yellow, Yellow, Yellow, false},
		{SSHKex, "diffie-hellman-group14-sha256", 0, Yellow, Red, Red, false},
		{SSHKex, "diffie-hellman-group16-sha512", 0, Yellow, Yellow, Yellow, false},
		{SSHKex, "diffie-hellman-group14-sha1", 0, Red, Red, Red, false},
		{SSHCipher, "aes256-gcm@openssh.com", 0, Green, Green, Green, false},
		{SSHCipher, "aes128-ctr", 0, Green, Green, Yellow, false},
		{SSHCipher, "chacha20-poly1305@openssh.com", 0, Yellow, Yellow, Yellow, false},
		{SSHCipher, "aes256-cbc", 0, Red, Red, Red, false},
		{SSHCipher, "3des-cbc", 0, Red, Red, Red, false},
		{SSHMAC, "hmac-sha2-512-etm@openssh.com", 0, Green, Green, Green, false},
		{SSHMAC, "hmac-sha2-256-etm@openssh.com", 0, Green, Green, Yellow, false},
		{SSHMAC, "umac-128-etm@openssh.com", 0, Yellow, Yellow, Yellow, false},
		{SSHMAC, "hmac-sha1", 0, Red, Red, Red, false},
		{SSHMAC, "umac-64@openssh.com", 0, Red, Red, Red, false},
		{SSHSig, "ssh-mldsa44-ed25519", 0, Green, Yellow, Yellow, true},
		{SSHSig, "ssh-ed25519", 0, Red, Yellow, Red, false},
		{SSHSig, "ecdsa-sha2-nistp256-cert-v01@openssh.com", 0, Red, Yellow, Red, false},
		{SSHSig, "ecdsa-sha2-nistp384", 0, Yellow, Yellow, Yellow, false},
		{SSHSig, "rsa-sha2-512", 0, Yellow, Yellow, Yellow, false},
		{SSHSig, "ssh-rsa", 0, Red, Red, Red, false},
		{SSHSig, "ssh-dss", 0, Red, Red, Red, false},
		{SSHKey, "ssh-rsa", 1024, Red, Red, Red, false},
		{SSHKey, "ssh-rsa", 2048, Yellow, Red, Red, false},
		{SSHKey, "ssh-rsa", 3000, Yellow, Yellow, Red, false},
		{SSHKey, "ssh-rsa", 3072, Yellow, Yellow, Yellow, false},
		{SSHKey, "ssh-mldsa44-ed25519", 0, Green, Yellow, Yellow, true},
		{SSHKey, "ssh-ed25519", 256, Red, Yellow, Red, false},
		{SSHKey, "ecdsa-sha2-nistp256", 256, Red, Yellow, Red, false},
		{SSHKey, "ecdsa-sha2-nistp521", 521, Yellow, Yellow, Yellow, false},
		{SSHKey, "ssh-dss", 1024, Red, Red, Red, false},
	}
	for _, tt := range tests {
		for p, want := range map[Profile]Rating{NIST: tt.nist, BSI: tt.bsi, CNSA2: tt.cnsa2} {
			r := db.Lookup(tt.ctx, tt.name, tt.keySize, p)
			if r.Rating != want || r.PQ != tt.pq {
				t.Errorf("%s %s %s: rating %q pq %v, want %q pq %v", tt.ctx, tt.name, p, r.Rating, r.PQ, want, tt.pq)
			}
		}
	}
}

// Spec "Hints for deprecated elliptic curves": every name NIST deprecates for
// its curve size says so under every profile and names the way out.
func TestSmallCurveHints(t *testing.T) {
	db, err := Embedded()
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		ctx     Context
		name    string
		keySize int
		want    []string
	}{
		{SSHKex, "curve25519-sha256", 0, []string{"mlkem768x25519-sha256", "ecdh-sha2-nistp384"}},
		{SSHKex, "ecdh-sha2-nistp256", 0, []string{"mlkem768x25519-sha256", "ecdh-sha2-nistp384"}},
		{TLSGroup, "X25519", 0, []string{"X25519MLKEM768", "secp384r1"}},
		{TLSGroup, "secp256r1", 0, []string{"X25519MLKEM768", "secp384r1"}},
		{TLSGroup, "brainpoolP256r1", 0, []string{"X25519MLKEM768", "secp384r1"}},
		{TLSGroup, "curveSM2", 0, []string{"X25519MLKEM768", "secp384r1"}},
		{SSHSig, "ssh-ed25519", 0, []string{"ssh-mldsa44-ed25519", "ecdsa-sha2-nistp384"}},
		{SSHKey, "ssh-ed25519", 256, []string{"ssh-mldsa44-ed25519", "ecdsa-sha2-nistp384"}},
		{SSHKey, "sk-ssh-ed25519@openssh.com", 256, []string{"Keep hardware-backed sk- keys"}},
		{X509Sig, "id-Ed25519", 0, []string{"ML-DSA", "P-384"}},
		{X509Key, "id-Ed25519", 256, []string{"ML-DSA", "P-384"}},
		{X509Key, "id-ecPublicKey", 256, []string{"ML-DSA", "P-384"}},
	}
	for _, tt := range tests {
		for _, p := range Profiles {
			hint := db.Lookup(tt.ctx, tt.name, tt.keySize, p).Hint
			for _, want := range append(tt.want, "NIST", "disallowed after 2027") {
				if !strings.Contains(hint, want) {
					t.Errorf("%s %s %s: hint %q does not contain %q", tt.ctx, tt.name, p, hint, want)
				}
			}
		}
	}
}
