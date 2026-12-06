package rules

import (
	"testing"
)

func TestCompareVersions(t *testing.T) {
	tests := []struct {
		a, b string
		want int
	}{
		{"3.5.0", "3.5.0", 0},
		{"3.5", "3.5.0", 0},
		{"3.5.1", "3.5.0", 1},
		{"3.4.9", "3.5.0", -1},
		{"3.10.0", "3.9.0", 1},
		{"9.9p1", "9.9", 1},
		{"9.9p1", "9.9p2", -1},
		{"10.0p2", "9.9p1", 1},
		{"4.3.0", "4.2.9", 1},
		{"1.1.1w", "3.0.0", -1},
		{"3.0.0", "1.1.1w", 1},
		{"1.1.1w", "1.1.1", 1},
	}
	for _, tt := range tests {
		if got := CompareVersions(tt.a, tt.b); got != tt.want {
			t.Errorf("CompareVersions(%q, %q) = %d, want %d", tt.a, tt.b, got, tt.want)
		}
	}
}

func TestSoftwareLookup(t *testing.T) {
	db, err := Embedded()
	if err != nil {
		t.Fatal(err)
	}

	t.Run("supports", func(t *testing.T) {
		tests := []struct {
			sw, id, version  string
			supported, known bool
		}{
			{"openssl", "mlkem768-x25519", "3.5.0", true, true},
			{"openssl", "mlkem768-x25519", "3.4.1", false, true},
			{"openssl", "mlkem1024-p384", "4.1.1", true, true},
			{"libressl", "mlkem768-x25519", "3.3.6", false, true},
			{"libressl", "mlkem768-x25519", "4.4.0", true, true},
			{"libressl", "mlkem1024-p384", "4.4.0", false, false},
			{"gnutls", "mlkem768-x25519", "3.8.0", false, false},
		}
		for _, tt := range tests {
			s, k := db.Supports(tt.sw, tt.id, tt.version)
			if s != tt.supported || k != tt.known {
				t.Errorf("Supports(%s, %s, %s) = %v, %v; want %v, %v", tt.sw, tt.id, tt.version, s, k, tt.supported, tt.known)
			}
		}
	})

	// Spec rule-database "TLS library software data".
	t.Run("defaults", func(t *testing.T) {
		tests := []struct {
			sw, version string
			first       string // first group, "" = no default known
			n           int
			setting     string // "" = Groups
		}{
			{"openssl", "3.5.0", "X25519MLKEM768", 8, ""},
			{"openssl", "3.6.1", "X25519MLKEM768", 8, ""},
			{"openssl", "4.1.1", "X25519MLKEM768", 11, ""},
			{"openssl", "3.0.13", "", 0, ""},
			{"libressl", "3.3.6", "x25519", 3, ""},
			{"libressl", "4.4.0", "X25519MLKEM768", 4, ""},
			{"libressl", "2.9.0", "", 0, ""},
			// Spec rule-database "libtls default groups data".
			{"libressl", "4.4.0", "X25519MLKEM768", 4, "LibtlsGroups"},
			{"libressl", "4.3.0", "x25519", 3, "LibtlsGroups"},
			{"libressl", "2.9.0", "", 0, "LibtlsGroups"},
		}
		for _, tt := range tests {
			setting := tt.setting
			if setting == "" {
				setting = "Groups"
			}
			v, ok := db.Default(tt.sw, setting, tt.version)
			if tt.first == "" {
				if ok {
					t.Errorf("Default(%s %s) = %v, want none", tt.sw, tt.version, v)
				}
				continue
			}
			if !ok || len(v) != tt.n || v[0] != tt.first {
				t.Errorf("Default(%s %s) = %v, %v; want %d groups starting with %s", tt.sw, tt.version, v, ok, tt.n, tt.first)
			}
			for _, g := range v {
				if r := db.Lookup(TLSGroup, g, 0, NIST); r.Rating == Info {
					t.Errorf("default group %q of %s %s has no rule entry", g, tt.sw, tt.version)
				}
			}
		}
	})

	t.Run("canonical", func(t *testing.T) {
		for in, want := range map[string]string{
			"x25519mlkem768": "X25519MLKEM768", "PRIME256V1": "prime256v1", "P-384": "P-384",
		} {
			if got, ok := db.Canonical(TLSGroup, in); !ok || got != want {
				t.Errorf("Canonical(%q) = %q, %v; want %q", in, got, ok, want)
			}
		}
		if _, ok := db.Canonical(TLSGroup, "nosuchgroup"); ok {
			t.Error("Canonical(nosuchgroup) found a name")
		}
	})
}
