package tlsconf

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/steffenfritz/pqcchecker/internal/checks"
	"github.com/steffenfritz/pqcchecker/internal/rules"
)

var modern = []string{"TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"}

// Spec "Protocol versions".
func TestParseProtocols(t *testing.T) {
	type parser func(string, []string) ([]string, error)
	tests := []struct {
		name     string
		parse    parser
		value    string
		universe []string
		want     []string
		err      string
	}{
		{"postfix minimum", ParsePostfixProtocols, ">=TLSv1.2", modern, []string{"TLSv1.2", "TLSv1.3"}, ""},
		{"postfix range", ParsePostfixProtocols, ">=TLSv1.1 <=TLSv1.2", modern, []string{"TLSv1.1", "TLSv1.2"}, ""},
		{"postfix exclusions", ParsePostfixProtocols, "!SSLv2, !SSLv3, !TLSv1, !TLSv1.1", modern, []string{"TLSv1.2", "TLSv1.3"}, ""},
		{"postfix colon separated", ParsePostfixProtocols, "!SSLv2:!SSLv3", modern, modern, ""},
		{"postfix plain list", ParsePostfixProtocols, "TLSv1.2 TLSv1.3", modern, []string{"TLSv1.2", "TLSv1.3"}, ""},
		{"postfix mixed case", ParsePostfixProtocols, ">=tlsv1.3", modern, []string{"TLSv1.3"}, ""},
		{"postfix explicit unsupported version kept", ParsePostfixProtocols, "SSLv3, TLSv1.2", modern, []string{"SSLv3", "TLSv1.2"}, ""},
		{"postfix empty value", ParsePostfixProtocols, "", modern, modern, ""},
		{"postfix library without TLS 1.3", ParsePostfixProtocols, ">=TLSv1.2", modern[:3], []string{"TLSv1.2"}, ""},
		{"postfix hex lower bound", ParsePostfixProtocols, ">=0x0303", modern, []string{"TLSv1.2", "TLSv1.3"}, ""},
		{"postfix short hex range", ParsePostfixProtocols, ">=301, <=0302", modern, []string{"TLSv1", "TLSv1.1"}, ""},
		{"postfix hex 0x without zero", ParsePostfixProtocols, ">=0x304", modern, []string{"TLSv1.3"}, ""},
		{"postfix future hex bound ignored", ParsePostfixProtocols, ">=TLSv1.2, <=0305", modern, []string{"TLSv1.2", "TLSv1.3"}, ""},
		{"postfix hex below SSLv3", ParsePostfixProtocols, ">=0x0200", modern, nil, `unknown protocol ">=0x0200"`},
		{"postfix hex garbage", ParsePostfixProtocols, "<=0xzz", modern, nil, `unknown protocol "<=0xzz"`},
		{"postfix unknown keyword", ParsePostfixProtocols, ">=TLSv1.4", modern, nil, `unknown protocol ">=TLSv1.4"`},
		{"postfix unknown exclusion", ParsePostfixProtocols, "!DTLSv1", modern, nil, `unknown protocol "DTLSv1"`},

		{"dovecot minimum", ParseDovecotMinProtocol, "TLSv1.3", modern, []string{"TLSv1.3"}, ""},
		{"dovecot TLSv1.2", ParseDovecotMinProtocol, "TLSv1.2", modern, []string{"TLSv1.2", "TLSv1.3"}, ""},
		{"dovecot ANY", ParseDovecotMinProtocol, "ANY", modern, modern, ""},
		{"dovecot LATEST", ParseDovecotMinProtocol, "LATEST", modern, []string{"TLSv1.3"}, ""},
		{"dovecot lower case", ParseDovecotMinProtocol, "tlsv1.1", modern, []string{"TLSv1.1", "TLSv1.2", "TLSv1.3"}, ""},
		{"dovecot unknown keyword", ParseDovecotMinProtocol, "TLSv9", modern, nil, `unknown protocol "TLSv9"`},

		{"libtls secure", ParseLibtlsProtocols, "secure", modern, []string{"TLSv1.2", "TLSv1.3"}, ""},
		{"libtls default", ParseLibtlsProtocols, "default", modern, []string{"TLSv1.2", "TLSv1.3"}, ""},
		{"libtls empty value", ParseLibtlsProtocols, "", modern, []string{"TLSv1.2", "TLSv1.3"}, ""},
		{"libtls tlsv1 means 1.2 and 1.3", ParseLibtlsProtocols, "tlsv1", modern, []string{"TLSv1.2", "TLSv1.3"}, ""},
		{"libtls all", ParseLibtlsProtocols, "all", modern, modern, ""},
		{"libtls legacy", ParseLibtlsProtocols, "legacy", modern, modern, ""},
		{"libtls explicit list", ParseLibtlsProtocols, "tlsv1.2,tlsv1.3", modern, []string{"TLSv1.2", "TLSv1.3"}, ""},
		{"libtls negation", ParseLibtlsProtocols, "all,!tlsv1.0,-tlsv1.1", modern, []string{"TLSv1.2", "TLSv1.3"}, ""},
		{"libtls explicit old version", ParseLibtlsProtocols, "tlsv1.0", []string{"TLSv1.2", "TLSv1.3"}, []string{"TLSv1"}, ""},
		{"libtls mixed case", ParseLibtlsProtocols, "TLSv1.3", modern, []string{"TLSv1.3"}, ""},
		{"libtls unknown keyword", ParseLibtlsProtocols, "secure,tlsv2", modern, nil, `unknown protocol "tlsv2"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tt.parse(tt.value, tt.universe)
			if tt.err != "" {
				if err == nil || err.Error() != tt.err {
					t.Errorf("err %v, want %q", err, tt.err)
				}
				return
			}
			if err != nil || !slices.Equal(got, tt.want) {
				t.Errorf("got %v, %v; want %v", got, err, tt.want)
			}
		})
	}
}

func TestSupportedVersions(t *testing.T) {
	tests := []struct {
		lib  Library
		want []string
	}{
		{Library{Kind: OpenSSL, Version: "3.5.4"}, modern},
		{Library{Kind: OpenSSL, Version: "1.1.0l"}, modern[:3]},
		{Library{Kind: LibreSSL, Version: "3.3.6"}, modern},
		{Library{Kind: LibreSSL, Version: "2.9.2"}, modern[:3]},
		{Library{}, modern},
	}
	for _, tt := range tests {
		if got := tt.lib.SupportedVersions(); !slices.Equal(got, tt.want) {
			t.Errorf("%s: %v, want %v", tt.lib.String(), got, tt.want)
		}
	}
	known := Library{Kind: OpenSSL, Version: "3.5.4"}
	for v, want := range map[string]checks.Tristate{"SSLv2": checks.No, "SSLv3": checks.No, "TLSv1.3": checks.Yes} {
		if got := known.SupportsVersion(v); got != want {
			t.Errorf("OpenSSL 3.5.4 SupportsVersion(%s) = %v, want %v", v, got, want)
		}
	}
	var unknown Library
	for v, want := range map[string]checks.Tristate{"SSLv3": checks.No, "TLSv1.2": checks.Unknown} {
		if got := unknown.SupportsVersion(v); got != want {
			t.Errorf("unknown library SupportsVersion(%s) = %v, want %v", v, got, want)
		}
	}
}

func TestProtocolFindings(t *testing.T) {
	db := embedded(t)
	lib := &Library{Kind: OpenSSL, Version: "3.5.4", db: db}

	// Spec "Legacy version enabled": TLSv1 is red under every profile.
	for _, p := range rules.Profiles {
		r := Rater{DB: db, Profile: p, Lib: lib}
		fs := r.Protocols(where, []string{"TLSv1", "TLSv1.2", "TLSv1.3"}, nil)
		var got []string
		for _, f := range fs {
			got = append(got, f.Algorithm+":"+string(f.Rating))
			if f.Component != rules.Protocol || f.Effective != checks.Yes || f.Supported != checks.Yes {
				t.Errorf("%s: %+v", p, f)
			}
		}
		if want := []string{"TLSv1:red", "TLSv1.2:yellow", "TLSv1.3:green"}; !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", p, got, want)
		}
	}

	r := Rater{DB: db, Profile: rules.NIST, Lib: lib}
	fs := r.Protocols(where, []string{"SSLv3"}, nil)
	if len(fs) != 1 || fs[0].Supported != checks.No || fs[0].Effective != checks.No || fs[0].Rating != rules.Red {
		t.Errorf("unsupported SSLv3: %+v", fs)
	}

	// Spec "Unknown protocol keyword".
	fs = r.Protocols(where, nil, errors.New(`unknown protocol "TLSv9"`))
	if len(fs) != 1 || fs[0].Rating != rules.Info || !strings.Contains(fs[0].Reason, `unknown protocol "TLSv9"`) || fs[0].Component != rules.Protocol {
		t.Errorf("parse error: %+v", fs)
	}
	if fs := r.Protocols(where, nil, nil); len(fs) != 1 || !strings.Contains(fs[0].Reason, "no protocol version enabled") {
		t.Errorf("nothing enabled: %+v", fs)
	}
}
