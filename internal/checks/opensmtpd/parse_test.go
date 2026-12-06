package opensmtpd

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// tree writes files (FS path -> content) into a temporary root. Content
// "\x00" makes an unreadable file.
func tree(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for p, content := range files {
		full := filepath.Join(dir, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		mode := os.FileMode(0o644)
		if content == "\x00" {
			mode, content = 0, "secret"
		}
		if err := os.WriteFile(full, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func parse(t *testing.T, files map[string]string) *config {
	t.Helper()
	return parseConfig(os.DirFS(tree(t, files)), "etc/mail/smtpd.conf")
}

// describe renders the parsed endpoints for comparison.
func describe(c *config) string {
	var b strings.Builder
	for _, l := range c.listeners {
		fmt.Fprintf(&b, "listen %s:%d iface=%s port=%s mode=%s pki=%v ciphers=%s protocols=%s\n",
			l.file, l.line, l.iface, l.port, l.mode, l.pkis, l.ciphers, l.protocols)
	}
	for _, r := range c.relays {
		fmt.Fprintf(&b, "relay %s:%d name=%s host=%s tls=%v pki=%s ciphers=%s protocols=%s\n",
			r.file, r.line, r.name, r.host, r.tls, r.pki, r.ciphers, r.protocols)
	}
	for _, p := range c.problems {
		fmt.Fprintf(&b, "problem %s:%d %s\n", p.file, p.line, p.msg)
	}
	return b.String()
}

const conf = "etc/mail/smtpd.conf"

// Spec "smtpd.conf parsing" and "OpenSMTPD endpoints".
func TestParseConfig(t *testing.T) {
	def, err := os.ReadFile("testdata/openbsd-default.conf")
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name  string
		files map[string]string
		want  string
	}{
		{
			name:  "OpenBSD default",
			files: map[string]string{conf: string(def)},
			want: "listen etc/mail/smtpd.conf:12 iface=lo0 port= mode= pki=[] ciphers= protocols=\n" +
				"relay etc/mail/smtpd.conf:15 name=outbound host= tls=false pki= ciphers= protocols=\n",
		},
		{
			name: "smtpd.conf(5) style TLS setup",
			files: map[string]string{conf: `pki mx.example.org cert "/etc/ssl/mx.example.org.crt"
pki mx.example.org key "/etc/ssl/private/mx.example.org.key"
table aliases file:/etc/mail/aliases
listen on all tls pki mx.example.org auth-optional
listen on all port submission tls-require verify pki mx.example.org auth <secrets> tag "SUBMIT"
listen on egress smtps pki mx.example.org hostname "mx.example.org" mask-src filter "rspamd"
action "local" maildir alias <aliases>
action "relay" relay host smtp+tls://smarthost.example.org:587 auth <secrets> pki mx.example.org
action "lmtp" relay host "lmtp://127.0.0.1:24" helo mx.example.org srs
action "tbl" relay host <smarthosts> tls no-verify ciphers "compat" protocols "tlsv1.3" src <addrs>
`},
			want: "listen etc/mail/smtpd.conf:4 iface=all port= mode=tls pki=[mx.example.org] ciphers= protocols=\n" +
				"listen etc/mail/smtpd.conf:5 iface=all port=submission mode=tls-require pki=[mx.example.org] ciphers= protocols=\n" +
				"listen etc/mail/smtpd.conf:6 iface=egress port= mode=smtps pki=[mx.example.org] ciphers= protocols=\n" +
				"relay etc/mail/smtpd.conf:8 name=relay host=smtp+tls://smarthost.example.org:587 tls=false pki=mx.example.org ciphers= protocols=\n" +
				"relay etc/mail/smtpd.conf:9 name=lmtp host=lmtp://127.0.0.1:24 tls=false pki= ciphers= protocols=\n" +
				"relay etc/mail/smtpd.conf:10 name=tbl host=<smarthosts> tls=true pki= ciphers=compat protocols=tlsv1.3\n",
		},
		{
			name: "macros",
			files: map[string]string{conf: `ext = "em0"
opts = "tls pki mail"
pki mail cert "/etc/ssl/mail.crt"
dom = "example"
listen on $ext $opts
listen on mx.$dom port 2525
action "a" relay host "smtp://$ext"
`},
			want: "listen etc/mail/smtpd.conf:5 iface=em0 port= mode=tls pki=[mail] ciphers= protocols=\n" +
				"listen etc/mail/smtpd.conf:6 iface=mx.$dom port=2525 mode= pki=[] ciphers= protocols=\n" +
				"relay etc/mail/smtpd.conf:7 name=a host=smtp://$ext tls=false pki= ciphers= protocols=\n",
		},
		{
			name:  "macro value starts a joined word",
			files: map[string]string{conf: "h = \"mx\"\nlisten on $h.example.org\n"},
			want:  "listen etc/mail/smtpd.conf:2 iface=mx.example.org port= mode= pki=[] ciphers= protocols=\n",
		},
		{
			name:  "undefined macro",
			files: map[string]string{conf: "listen on $nothere tls\nlisten on lo0\n"},
			want: "listen etc/mail/smtpd.conf:2 iface=lo0 port= mode= pki=[] ciphers= protocols=\n" +
				"problem etc/mail/smtpd.conf:1 macro \"nothere\" not defined\n",
		},
		{
			name: "comments, continuation and quoted keywords",
			files: map[string]string{conf: "pki mail cert \"/c\"\n# comment tls\nlisten on em0 \\\n  tls pki mail # trailing\n" +
				"listen on \"tls\" port 25\nlisten on em1 hostname \"a \\\"b\\\" c\" protocols 'tlsv1.2,tlsv1.3'\n"},
			want: "listen etc/mail/smtpd.conf:3 iface=em0 port= mode=tls pki=[mail] ciphers= protocols=\n" +
				"listen etc/mail/smtpd.conf:5 iface=tls port=25 mode= pki=[] ciphers= protocols=\n" +
				"listen etc/mail/smtpd.conf:6 iface=em1 port= mode= pki=[] ciphers= protocols=tlsv1.2,tlsv1.3\n",
		},
		{
			name: "include",
			files: map[string]string{
				conf:                   "pki mail cert \"/c\"\ntlsopts = \"smtps pki mail\"\ninclude \"/etc/mail/listen.conf\"\nlisten on lo0\n",
				"etc/mail/listen.conf": "listen on em0 $tlsopts\n",
				"etc/mail/unused.conf": "listen on em9\n",
			},
			want: "listen etc/mail/listen.conf:1 iface=em0 port= mode=smtps pki=[mail] ciphers= protocols=\n" +
				"listen etc/mail/smtpd.conf:4 iface=lo0 port= mode= pki=[] ciphers= protocols=\n",
		},
		{
			name:  "relative include",
			files: map[string]string{conf: "include \"listen.conf\"\n"},
			want:  "problem etc/mail/smtpd.conf:1 include path is not absolute: listen.conf\n",
		},
		{
			name:  "include loop",
			files: map[string]string{conf: "include \"/etc/mail/smtpd.conf\"\n"},
			want:  "problem etc/mail/smtpd.conf:1 include nested too deeply: /etc/mail/smtpd.conf\n",
		},
		{
			name:  "unknown listen option",
			files: map[string]string{conf: "listen on em0 tls pki mail newopt tls\n"},
			want:  "problem etc/mail/smtpd.conf:1 unknown listen option \"newopt\"; listener not rated\n",
		},
		{
			name:  "missing argument",
			files: map[string]string{conf: "action \"x\" relay ciphers\n"},
			want:  "problem etc/mail/smtpd.conf:1 missing or invalid argument for relay option \"ciphers\"; relay not rated\n",
		},
		{
			name:  "keyword as argument",
			files: map[string]string{conf: "pki mail cert \"/c\"\nlisten on em0 tls pki mx\nlisten on em1 port smtps smtps pki mail\nlisten on em2 tls pki MAIL\n"},
			want: "listen etc/mail/smtpd.conf:3 iface=em1 port=smtps mode=smtps pki=[mail] ciphers= protocols=\n" +
				"problem etc/mail/smtpd.conf:2 missing or invalid argument for listen option \"pki\"; listener not rated\n" +
				"problem etc/mail/smtpd.conf:4 pki MAIL not defined before this listener: smtpd refuses this configuration; listener not rated\n",
		},
		{
			name:  "pki defined after the listener",
			files: map[string]string{conf: "listen on em0 tls pki late\npki late cert \"/etc/ssl/late.crt\"\n"},
			want:  "problem etc/mail/smtpd.conf:1 pki late not defined before this listener: smtpd refuses this configuration; listener not rated\n",
		},
		{
			name: "filter chains",
			files: map[string]string{conf: "pki mail cert \"/c\"\n" +
				"filter rdns phase connect match !rdns disconnect \"550 no rDNS\"\n" +
				"listen on egress tls pki mail filter { rdns, \"rspamd\",\n  senderscore }\n" +
				"listen on lo0 filter \"one\"\n" +
				"action \"out\" relay filter {\n  dkimsign\n}\n" +
				"listen on em0 filter { open\n"},
			want: "listen etc/mail/smtpd.conf:3 iface=egress port= mode=tls pki=[mail] ciphers= protocols=\n" +
				"listen etc/mail/smtpd.conf:5 iface=lo0 port= mode= pki=[] ciphers= protocols=\n" +
				"relay etc/mail/smtpd.conf:6 name=out host= tls=false pki= ciphers= protocols=\n" +
				"problem etc/mail/smtpd.conf:9 missing or invalid argument for listen option \"filter\"; listener not rated\n",
		},
		{
			name:  "punctuation is no STRING",
			files: map[string]string{conf: "listen on em0 tag {\n}\n"},
			want:  "problem etc/mail/smtpd.conf:1 missing or invalid argument for listen option \"tag\"; listener not rated\n",
		},
		{
			name:  "unterminated quote",
			files: map[string]string{conf: "listen on em0 hostname \"open\n"},
			want:  "problem etc/mail/smtpd.conf:1 unterminated quoted string\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := describe(parse(t, tt.files)); got != tt.want {
				t.Errorf("got\n%s\nwant\n%s", got, tt.want)
			}
		})
	}
}

func TestParsePKIAndCiphers(t *testing.T) {
	c := parse(t, map[string]string{conf: `pki MAIL cert "/etc/ssl/mx.crt"
pki mail key "/etc/ssl/private/mx.key" dhe AUTO
smtp ciphers "ECDHE+AESGCM"
pki bad weird "x"
`})
	p := c.pkis["mail"]
	if p == nil || p.cert != "/etc/ssl/mx.crt" || p.dhe != "auto" {
		t.Errorf("pki mail: %+v", p)
	}
	if c.ciphers != "ECDHE+AESGCM" {
		t.Errorf("smtp ciphers %q", c.ciphers)
	}
	if len(c.problems) != 1 || !strings.Contains(c.problems[0].msg, `unknown pki option "weird"`) || c.problems[0].line != 4 {
		t.Errorf("problems %+v", c.problems)
	}
}

func TestParseUnreadable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read files with mode 0000")
	}
	c := parse(t, map[string]string{
		conf:                   "include \"/etc/mail/secret.conf\"\nlisten on lo0\n",
		"etc/mail/secret.conf": "\x00",
	})
	if len(c.errs) != 1 || c.errs[0].path != "etc/mail/secret.conf" || !os.IsPermission(c.errs[0].err) {
		t.Errorf("errs %+v", c.errs)
	}
	if len(c.listeners) != 1 {
		t.Errorf("rest of the configuration not parsed: %s", describe(c))
	}
}
