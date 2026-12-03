package openssh

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestLocate(t *testing.T) {
	tests := []struct {
		name  string
		files map[string]string
		want  install
	}{
		{"base system", map[string]string{"usr/sbin/sshd": "", "usr/bin/ssh": ""},
			install{"usr/sbin/sshd", "usr/bin/ssh", "etc/ssh", "etc/ssh"}},
		{"FreeBSD ports only", map[string]string{"usr/local/sbin/sshd": "", "usr/local/bin/ssh": ""},
			install{"usr/local/sbin/sshd", "usr/local/bin/ssh", "usr/local/etc/ssh", "usr/local/etc/ssh"}},
		{"FreeBSD base and ports", map[string]string{"usr/sbin/sshd": "", "usr/bin/ssh": "", "usr/local/sbin/sshd": "", "usr/local/bin/ssh": ""},
			install{"usr/sbin/sshd", "usr/bin/ssh", "etc/ssh", "etc/ssh"}},
		{"ports sshd, base ssh only", map[string]string{"usr/local/sbin/sshd": "", "usr/bin/ssh": ""},
			install{"usr/local/sbin/sshd", "usr/bin/ssh", "usr/local/etc/ssh", "etc/ssh"}},
		{"client only", map[string]string{"usr/bin/ssh": ""},
			install{"", "usr/bin/ssh", "etc/ssh", "etc/ssh"}},
		{"Apple silicon Homebrew only", map[string]string{"opt/homebrew/sbin/sshd": "", "opt/homebrew/bin/ssh": ""},
			install{"opt/homebrew/sbin/sshd", "opt/homebrew/bin/ssh", "opt/homebrew/etc/ssh", "opt/homebrew/etc/ssh"}},
		{"macOS system plus Homebrew", map[string]string{"usr/sbin/sshd": "", "usr/bin/ssh": "", "opt/homebrew/sbin/sshd": "", "opt/homebrew/bin/ssh": ""},
			install{"usr/sbin/sshd", "usr/bin/ssh", "etc/ssh", "etc/ssh"}},
		{"Intel Homebrew client only", map[string]string{"usr/local/bin/ssh": ""},
			install{"", "usr/local/bin/ssh", "etc/ssh", "usr/local/etc/ssh"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := locate(os.DirFS(tree(t, tt.files))); got != tt.want {
				t.Errorf("got %+v, want %+v", got, tt.want)
			}
		})
	}
}

// TestHelperProcess is run as a child by TestExecRun. It does nothing in a
// normal test run.
func TestHelperProcess(t *testing.T) {
	i := slices.Index(os.Args, "--")
	if i < 0 {
		return
	}
	switch os.Args[i+1] {
	case "ok":
		fmt.Print("out")
		fmt.Fprint(os.Stderr, "err")
		os.Exit(0)
	case "fail":
		os.Exit(3)
	case "sleep":
		time.Sleep(time.Minute)
	}
}

func TestExecRun(t *testing.T) {
	self := os.Args[0]
	helper := func(mode string) ([]byte, []byte, error) {
		return execRun(context.Background(), self, "-test.run=^TestHelperProcess$", "--", mode)
	}

	out, stderr, err := helper("ok")
	if err != nil || string(out) != "out" || string(stderr) != "err" {
		t.Errorf("ok: %q %q %v", out, stderr, err)
	}
	if _, _, err := helper("fail"); err == nil {
		t.Error("fail: want error")
	}

	old := timeout
	timeout = 200 * time.Millisecond
	defer func() { timeout = old }()
	if _, _, err := helper("sleep"); err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Errorf("sleep: got %v, want timeout", err)
	}
}

func TestParseKV(t *testing.T) {
	m := parseKV([]byte("kexalgorithms a,b\nhostkey /etc/ssh/k1\nhostkey /etc/ssh/k2\nPubkeyAcceptedKeyTypes x\nnovalue\n"))
	if !slices.Equal(m["kexalgorithms"], []string{"a", "b"}) ||
		!slices.Equal(m["hostkey"], []string{"/etc/ssh/k1", "/etc/ssh/k2"}) ||
		!slices.Equal(m["pubkeyacceptedalgorithms"], []string{"x"}) {
		t.Errorf("got %v", m)
	}
	if l := parseList([]byte("a\n\nb\n")); !l["a"] || !l["b"] || len(l) != 2 {
		t.Errorf("parseList: %v", l)
	}
}

func TestScanConfig(t *testing.T) {
	tests := []struct {
		name   string
		files  map[string]string
		client bool
		want   map[string]directive
		probs  []string // paths with problems
	}{
		{
			name: "syntax variants and first value wins",
			files: map[string]string{"etc/ssh/sshd_config": "# KexAlgorithms commented\n\n" +
				"KEXALGORITHMS a,b\nCiphers=c\nMACs = d\nKexAlgorithms ignored\n"},
			want: map[string]directive{
				"kexalgorithms": {[]string{"a", "b"}, "etc/ssh/sshd_config", 3},
				"ciphers":       {[]string{"c"}, "etc/ssh/sshd_config", 4},
				"macs":          {[]string{"d"}, "etc/ssh/sshd_config", 5},
			},
		},
		{
			name: "relative include glob in lexical order",
			files: map[string]string{
				"etc/ssh/sshd_config":             "Include sshd_config.d/*.conf\nCiphers late\n",
				"etc/ssh/sshd_config.d/20-b.conf": "Ciphers second\n",
				"etc/ssh/sshd_config.d/10-a.conf": "\nCiphers first\n",
			},
			want: map[string]directive{"ciphers": {[]string{"first"}, "etc/ssh/sshd_config.d/10-a.conf", 2}},
		},
		{
			name:  "include loop is cut off",
			files: map[string]string{"etc/ssh/sshd_config": "Include /etc/ssh/sshd_config\nMACs m\n"},
			want:  map[string]directive{"macs": {[]string{"m"}, "etc/ssh/sshd_config", 2}},
			probs: []string{"etc/ssh/sshd_config"},
		},
		{
			name:  "match block ends the global section",
			files: map[string]string{"etc/ssh/sshd_config": "Match User bob\n  Ciphers c\n"},
			want:  map[string]directive{},
		},
		{
			name:   "client: Host * continues, other Host stops",
			files:  map[string]string{"etc/ssh/sshd_config": "Host *\nCiphers c\nHost foo\nMACs m\n"},
			client: true,
			want:   map[string]directive{"ciphers": {[]string{"c"}, "etc/ssh/sshd_config", 2}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, probs := scanConfig(os.DirFS(tree(t, tt.files)), []configFile{{"etc/ssh/sshd_config", "etc/ssh"}}, tt.client)
			if fmt.Sprint(got) != fmt.Sprint(tt.want) {
				t.Errorf("got %v, want %v", got, tt.want)
			}
			var paths []string
			for _, p := range probs {
				paths = append(paths, p.path)
			}
			if fmt.Sprint(paths) != fmt.Sprint(tt.probs) {
				t.Errorf("problems %v, want %v", probs, tt.probs)
			}
		})
	}
}

func TestScanConfigUnreadableInclude(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read files with mode 0000")
	}
	dir := tree(t, map[string]string{
		"etc/ssh/sshd_config":          "Include /etc/ssh/secret.conf\n",
		"etc/ssh/secret.conf":          "\x00",
		"etc/ssh/sshd_config.d/x.conf": "",
	})
	_, probs := scanConfig(os.DirFS(dir), []configFile{{"etc/ssh/sshd_config", "etc/ssh"}}, false)
	if len(probs) != 1 || probs[0].path != "etc/ssh/secret.conf" || !errors.Is(probs[0].err, os.ErrPermission) {
		t.Errorf("got %v", probs)
	}
}

func TestParsePubKey(t *testing.T) {
	blob := func(t *testing.T, name string) string { return strings.Fields(key(t, name))[1] }
	tests := []struct {
		name string
		line func(t *testing.T) string
		want pubKey
		ok   bool
	}{
		{"rsa 1024", func(t *testing.T) string { return key(t, "rsa1024.pub") }, pubKey{"ssh-rsa", 1024}, true},
		{"rsa 3072", func(t *testing.T) string { return key(t, "rsa3072.pub") }, pubKey{"ssh-rsa", 3072}, true},
		{"ed25519", func(t *testing.T) string { return key(t, "ed25519.pub") }, pubKey{"ssh-ed25519", 256}, true},
		{"ecdsa p-384", func(t *testing.T) string { return key(t, "ecdsa384.pub") }, pubKey{"ecdsa-sha2-nistp384", 384}, true},
		{"sk-ed25519", func(t *testing.T) string { return key(t, "sk.pub") }, pubKey{"sk-ssh-ed25519@openssh.com", 256}, true},
		{"mldsa44-ed25519", func(t *testing.T) string { return key(t, "mldsa.pub") }, pubKey{"ssh-mldsa44-ed25519", 0}, true},
		{"certificate", func(t *testing.T) string { return key(t, "ed25519-cert.pub") }, pubKey{"ssh-ed25519-cert-v01@openssh.com", 256}, true},
		{"options with spaces", func(t *testing.T) string {
			return `command="echo a b",no-pty ssh-ed25519 ` + blob(t, "ed25519.pub") + " my comment"
		}, pubKey{"ssh-ed25519", 256}, true},
		{"label does not match blob", func(t *testing.T) string { return "ssh-ed25519 " + blob(t, "rsa3072.pub") }, pubKey{}, false},
		{"comment line", func(t *testing.T) string { return "# ssh-ed25519 AAAA" }, pubKey{}, false},
		{"garbage", func(t *testing.T) string { return "ssh-rsa !!!" }, pubKey{}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := parsePubKey(tt.line(t))
			if got != tt.want || ok != tt.ok {
				t.Errorf("got %+v %v, want %+v %v", got, ok, tt.want, tt.ok)
			}
		})
	}
}
