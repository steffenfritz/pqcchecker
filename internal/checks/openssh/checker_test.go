package openssh

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/steffenfritz/pqcchecker/internal/checks"
	"github.com/steffenfritz/pqcchecker/internal/rules"
)

const sshdT = `port 22
kexalgorithms mlkem768x25519-sha256,curve25519-sha256,foo-kex@example.com
ciphers aes256-gcm@openssh.com,chacha20-poly1305@openssh.com
macs hmac-sha2-512-etm@openssh.com
hostkeyalgorithms ssh-ed25519,rsa-sha2-512
pubkeyacceptedalgorithms ssh-ed25519,rsa-sha2-512
casignaturealgorithms ssh-ed25519
hostkey /etc/ssh/ssh_host_rsa_key
hostkey /etc/ssh/ssh_host_mldsa_key
`

const sshG = `user nobody
kexalgorithms sntrup761x25519-sha512,curve25519-sha256
ciphers aes128-ctr
macs umac-64@openssh.com
hostkeyalgorithms ssh-ed25519
pubkeyacceptedalgorithms ssh-ed25519
casignaturealgorithms ssh-ed25519
`

// supportedNames is what the fake `ssh -Q` reports. mlkem768x25519-sha256 is
// missing on purpose.
var supportedNames = []string{"curve25519-sha256", "sntrup761x25519-sha512", "aes256-gcm@openssh.com",
	"chacha20-poly1305@openssh.com", "aes128-ctr", "hmac-sha2-512-etm@openssh.com", "umac-64@openssh.com",
	"ssh-ed25519", "rsa-sha2-512", "ssh-rsa", "ssh-mldsa44-ed25519"}

func standardRun() fakeRun {
	return fakeRun{
		sshdBin + " -T":              {out: sshdT},
		sshBin + " -G " + clientHost: {out: sshG},
	}.supports(sshBin, supportedNames...)
}

func TestServerAndClientAlgorithms(t *testing.T) {
	files := baseFS(map[string]string{
		"etc/ssh/sshd_config":               "Include /etc/ssh/sshd_config.d/*.conf\n",
		"etc/ssh/sshd_config.d/crypto.conf": "Ciphers aes256-gcm@openssh.com,chacha20-poly1305@openssh.com\n",
	})
	tests := []struct {
		profile                      rules.Profile
		mlkem, curve, chacha, sntrup rules.Rating
	}{
		{rules.NIST, rules.Green, rules.Red, rules.Yellow, rules.Yellow},
		{rules.BSI, rules.Green, rules.Yellow, rules.Yellow, rules.Yellow},
		{rules.CNSA2, rules.Yellow, rules.Red, rules.Yellow, rules.Yellow},
	}
	for _, tt := range tests {
		t.Run(string(tt.profile), func(t *testing.T) {
			fs := runChecker(t, files, "", standardRun(), tt.profile)

			mlkem := one(t, fs, "server KexAlgorithms", "mlkem768x25519-sha256")
			if mlkem.Rating != tt.mlkem || mlkem.Component != rules.Kex || mlkem.Effective != checks.Yes {
				t.Errorf("mlkem: %+v", mlkem)
			}
			// Default list. The fake ssh -Q does not list it, but being in the
			// effective list means it is supported.
			if mlkem.Configured != checks.No || mlkem.Supported != checks.Yes || !strings.Contains(mlkem.Reason, "built-in default") {
				t.Errorf("mlkem state: %+v", mlkem)
			}
			if c := one(t, fs, "server KexAlgorithms", "curve25519-sha256"); c.Rating != tt.curve || c.Supported != checks.Yes {
				t.Errorf("curve25519: %+v", c)
			}
			if u := one(t, fs, "server KexAlgorithms", "foo-kex@example.com"); u.Rating != rules.Info || !strings.Contains(u.Reason, "unknown algorithm") {
				t.Errorf("unknown kex: %+v", u)
			}

			chacha := one(t, fs, "server Ciphers", "chacha20-poly1305@openssh.com")
			if chacha.Rating != tt.chacha || chacha.Configured != checks.Yes ||
				chacha.Path != "/etc/ssh/sshd_config.d/crypto.conf" || chacha.Line != 1 {
				t.Errorf("chacha: %+v", chacha)
			}

			if s := one(t, fs, "client KexAlgorithms", "sntrup761x25519-sha512"); s.Rating != tt.sntrup {
				t.Errorf("client sntrup: %+v", s)
			}
			if m := one(t, fs, "client MACs", "umac-64@openssh.com"); m.Rating != rules.Red {
				t.Errorf("client umac-64: %+v", m)
			}
		})
	}
}

func TestFallbackWithoutRoot(t *testing.T) {
	run := standardRun()
	run[sshdBin+" -T"] = fakeResult{stderr: "sshd: no hostkeys available -- exiting.\n", err: errExit}
	files := baseFS(map[string]string{
		"etc/ssh/sshd_config":          "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\nMACs +hmac-sha2-512\n",
		"etc/ssh/ssh_host_rsa_key.pub": key(t, "rsa3072.pub"),
	})
	fs := runChecker(t, files, "", run, rules.NIST)

	if !hasOutcome(fs, checks.Skipped, sshdBin) {
		t.Errorf("no skipped finding for sshd -T:\n%s", dump(fs))
	}
	for name, supported := range map[string]checks.Tristate{"mlkem768x25519-sha256": checks.No, "curve25519-sha256": checks.Yes} {
		f := one(t, fs, "server KexAlgorithms", name)
		if f.Configured != checks.Yes || f.Effective != checks.Unknown || f.Path != "/etc/ssh/sshd_config" || f.Supported != supported {
			t.Errorf("%s: %+v", name, f)
		}
	}
	if len(find(fs, "server Ciphers: built-in default; run as root", "")) != 1 {
		t.Errorf("no info finding for default Ciphers:\n%s", dump(fs))
	}
	if f := one(t, fs, "server MACs", "hmac-sha2-512"); f.Configured != checks.Yes {
		t.Errorf("modifier: %+v", f)
	}
	if len(find(fs, "server MACs: the rest of the list", "")) != 1 {
		t.Errorf("no info finding for the MACs default rest:\n%s", dump(fs))
	}
	if s := one(t, fs, "server: post-quantum", ""); s.Rating != rules.Green {
		t.Errorf("summary: %+v", s)
	}
	if k := one(t, fs, "server host key", "ssh-rsa"); k.KeySize != 3072 {
		t.Errorf("host key from glob: %+v", k)
	}
}

func TestSummary(t *testing.T) {
	tests := []struct {
		name, kex  string // "" = sshd -T fails and no KexAlgorithms is set
		wantRating rules.Rating
		wantReason string
		wantHint   bool
		profile    rules.Profile
	}{
		{"pq offered", "mlkem768x25519-sha256,curve25519-sha256", rules.Green, "server: post-quantum key exchange offered", false, rules.NIST},
		{"pq outside the profile", "sntrup761x25519-sha512,curve25519-sha256", rules.Yellow, "server: post-quantum key exchange offered", false, rules.NIST},
		{"classical only", "curve25519-sha256,ecdh-sha2-nistp256", rules.Red, "server: no post-quantum key exchange offered", true, rules.NIST},
		{"classical only under bsi", "curve25519-sha256,ecdh-sha2-nistp256", rules.Yellow, "server: no post-quantum key exchange offered", true, rules.BSI},
		{"classical only under cnsa2", "curve25519-sha256,ecdh-sha2-nistp256", rules.Red, "server: no post-quantum key exchange offered", true, rules.CNSA2},
		{"only weak", "diffie-hellman-group1-sha1", rules.Red, "server: no post-quantum key exchange offered", true, rules.NIST},
		{"list unknown", "", rules.Info, "server: key exchange list unknown", false, rules.NIST},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			run := standardRun()
			if tt.kex == "" {
				delete(run, sshdBin+" -T")
			} else {
				run[sshdBin+" -T"] = fakeResult{out: "kexalgorithms " + tt.kex + "\n"}
			}
			fs := runChecker(t, baseFS(nil), "", run, tt.profile)
			s := one(t, fs, "server:", "")
			if !s.Summary {
				t.Error("summary finding not marked as summary")
			}
			if s.Rating != tt.wantRating || s.Reason != tt.wantReason || (s.Hint != "") != tt.wantHint {
				t.Errorf("got %+v", s)
			}
			if tt.wantHint && !strings.Contains(s.Hint, "mlkem768x25519-sha256") {
				t.Errorf("hint does not name the algorithm to add: %q", s.Hint)
			}
		})
	}
}

func TestKeys(t *testing.T) {
	ed := strings.Fields(key(t, "ed25519.pub"))[1]
	rsa := strings.Fields(key(t, "rsa1024.pub"))[1]
	files := baseFS(map[string]string{
		"etc/ssh/ssh_host_rsa_key.pub":   key(t, "rsa3072.pub"),
		"etc/ssh/ssh_host_rsa_key":       "\x00",
		"etc/ssh/ssh_host_mldsa_key.pub": key(t, "mldsa.pub"),
		"etc/ssh/ssh_host_mldsa_key":     "\x00",
		"home/alice/.ssh/id_ed25519.pub": key(t, "ed25519.pub"),
		"home/alice/.ssh/id_ed25519":     "\x00",
		"home/alice/.ssh/authorized_keys": "# keys\n\n" +
			`from="10.0.0.1",command="echo a b" ssh-rsa ` + rsa + " alice@laptop\n" +
			"ssh-ed25519 " + ed + "\n",
		"home/bob/.ssh/id_rsa.pub": key(t, "rsa1024.pub"),
	})
	fs := runChecker(t, files, "home/alice", standardRun(), rules.NIST)

	if k := one(t, fs, "server host key", "ssh-rsa"); k.KeySize != 3072 || k.Rating != rules.Yellow || k.Component != rules.Key || k.Path != "/etc/ssh/ssh_host_rsa_key.pub" {
		t.Errorf("rsa host key: %+v", k)
	}
	if k := one(t, fs, "server host key", "ssh-mldsa44-ed25519"); k.Rating != rules.Green {
		t.Errorf("mldsa host key: %+v", k)
	}
	if k := one(t, fs, "user key", "ssh-ed25519"); k.Path != "/home/alice/.ssh/id_ed25519.pub" {
		t.Errorf("user key: %+v", k)
	}
	weak := one(t, fs, "user authorized key", "ssh-rsa")
	if weak.KeySize != 1024 || weak.Rating != rules.Red || weak.Line != 3 || weak.Path != "/home/alice/.ssh/authorized_keys" {
		t.Errorf("authorized key: %+v", weak)
	}
	if k := one(t, fs, "user authorized key", "ssh-ed25519"); k.Line != 4 {
		t.Errorf("second authorized key: %+v", k)
	}
	for _, f := range fs {
		s := dump([]checks.Finding{f})
		for _, leak := range []string{"alice@laptop", "echo a b", "10.0.0.1", ed, "/home/bob"} {
			if strings.Contains(s, leak) {
				t.Errorf("finding leaks %q: %s", leak, s)
			}
		}
		// Opening a private key (mode 0000) would surface as a skipped
		// finding for it; as root it would silently succeed, so check paths.
		if f.Path != "" && !strings.HasSuffix(f.Path, ".pub") && !strings.HasSuffix(f.Path, "authorized_keys") &&
			f.Outcome != checks.Skipped && f.Component == rules.Key {
			t.Errorf("key finding for a non-public file: %+v", f)
		}
	}
	if slices.ContainsFunc(fs, func(f checks.Finding) bool { return f.Outcome == checks.Skipped }) {
		t.Errorf("unexpected skipped finding (private key opened?):\n%s", dump(fs))
	}
}

func TestUnreadableAuthorizedKeys(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read files with mode 0000")
	}
	files := baseFS(map[string]string{"home/alice/.ssh/authorized_keys": "\x00"})
	fs := runChecker(t, files, "home/alice", standardRun(), rules.NIST)
	f := find(fs, "permission denied", "")
	if !hasOutcome(fs, checks.Skipped, "/home/alice/.ssh/authorized_keys") || len(f) != 1 {
		t.Errorf("want skipped permission denied:\n%s", dump(fs))
	}
}

func TestMissingAndFailing(t *testing.T) {
	t.Run("no sshd", func(t *testing.T) {
		fs := runChecker(t, map[string]string{"usr/bin/ssh": ""}, "", standardRun(), rules.NIST)
		if len(find(fs, "OpenSSH server (sshd) not found", "")) != 1 || !hasOutcome(fs, checks.NotFound, "") {
			t.Errorf("want not_found for sshd:\n%s", dump(fs))
		}
		if len(find(fs, "client KexAlgorithms", "sntrup761x25519-sha512")) != 1 {
			t.Error("client was not checked")
		}
	})
	t.Run("no ssh", func(t *testing.T) {
		fs := runChecker(t, map[string]string{"usr/sbin/sshd": ""}, "", fakeRun{sshdBin + " -T": {out: sshdT}}, rules.NIST)
		if len(find(fs, "OpenSSH client (ssh) not found", "")) != 1 {
			t.Errorf("want not_found for ssh:\n%s", dump(fs))
		}
		// Without ssh -Q, an effective algorithm is still known to be supported.
		if f := one(t, fs, "server KexAlgorithms", "curve25519-sha256"); f.Supported != checks.Yes {
			t.Errorf("supported: %+v", f)
		}
	})
	t.Run("program times out", func(t *testing.T) {
		run := standardRun()
		run[sshBin+" -G "+clientHost] = fakeResult{err: errTimeout}
		fs := runChecker(t, baseFS(nil), "", run, rules.NIST)
		if f := find(fs, "ssh -G: ssh timed out", ""); len(f) != 1 || f[0].Outcome != checks.Skipped {
			t.Errorf("want skipped timeout:\n%s", dump(fs))
		}
		if one(t, fs, "client:", "").Rating != rules.Info {
			t.Error("client summary should be info")
		}
	})
	t.Run("unreadable sshd_config", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root can read files with mode 0000")
		}
		fs := runChecker(t, baseFS(map[string]string{"etc/ssh/sshd_config": "\x00"}), "", standardRun(), rules.NIST)
		if !hasOutcome(fs, checks.Skipped, "/etc/ssh/sshd_config") {
			t.Errorf("want skipped sshd_config:\n%s", dump(fs))
		}
	})
}

func TestRegistry(t *testing.T) {
	db, err := rules.Embedded()
	if err != nil {
		t.Fatal(err)
	}
	var reg checks.Registry
	env := Env{FS: os.DirFS(tree(t, baseFS(nil))), Run: standardRun().run}
	if err := reg.Register(New(env)); err != nil {
		t.Fatal(err)
	}
	for _, goos := range []string{"linux", "freebsd", "openbsd", "darwin"} {
		if fs := reg.Run(context.Background(), db, rules.NIST, goos); len(fs) == 0 || fs[0].Checker != "ssh" {
			t.Errorf("%s: got %v", goos, fs)
		}
	}
}

func TestSupportedOnOldOpenSSH(t *testing.T) {
	// Old OpenSSH rejects keyword queries; -Q key lacks rsa-sha2-*, -Q sig has it.
	run := fakeRun{
		sshdBin + " -T":    {err: errExit},
		sshBin + " -Q kex": {out: "curve25519-sha256\n"}, sshBin + " -Q cipher": {out: "aes256-ctr\n"},
		sshBin + " -Q mac": {out: "hmac-sha2-512\n"}, sshBin + " -Q key": {out: "ssh-ed25519\n"},
		sshBin + " -Q sig": {out: "rsa-sha2-512\n"},
	}
	files := baseFS(map[string]string{"etc/ssh/sshd_config": "HostKeyAlgorithms rsa-sha2-512,ssh-ed25519,ssh-dss\n"})
	fs := runChecker(t, files, "", run, rules.NIST)
	for name, want := range map[string]checks.Tristate{"rsa-sha2-512": checks.Yes, "ssh-ed25519": checks.Yes, "ssh-dss": checks.No} {
		if f := one(t, fs, "server HostKeyAlgorithms", name); f.Supported != want {
			t.Errorf("%s: supported %v, want %v", name, f.Supported, want)
		}
	}
}

func TestSpecialFiles(t *testing.T) {
	dir := tree(t, baseFS(map[string]string{
		"etc/ssh/sshd_config":        "Include sshd_config.d/*.conf\n",
		"home/alice/.ssh/big.pub":    strings.Repeat("x", maxFileSize+1),
		"home/alice/.ssh/normal.pub": key(t, "ed25519.pub"),
	}))
	for _, p := range []string{"etc/ssh/sshd_config.d/fifo.conf", "home/alice/.ssh/authorized_keys"} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Mkfifo(filepath.Join(dir, p), 0o644); err != nil {
			t.Skip("mkfifo not available:", err)
		}
	}
	db, _ := rules.Embedded()
	fs := New(Env{FS: os.DirFS(dir), Run: standardRun().run, Home: "home/alice"}).Run(context.Background(), db, rules.NIST)
	for p, reason := range map[string]string{
		"/etc/ssh/sshd_config.d/fifo.conf": "not a regular file",
		"/home/alice/.ssh/authorized_keys": "not a regular file",
		"/home/alice/.ssh/big.pub":         "larger than",
	} {
		ok := slices.ContainsFunc(fs, func(f checks.Finding) bool {
			return f.Path == p && f.Outcome == checks.Skipped && strings.Contains(f.Reason, reason)
		})
		if !ok {
			t.Errorf("%s: want skipped %q:\n%s", p, reason, dump(fs))
		}
	}
	if len(find(fs, "user key", "ssh-ed25519")) != 1 {
		t.Error("normal key next to special files not reported")
	}
}

func TestIdentityFiles(t *testing.T) {
	files := baseFS(map[string]string{
		"home/alice/.ssh/config": "Host github.com\n" +
			"  IdentityFile ~/keys/github\n" +
			"  IdentityFile \"%d/keys/github\"\n" +
			"Host *.example.com\n" +
			"  Include config.d/*\n" +
			"  IdentityFile ~/keys/%h\n" +
			"  IdentityFile ~/.ssh/id_ed25519\n" +
			"  IdentityFile ~/keys/missing\n" +
			"  IdentityFile relative/key\n",
		"home/alice/.ssh/config.d/work":  "Match host work\nIdentityFile ~/work/ed.pub\nIdentityFile /home/alice/work/rsa\n",
		"home/alice/.ssh/id_ed25519.pub": key(t, "ed25519.pub"),
		"home/alice/.ssh/id_ed25519":     "\x00",
		"home/alice/keys/github.pub":     key(t, "ecdsa256.pub"),
		"home/alice/keys/github":         "\x00",
		"home/alice/keys/missing":        "\x00",
		"home/alice/keys/%h.pub":         key(t, "rsa1024.pub"),
		"home/alice/work/ed.pub":         key(t, "ed25519.pub"),
		"home/alice/work/rsa.pub":        key(t, "rsa1024.pub"),
		"home/alice/work/rsa":            "\x00",
	})
	tests := []struct {
		profile    rules.Profile
		p256, ed25 rules.Rating
	}{
		{rules.NIST, rules.Red, rules.Red},
		{rules.BSI, rules.Yellow, rules.Yellow},
		{rules.CNSA2, rules.Red, rules.Red},
	}
	for _, tt := range tests {
		t.Run(string(tt.profile), func(t *testing.T) {
			fs := runChecker(t, files, "home/alice", standardRun(), tt.profile)
			if k := one(t, fs, "user key", "ecdsa-sha2-nistp256"); k.Rating != tt.p256 || k.Path != "/home/alice/keys/github.pub" {
				t.Errorf("Host block key: %+v", k)
			}
			// One RSA key: work/rsa.pub from the included file; keys/%h.pub is skipped.
			if k := one(t, fs, "user key", "ssh-rsa"); k.Rating != rules.Red || k.KeySize != 1024 || k.Path != "/home/alice/work/rsa.pub" {
				t.Errorf("included key: %+v", k)
			}
			var paths []string
			for _, k := range find(fs, "user key", "ssh-ed25519") {
				if k.Rating != tt.ed25 {
					t.Errorf("ed25519: %+v", k)
				}
				paths = append(paths, k.Path)
			}
			slices.Sort(paths)
			if want := []string{"/home/alice/.ssh/id_ed25519.pub", "/home/alice/work/ed.pub"}; !slices.Equal(paths, want) {
				t.Errorf("ed25519 paths %v, want %v", paths, want)
			}
			// Host keys from the shared `sshd -T` fake are missing here; only user files matter.
			if slices.ContainsFunc(fs, func(f checks.Finding) bool {
				return f.Outcome == checks.Skipped && strings.HasPrefix(f.Path, "/home/")
			}) {
				t.Errorf("unexpected skipped finding (private key opened?):\n%s", dump(fs))
			}
		})
	}
}

func TestUnreadableIdentityFile(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read files with mode 0000")
	}
	files := baseFS(map[string]string{
		"home/alice/.ssh/config": "Host x\n  IdentityFile ~/keys/x\n",
		"home/alice/keys/x.pub":  "\x00",
	})
	fs := runChecker(t, files, "home/alice", standardRun(), rules.NIST)
	if !hasOutcome(fs, checks.Skipped, "/home/alice/keys/x.pub") || len(find(fs, "permission denied", "")) != 1 {
		t.Errorf("want skipped permission denied:\n%s", dump(fs))
	}
}
