package openssh

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/steffenfritz/pqcchecker/internal/checks"
	"github.com/steffenfritz/pqcchecker/internal/rules"
)

// tree creates files under a temp dir and returns the dir. A value of
// "\x00" creates the file with mode 0000.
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

func key(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "keys", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// fakeRun answers commands from a map keyed by "path arg arg". Unknown
// commands fail like a program that exits non-zero.
type fakeRun map[string]fakeResult

type fakeResult struct {
	out, stderr string
	err         error
}

func (f fakeRun) run(_ context.Context, p string, args ...string) ([]byte, []byte, error) {
	r, ok := f[strings.Join(append([]string{p}, args...), " ")]
	if !ok {
		return nil, nil, errors.New("exit status 1")
	}
	return []byte(r.out), []byte(r.stderr), r.err
}

// supports adds `ssh -Q` answers listing names for every query.
func (f fakeRun) supports(ssh string, names ...string) fakeRun {
	list := strings.Join(names, "\n") + "\n"
	for _, q := range []string{"KexAlgorithms", "Ciphers", "MACs", "HostKeyAlgorithms", "PubkeyAcceptedAlgorithms", "CASignatureAlgorithms", "key"} {
		f[ssh+" -Q "+q] = fakeResult{out: list}
	}
	return f
}

const (
	sshdBin = "/usr/sbin/sshd"
	sshBin  = "/usr/bin/ssh"
)

// baseFS has an OpenSSH server and client in the base system.
func baseFS(extra map[string]string) map[string]string {
	m := map[string]string{"usr/sbin/sshd": "", "usr/bin/ssh": ""}
	for k, v := range extra {
		m[k] = v
	}
	return m
}

func runChecker(t *testing.T, files map[string]string, home string, run fakeRun, p rules.Profile) []checks.Finding {
	t.Helper()
	db, err := rules.Embedded()
	if err != nil {
		t.Fatal(err)
	}
	env := Env{FS: os.DirFS(tree(t, files)), Run: run.run, Home: home}
	return New(env).Run(context.Background(), db, p)
}

// find returns the findings whose reason starts with side and whose
// algorithm is alg.
func find(fs []checks.Finding, reasonPrefix, alg string) []checks.Finding {
	var out []checks.Finding
	for _, f := range fs {
		if strings.HasPrefix(f.Reason, reasonPrefix) && f.Algorithm == alg {
			out = append(out, f)
		}
	}
	return out
}

func one(t *testing.T, fs []checks.Finding, reasonPrefix, alg string) checks.Finding {
	t.Helper()
	got := find(fs, reasonPrefix, alg)
	if len(got) != 1 {
		t.Fatalf("want 1 finding %q/%q, got %d in:\n%s", reasonPrefix, alg, len(got), dump(fs))
	}
	return got[0]
}

func dump(fs []checks.Finding) string {
	var b strings.Builder
	for _, f := range fs {
		b.WriteString(strings.Join([]string{string(f.Outcome), string(f.Rating), string(f.Component), f.Algorithm, f.Path, f.Reason}, " | "))
		b.WriteByte('\n')
	}
	return b.String()
}

func hasOutcome(fs []checks.Finding, o checks.Outcome, path string) bool {
	return slices.ContainsFunc(fs, func(f checks.Finding) bool { return f.Outcome == o && f.Path == path })
}

var (
	errExit    = errors.New("exit status 255")
	errTimeout = errors.New("ssh timed out after 5s")
)
