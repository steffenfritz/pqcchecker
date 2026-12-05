package tlsconf

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/steffenfritz/pqcchecker/internal/rules"
	"github.com/steffenfritz/pqcchecker/internal/sysenv"
)

// tree creates files under a temp dir and returns it as an FS root.
func tree(t *testing.T, files ...string) string {
	t.Helper()
	dir := t.TempDir()
	for _, p := range files {
		full := filepath.Join(dir, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, nil, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func fixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// fakeRun answers commands from a map keyed by "path arg arg" and records
// every call. Unknown commands fail like a program that exits non-zero.
type fakeRun struct {
	answers map[string]fakeResult
	calls   *[]string
}

type fakeResult struct {
	out, stderr string
	err         error
}

func newFakeRun(answers map[string]fakeResult) fakeRun {
	return fakeRun{answers: answers, calls: new([]string)}
}

func (f fakeRun) run(_ context.Context, p string, args ...string) ([]byte, []byte, error) {
	key := strings.Join(append([]string{p}, args...), " ")
	*f.calls = append(*f.calls, key)
	r, ok := f.answers[key]
	if !ok {
		return nil, []byte("unknown command"), errors.New("exit status 1")
	}
	return []byte(r.out), []byte(r.stderr), r.err
}

// openssl41 answers like OpenSSL 4.1.1 at prog, using the recorded output.
func openssl41(t *testing.T, prog string) map[string]fakeResult {
	return map[string]fakeResult{
		prog + " version":                  {out: fixture(t, "openssl-4.1-version.txt")},
		prog + " list -tls-groups -tls1_3": {out: fixture(t, "openssl-4.1-groups-tls13.txt")},
		prog + " list -tls-groups -tls1_2": {out: fixture(t, "openssl-4.1-groups-tls12.txt")},
		prog + " ciphers -s -v ALL":        {out: fixture(t, "openssl-4.1-ciphers.txt")},
	}
}

// libressl answers like LibreSSL of the given version at prog.
func libressl(t *testing.T, prog, version string) map[string]fakeResult {
	return map[string]fakeResult{
		prog + " version":        {out: "LibreSSL " + version + "\n"},
		prog + " ciphers -v ALL": {out: fixture(t, "libressl-3.3-ciphers.txt")},
	}
}

func merge(ms ...map[string]fakeResult) map[string]fakeResult {
	out := map[string]fakeResult{}
	for _, m := range ms {
		for k, v := range m {
			out[k] = v
		}
	}
	return out
}

func embedded(t *testing.T) *rules.DB {
	t.Helper()
	db, err := rules.Embedded()
	if err != nil {
		t.Fatal(err)
	}
	return db
}

func env(t *testing.T, run fakeRun, files ...string) sysenv.Env {
	return sysenv.Env{FS: os.DirFS(tree(t, files...)), Run: run.run}
}
