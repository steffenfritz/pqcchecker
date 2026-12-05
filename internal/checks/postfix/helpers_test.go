package postfix

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/steffenfritz/pqcchecker/internal/checks"
	"github.com/steffenfritz/pqcchecker/internal/rules"
	"github.com/steffenfritz/pqcchecker/internal/sysenv"
)

const postconf = "/usr/sbin/postconf"

// tree creates files under a temp dir. A value of "\x00" creates the file
// with mode 0000.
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

func fixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

type fakeResult struct {
	out, stderr string
	err         error
}

// fakeRun answers postconf calls from a recorded set and records all
// calls. -x is answered for the fixed parameter list only.
type fakeRun struct {
	answers map[string]fakeResult
	calls   *[]string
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

// postfixRun answers like the recorded Postfix version ("3.2" or "3.11"),
// with values overriding single -x lines.
func postfixRun(t *testing.T, version string, values map[string]string) fakeRun {
	t.Helper()
	x := fixture(t, version+"-x.txt")
	for name, v := range values {
		var lines []string
		found := false
		for line := range strings.Lines(x) {
			if k, _, _ := strings.Cut(line, " ="); k == name {
				line, found = name+" = "+v+"\n", true
			}
			lines = append(lines, line)
		}
		if !found {
			lines = append(lines, name+" = "+v+"\n")
		}
		x = strings.Join(lines, "")
	}
	return fakeRun{calls: new([]string), answers: map[string]fakeResult{
		postconf + " -h mail_version config_directory":      {out: fixture(t, version+"-h.txt")},
		postconf + " -x " + strings.Join(paramNames(), " "): {out: x},
		postconf + " -n":    {out: fixture(t, version+"-n.txt")},
		postconf + " -P -x": {out: fixture(t, version+"-P.txt")},
	}}
}

func run(t *testing.T, files map[string]string, fr fakeRun, p rules.Profile) []checks.Finding {
	t.Helper()
	db, err := rules.Embedded()
	if err != nil {
		t.Fatal(err)
	}
	if files == nil {
		files = map[string]string{}
	}
	files["usr/sbin/postconf"] = ""
	env := sysenv.Env{FS: os.DirFS(tree(t, files)), Run: fr.run}
	return New(env).Run(context.Background(), db, p)
}

// byEndpoint returns the findings whose reason starts with label.
func byEndpoint(fs []checks.Finding, label string) []checks.Finding {
	var out []checks.Finding
	for _, f := range fs {
		if strings.HasPrefix(f.Reason, label+":") || f.Reason == label {
			out = append(out, f)
		}
	}
	return out
}
