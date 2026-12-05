package sysenv

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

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

	old := Timeout
	Timeout = 200 * time.Millisecond
	defer func() { Timeout = old }()
	if _, _, err := helper("sleep"); err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Errorf("sleep: got %v, want timeout", err)
	}
}

func TestFindProgAndConfDir(t *testing.T) {
	dir := t.TempDir()
	for _, p := range []string{"usr/local/bin/openssl", "opt/homebrew/bin/openssl"} {
		if err := os.MkdirAll(filepath.Join(dir, filepath.Dir(p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, p), nil, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	fsys := os.DirFS(dir)
	if got := FindProg(fsys, "bin/openssl", Prefixes); got != "usr/local/bin/openssl" {
		t.Errorf("FindProg = %q", got)
	}
	if got := FindProg(fsys, "bin/openssl", []string{"usr/"}); got != "" {
		t.Errorf("FindProg base only = %q, want none", got)
	}
	tests := []struct{ prog, sub, prefix, conf string }{
		{"usr/sbin/postfix", "postfix", "usr/", "etc/postfix"},
		{"usr/local/sbin/dovecot", "dovecot", "usr/local/", "usr/local/etc/dovecot"},
		{"opt/homebrew/sbin/smtpd", "mail", "opt/homebrew/", "opt/homebrew/etc/mail"},
		{"", "ssh", "", "etc/ssh"},
	}
	for _, tt := range tests {
		if p := PrefixOf(tt.prog); p != tt.prefix {
			t.Errorf("PrefixOf(%q) = %q, want %q", tt.prog, p, tt.prefix)
		}
		if c := ConfDir(tt.prog, tt.sub); c != tt.conf {
			t.Errorf("ConfDir(%q, %q) = %q, want %q", tt.prog, tt.sub, c, tt.conf)
		}
	}
}

func TestReadFile(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, size int) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(strings.Repeat("x", size)), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("small", 10)
	write("max", MaxFileSize)
	write("big", MaxFileSize+1)
	if err := syscall.Mkfifo(filepath.Join(dir, "fifo"), 0o644); err != nil {
		t.Fatal(err)
	}
	fsys := os.DirFS(dir)

	if data, err := ReadFile(fsys, "small"); err != nil || len(data) != 10 {
		t.Errorf("small: %d bytes, %v", len(data), err)
	}
	if data, err := ReadFile(fsys, "max"); err != nil || len(data) != MaxFileSize {
		t.Errorf("max: %d bytes, %v", len(data), err)
	}
	if _, err := ReadFile(fsys, "big"); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("big: got %v", err)
	}
	if _, err := ReadFile(fsys, "fifo"); !errors.Is(err, ErrNotRegular) {
		t.Errorf("fifo: got %v, want ErrNotRegular", err)
	}
	if _, err := ReadFile(fsys, "."); !errors.Is(err, ErrNotRegular) {
		t.Errorf("directory: got %v, want ErrNotRegular", err)
	}
	if _, err := ReadFile(fsys, "missing"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing: got %v, want ErrNotExist", err)
	}
}
