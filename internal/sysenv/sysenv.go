// Package sysenv is the only way checkers read the system: a file system
// rooted at "/", a runner for system programs and the invoking user's home
// directory. Tests replace all three.
//
// Programs are run by absolute path from known install prefixes only,
// without a shell, with a fixed environment and a timeout. $PATH is never
// searched, so a writable PATH entry cannot substitute a program.
package sysenv

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path"
	"slices"
	"strings"
	"time"
)

// Runner runs the program at the absolute path with args and returns its
// stdout and stderr.
type Runner func(ctx context.Context, path string, args ...string) (stdout, stderr []byte, err error)

// Env is everything a checker reads from the system.
type Env struct {
	FS   fs.FS  // rooted at "/"
	Run  Runner // runs only programs found in FS
	Home string // invoking user's home directory relative to FS, e.g. "home/alice"; "" if unknown
}

// System returns the Env for the real system.
func System() Env {
	env := Env{FS: os.DirFS("/"), Run: execRun}
	// The account of the effective user, not $HOME: under sudo, $HOME can
	// still point to the calling user's home.
	if u, err := user.Current(); err == nil {
		env.Home = strings.TrimPrefix(u.HomeDir, "/")
	}
	return env
}

// Timeout limits each program run. A variable so tests can shorten it.
var Timeout = 5 * time.Second

func execRun(ctx context.Context, prog string, args ...string) ([]byte, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, Timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, prog, args...)
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/bin:/bin", "HOME=" + os.Getenv("HOME")}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		err = fmt.Errorf("%s timed out after %s", path.Base(prog), Timeout)
	}
	return stdout.Bytes(), stderr.Bytes(), err
}

// FirstLine returns the first non-empty line of b, for error reasons.
func FirstLine(b []byte) string {
	for line := range strings.Lines(string(bytes.TrimSpace(b))) {
		return strings.TrimSpace(line)
	}
	return ""
}

// Describe turns a failed program run into a short reason.
func Describe(err error, stderr []byte) string {
	if s := FirstLine(stderr); s != "" {
		return fmt.Sprintf("%s (%v)", s, err)
	}
	return err.Error()
}

// Prefixes are the install locations in priority order: the base system,
// then FreeBSD ports or Intel Homebrew, then Apple silicon Homebrew.
var Prefixes = []string{"usr/", "usr/local/", "opt/homebrew/"}

// FindProg returns the FS path of the first prefix+name that exists, e.g.
// "usr/local/sbin/sshd" for name "sbin/sshd", or "" if none exists.
func FindProg(fsys fs.FS, name string, prefixes []string) string {
	for _, p := range prefixes {
		if _, err := fs.Stat(fsys, p+name); err == nil {
			return p + name
		}
	}
	return ""
}

// PrefixOf returns the install prefix of a program path, or "".
func PrefixOf(prog string) string {
	for _, p := range slices.Backward(Prefixes) { // longest prefixes first
		if strings.HasPrefix(prog, p) {
			return p
		}
	}
	return ""
}

// ConfDir returns the configuration directory sub for a program: etc/<sub>
// for the base system and <prefix>etc/<sub> otherwise.
func ConfDir(prog, sub string) string {
	if p := PrefixOf(prog); p != "" && p != "usr/" {
		return p + "etc/" + sub
	}
	return "etc/" + sub
}

// MaxFileSize limits every file a checker reads. Config, key and
// certificate files are far smaller; a larger file is not one of them.
const MaxFileSize = 1 << 20

// ErrNotRegular is returned by ReadFile for FIFOs, devices and directories.
var ErrNotRegular = errors.New("not a regular file")

// ReadFile reads a regular file of at most MaxFileSize bytes. It checks the
// type before opening, because opening a FIFO blocks, and reading a device
// like /dev/zero never ends.
func ReadFile(fsys fs.FS, p string) ([]byte, error) {
	fi, err := fs.Stat(fsys, p)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, ErrNotRegular
	}
	if fi.Size() > MaxFileSize {
		return nil, fmt.Errorf("larger than %d bytes", MaxFileSize)
	}
	f, err := fsys.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, MaxFileSize+1))
	if err == nil && len(data) > MaxFileSize {
		err = fmt.Errorf("larger than %d bytes", MaxFileSize)
	}
	return data, err
}
