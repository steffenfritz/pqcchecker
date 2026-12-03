// Package openssh checks the local OpenSSH server and client configuration,
// the host keys and the invoking user's keys.
//
// It runs sshd and ssh from fixed system paths, without a shell, with the
// read-only options -T, -G, -Q and -V only. Note that `ssh -G` evaluates
// Match blocks of the invoking user's own ssh config, including `Match exec`.
// That runs with the invoking user's rights and config only.
package openssh

import (
	"bytes"
	"context"
	"errors"
	"fmt"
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

// Env is everything the checker reads from the system. Tests replace it.
type Env struct {
	FS   fs.FS  // rooted at "/"
	Run  Runner // runs only programs found in FS
	Home string // invoking user's home directory relative to FS, e.g. "home/alice"; "" if unknown
}

// SystemEnv returns the Env for the real system.
func SystemEnv() Env {
	env := Env{FS: os.DirFS("/"), Run: execRun}
	// The account of the effective user, not $HOME: under sudo, $HOME can
	// still point to the calling user's home.
	if u, err := user.Current(); err == nil {
		env.Home = strings.TrimPrefix(u.HomeDir, "/")
	}
	return env
}

// timeout limits each program run. A variable so tests can shorten it.
var timeout = 5 * time.Second

func execRun(ctx context.Context, prog string, args ...string) ([]byte, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, prog, args...)
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/bin:/bin", "HOME=" + os.Getenv("HOME")}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		err = fmt.Errorf("%s timed out after %s", path.Base(prog), timeout)
	}
	return stdout.Bytes(), stderr.Bytes(), err
}

// install holds the FS paths of the OpenSSH programs and config
// directories. Empty means not found.
type install struct {
	sshd, ssh              string
	serverConf, clientConf string
}

// prefixes are the install locations in priority order: the base system,
// then FreeBSD ports or Intel Homebrew, then Apple silicon Homebrew.
var prefixes = []string{"usr/", "usr/local/", "opt/homebrew/"}

// locate finds sshd and ssh. It never searches $PATH, so a writable PATH
// entry cannot substitute a program.
func locate(fsys fs.FS) install {
	var in install
	in.sshd = findProg(fsys, "sbin/sshd", prefixes)
	// Prefer the ssh that belongs to the chosen sshd, so `ssh -Q` reflects
	// the same build.
	order := prefixes
	if p := prefixOf(in.sshd); p != "" {
		order = append([]string{p}, prefixes...)
	}
	in.ssh = findProg(fsys, "bin/ssh", order)
	in.serverConf = confDir(in.sshd)
	in.clientConf = confDir(in.ssh)
	return in
}

func findProg(fsys fs.FS, name string, prefixes []string) string {
	for _, p := range prefixes {
		if _, err := fs.Stat(fsys, p+name); err == nil {
			return p + name
		}
	}
	return ""
}

func prefixOf(prog string) string {
	for _, p := range slices.Backward(prefixes) { // longest prefixes first
		if strings.HasPrefix(prog, p) {
			return p
		}
	}
	return ""
}

// confDir is etc/ssh for the base system and <prefix>etc/ssh otherwise.
func confDir(prog string) string {
	if p := prefixOf(prog); p != "" && p != "usr/" {
		return p + "etc/ssh"
	}
	return "etc/ssh"
}
