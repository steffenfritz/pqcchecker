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

// locate finds sshd and ssh in the base system or, on FreeBSD, in ports.
// It never searches $PATH, so a writable PATH entry cannot substitute a
// program.
func locate(fsys fs.FS) install {
	var in install
	in.sshd = firstExisting(fsys, "usr/sbin/sshd", "usr/local/sbin/sshd")
	// Prefer the ssh that belongs to the chosen sshd, so `ssh -Q` reflects
	// the same build.
	if strings.HasPrefix(in.sshd, "usr/local/") {
		in.ssh = firstExisting(fsys, "usr/local/bin/ssh", "usr/bin/ssh")
	} else {
		in.ssh = firstExisting(fsys, "usr/bin/ssh", "usr/local/bin/ssh")
	}
	in.serverConf = confDir(in.sshd)
	in.clientConf = confDir(in.ssh)
	return in
}

func firstExisting(fsys fs.FS, paths ...string) string {
	for _, p := range paths {
		if _, err := fs.Stat(fsys, p); err == nil {
			return p
		}
	}
	return ""
}

func confDir(prog string) string {
	if strings.HasPrefix(prog, "usr/local/") {
		return "usr/local/etc/ssh"
	}
	return "etc/ssh"
}
