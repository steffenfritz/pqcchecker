// Package openssh checks the local OpenSSH server and client configuration,
// the host keys and the invoking user's keys.
//
// It runs sshd and ssh from fixed system paths, without a shell, with the
// read-only options -T, -G, -Q and -V only. Note that `ssh -G` evaluates
// Match blocks of the invoking user's own ssh config, including `Match exec`.
// That runs with the invoking user's rights and config only.
package openssh

import (
	"io/fs"

	"github.com/steffenfritz/pqcchecker/internal/sysenv"
)

// Env and Runner are the shared system access types (see internal/sysenv).
type (
	Env    = sysenv.Env
	Runner = sysenv.Runner
)

// SystemEnv returns the Env for the real system.
func SystemEnv() Env { return sysenv.System() }

// install holds the FS paths of the OpenSSH programs and config
// directories. Empty means not found.
type install struct {
	sshd, ssh              string
	serverConf, clientConf string
}

// locate finds sshd and ssh. It never searches $PATH, so a writable PATH
// entry cannot substitute a program.
func locate(fsys fs.FS) install {
	var in install
	in.sshd = sysenv.FindProg(fsys, "sbin/sshd", sysenv.Prefixes)
	// Prefer the ssh that belongs to the chosen sshd, so `ssh -Q` reflects
	// the same build.
	order := sysenv.Prefixes
	if p := sysenv.PrefixOf(in.sshd); p != "" {
		order = append([]string{p}, sysenv.Prefixes...)
	}
	in.ssh = sysenv.FindProg(fsys, "bin/ssh", order)
	in.serverConf = sysenv.ConfDir(in.sshd, "ssh")
	in.clientConf = sysenv.ConfDir(in.ssh, "ssh")
	return in
}
