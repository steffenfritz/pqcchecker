// Command pqcchecker reports how ready the local cryptographic configuration
// is for post-quantum cryptography.
package main

import (
	"os"
	"runtime"

	"github.com/steffenfritz/pqcchecker/internal/checks"
	"github.com/steffenfritz/pqcchecker/internal/checks/opensmtpd"
	"github.com/steffenfritz/pqcchecker/internal/checks/openssh"
	"github.com/steffenfritz/pqcchecker/internal/checks/postfix"
	"github.com/steffenfritz/pqcchecker/internal/sysenv"
)

// version is set at release build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, deps{
		checkers:   []checks.Checker{openssh.New(sysenv.System()), postfix.New(sysenv.System()), opensmtpd.New(sysenv.System())},
		isTerminal: stdoutIsTerminal,
		getenv:     os.Getenv,
		goos:       runtime.GOOS,
	}))
}

func stdoutIsTerminal() bool {
	fi, err := os.Stdout.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}
