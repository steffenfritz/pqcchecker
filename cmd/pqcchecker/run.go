package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/steffenfritz/pqcchecker/internal/checks"
	"github.com/steffenfritz/pqcchecker/internal/report"
	"github.com/steffenfritz/pqcchecker/internal/report/text"
	"github.com/steffenfritz/pqcchecker/internal/rules"
)

// deps is what run needs from the outside, so tests can replace it.
type deps struct {
	checkers   []checks.Checker
	isTerminal func() bool
	getenv     func(string) string
	goos       string
}

const usage = `Usage: pqcchecker [options]

Reports how ready the local cryptographic configuration is for
post-quantum cryptography.

Options:
  --profile nist|bsi|cnsa2   guidance the ratings follow (default nist)
  --only name[,name...]      run only these checkers (available: %s)
  --verbose                  also list green findings
  --no-color                 never color the output (also: NO_COLOR=1)
  --version                  print the tool and rules version

Exit codes:
  0  all findings green
  1  at least one yellow finding
  2  at least one red finding
  3  invalid options, unusable rule database, or a checker failed

Skipped checks (e.g. missing root rights) do not change the exit code.
`

// run is main without the process: it returns the exit code.
func run(args []string, stdout, stderr io.Writer, d deps) int {
	var names []string
	for _, c := range d.checkers {
		names = append(names, c.Name())
	}
	fl := flag.NewFlagSet("pqcchecker", flag.ContinueOnError)
	fl.SetOutput(stderr)
	fl.Usage = func() { fmt.Fprintf(stderr, usage, strings.Join(names, ", ")) }
	profile := fl.String("profile", string(rules.DefaultProfile), "")
	only := fl.String("only", "", "")
	verbose := fl.Bool("verbose", false, "")
	noColor := fl.Bool("no-color", false, "")
	showVersion := fl.Bool("version", false, "")
	if err := fl.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return report.ExitOK
		}
		return report.ExitError
	}
	if fl.NArg() > 0 {
		fmt.Fprintf(stderr, "pqcchecker: unexpected argument %q\n", fl.Arg(0))
		return report.ExitError
	}

	db, err := rules.Embedded()
	if err != nil {
		fmt.Fprintf(stderr, "pqcchecker: %v\n", err)
		return report.ExitError
	}
	if *showVersion {
		fmt.Fprintf(stdout, "pqcchecker %s\nrules %s\n", version, db.Meta.RulesVersion)
		return report.ExitOK
	}
	p, err := rules.ParseProfile(*profile)
	if err != nil {
		fmt.Fprintf(stderr, "pqcchecker: %v\n", err)
		return report.ExitError
	}

	selected := names
	if *only != "" {
		selected = strings.Split(*only, ",")
		for _, n := range selected {
			if !slices.Contains(names, n) {
				fmt.Fprintf(stderr, "pqcchecker: unknown checker %q (available: %s)\n", n, strings.Join(names, ", "))
				return report.ExitError
			}
		}
	}
	var reg checks.Registry
	var systems []string
	for _, c := range d.checkers {
		if slices.Contains(selected, c.Name()) {
			if err := reg.Register(c); err != nil {
				fmt.Fprintf(stderr, "pqcchecker: %v\n", err)
				return report.ExitError
			}
			systems = append(systems, c.OS()...)
		}
	}
	// An empty report would read as "all green".
	if !slices.Contains(systems, d.goos) {
		slices.Sort(systems)
		fmt.Fprintf(stderr, "pqcchecker: no selected checker supports %s (supported: %s)\n", d.goos, strings.Join(slices.Compact(systems), ", "))
		return report.ExitError
	}

	fs := reg.Run(context.Background(), db, p, d.goos)
	err = text.Write(stdout, text.Report{
		ToolVersion: version, RulesVersion: db.Meta.RulesVersion,
		Profile: p, OS: d.goos, Findings: fs,
	}, text.Options{
		Color:   !*noColor && d.getenv("NO_COLOR") == "" && d.isTerminal(),
		Verbose: *verbose,
		Wrap:    d.isTerminal(),
	})
	if err != nil {
		fmt.Fprintf(stderr, "pqcchecker: %v\n", err)
		return report.ExitError
	}
	return report.ExitCode(fs)
}
