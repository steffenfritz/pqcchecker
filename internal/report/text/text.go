// Package text writes the human-readable report.
package text

import (
	"fmt"
	"io"
	"strings"

	"github.com/steffenfritz/pqcchecker/internal/checks"
	"github.com/steffenfritz/pqcchecker/internal/report"
	"github.com/steffenfritz/pqcchecker/internal/rules"
)

// Report is the data of one run.
type Report struct {
	ToolVersion  string
	RulesVersion string
	Profile      rules.Profile
	OS           string
	Findings     []checks.Finding
}

type Options struct {
	Color   bool // ANSI colors for ratings
	Verbose bool // also list green findings
}

var colors = map[string]string{
	"GREEN": "\x1b[32m", "YELLOW": "\x1b[33m", "RED": "\x1b[31m",
	"INFO": "\x1b[2m", "SKIPPED": "\x1b[2m", "NOT FOUND": "\x1b[2m", "ERROR": "\x1b[31m",
}

const reset = "\x1b[0m"

// Write prints the report: header, findings grouped by checker, summary.
func Write(w io.Writer, r Report, o Options) error {
	b := &strings.Builder{}
	fmt.Fprintf(b, "pqcchecker %s, rules %s, profile %s, %s\n", r.ToolVersion, r.RulesVersion, r.Profile, r.OS)
	if strings.HasSuffix(r.RulesVersion, "-seed") {
		b.WriteString("WARNING: the rule database is an unverified seed; ratings may be wrong.\n")
	}

	var order []string
	groups := map[string][]checks.Finding{}
	for _, f := range r.Findings {
		if _, ok := groups[f.Checker]; !ok {
			order = append(order, f.Checker)
		}
		groups[f.Checker] = append(groups[f.Checker], f)
	}
	for _, name := range order {
		fmt.Fprintf(b, "\n%s\n", name)
		lastHint := ""
		for _, f := range groups[name] {
			if f.Outcome == checks.OK && f.Rating == rules.Green && !f.Summary && !o.Verbose {
				continue
			}
			label := label(f)
			padded := fmt.Sprintf("%-9s", label)
			if c, ok := colors[label]; ok && o.Color {
				padded = c + padded + reset
			}
			fmt.Fprintf(b, "  %s %-9s %s\n", padded, f.Component, describe(f))
			// A run of findings with the same hint shows it once.
			if f.Hint != "" && f.Hint != lastHint {
				fmt.Fprintf(b, "  %9s %9s hint: %s\n", "", "", f.Hint)
			}
			lastHint = f.Hint
		}
	}

	c := report.Count(r.Findings)
	fmt.Fprintf(b, "\nsummary: %d green, %d yellow, %d red, %d info, %d skipped, %d not found, %d failed\n",
		c.Green, c.Yellow, c.Red, c.Info, c.Skipped, c.NotFound, c.Failed)
	_, err := io.WriteString(w, b.String())
	return err
}

func label(f checks.Finding) string {
	switch f.Outcome {
	case checks.Skipped:
		return "SKIPPED"
	case checks.NotFound:
		return "NOT FOUND"
	case checks.Error:
		return "ERROR"
	}
	return strings.ToUpper(string(f.Rating))
}

// describe joins algorithm, key size, location and reason.
func describe(f checks.Finding) string {
	var parts []string
	if f.Algorithm != "" {
		parts = append(parts, f.Algorithm)
	}
	if f.KeySize > 0 {
		parts = append(parts, fmt.Sprintf("%d bit", f.KeySize))
	}
	if f.Path != "" {
		loc := f.Path
		if f.Line > 0 {
			loc += fmt.Sprintf(":%d", f.Line)
		}
		parts = append(parts, loc)
	}
	if f.Reason != "" {
		parts = append(parts, f.Reason)
	}
	return strings.Join(parts, "  ")
}
