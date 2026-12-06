// Package text writes the human-readable report.
package text

import (
	"fmt"
	"io"
	"slices"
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
	Wrap    bool // wrap long WHERE and ALGORITHM cells; only for a terminal, so grep sees whole lines
}

var colors = map[string]string{
	"GREEN": "\x1b[32m", "YELLOW": "\x1b[33m", "RED": "\x1b[31m",
	"INFO": "\x1b[2m", "SKIPPED": "\x1b[2m", "NOT FOUND": "\x1b[2m", "ERROR": "\x1b[31m",
}

const reset = "\x1b[0m"

// Write prints the report: header, one table per checker, summary.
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
		var listed []checks.Finding
		for _, f := range groups[name] {
			if f.Outcome == checks.OK && f.Rating == rules.Green && !f.Summary && !o.Verbose {
				continue
			}
			listed = append(listed, f)
		}
		writeTable(b, listed, o)
	}

	c := report.Count(r.Findings)
	fmt.Fprintf(b, "\nsummary: %d green, %d yellow, %d red, %d info, %d skipped, %d not found, %d failed\n",
		c.Green, c.Yellow, c.Red, c.Info, c.Skipped, c.NotFound, c.Failed)
	_, err := io.WriteString(w, b.String())
	return err
}

// rank orders the rating groups of a table.
var rank = map[string]int{"RED": 0, "YELLOW": 1, "GREEN": 2, "INFO": 3, "SKIPPED": 4, "NOT FOUND": 5, "ERROR": 6}

// writeTable prints one checker's findings as an ASCII table grouped by
// rating, followed by its hints as numbered footnotes.
func writeTable(b *strings.Builder, fs []checks.Finding, o Options) {
	if len(fs) == 0 {
		return
	}
	slices.SortStableFunc(fs, func(x, y checks.Finding) int { return rank[label(x)] - rank[label(y)] })

	rows := [][]string{{"RATING", "COMPONENT", "ALGORITHM", "WHERE", "HINT"}}
	notes := map[string]int{}
	var hints []string
	for _, f := range fs {
		ref := ""
		if f.Hint != "" {
			if _, ok := notes[f.Hint]; !ok {
				hints = append(hints, f.Hint)
				notes[f.Hint] = len(hints)
			}
			ref = fmt.Sprintf("[%d]", notes[f.Hint])
		}
		rows = append(rows, []string{label(f), string(f.Component), algorithm(f), where(f), ref})
	}

	// cells[i][j] holds the lines of cell j in row i.
	cells := make([][][]string, len(rows))
	for i, row := range rows {
		cells[i] = make([][]string, len(row))
		for j, cell := range row {
			switch {
			case o.Wrap && j == whereColumn:
				cells[i][j] = wrap(cell, whereWidth)
			case o.Wrap && j == algorithmColumn:
				cells[i][j] = splitAlgorithm(cell, algorithmWidth)
			default:
				cells[i][j] = []string{cell}
			}
		}
	}

	// shortcut: widths count bytes, so non-ASCII cells misalign; use utf8.RuneCountInString if such paths appear.
	widths := make([]int, len(rows[0]))
	for _, row := range cells {
		for j, lines := range row {
			for _, line := range lines {
				widths[j] = max(widths[j], len(line))
			}
		}
	}
	sep := "+"
	for _, n := range widths {
		sep += strings.Repeat("-", n+2) + "+"
	}
	sep += "\n"

	b.WriteString(sep)
	for i, row := range rows {
		if i > 1 && rows[i-1][0] != row[0] {
			b.WriteString(sep)
		}
		height := 1
		for _, lines := range cells[i] {
			height = max(height, len(lines))
		}
		for k := range height {
			b.WriteString("|")
			for j, lines := range cells[i] {
				cell := ""
				if k < len(lines) {
					cell = lines[k]
				}
				padded := fmt.Sprintf("%-*s", widths[j], cell)
				if c, ok := colors[cell]; ok && j == 0 && i > 0 && o.Color {
					padded = c + padded + reset
				}
				fmt.Fprintf(b, " %s |", padded)
			}
			b.WriteString("\n")
		}
		if i == 0 {
			b.WriteString(sep)
		}
	}
	b.WriteString(sep)
	for i, h := range hints {
		fmt.Fprintf(b, "[%d] %s\n", i+1, h)
	}
}

// Wrap points that keep tables narrower than a terminal. WHERE wraps at
// spaces; ALGORITHM only before "@", so names stay recognisable.
const (
	algorithmColumn = 2
	algorithmWidth  = 32
	whereColumn     = 3
	whereWidth      = 60
)

// splitAlgorithm breaks an algorithm cell longer than n before its last
// "@": "sk-ecdsa-sha2-nistp256-cert-v01" and "@openssh.com".
func splitAlgorithm(s string, n int) []string {
	if i := strings.LastIndex(s, "@"); len(s) > n && i > 0 {
		return []string{s[:i], s[i:]}
	}
	return []string{s}
}

// wrap splits s into lines of at most n bytes, breaking at spaces. A word
// longer than n, such as a long path, is cut.
func wrap(s string, n int) []string {
	var lines []string
	line := ""
	for _, w := range strings.Fields(s) {
		for len(w) > n {
			if line != "" {
				lines, line = append(lines, line), ""
			}
			lines, w = append(lines, w[:n]), w[n:]
		}
		switch {
		case line == "":
			line = w
		case len(line)+1+len(w) <= n:
			line += " " + w
		default:
			lines, line = append(lines, line), w
		}
	}
	if line != "" || len(lines) == 0 {
		lines = append(lines, line)
	}
	return lines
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
	if f.Rating == "" {
		return "INFO" // as report.Count counts it
	}
	return strings.ToUpper(string(f.Rating))
}

// algorithm is the algorithm name with the key size, if known.
func algorithm(f checks.Finding) string {
	if f.KeySize > 0 {
		return fmt.Sprintf("%s %d bit", f.Algorithm, f.KeySize)
	}
	return f.Algorithm
}

// where joins path, line and reason.
func where(f checks.Finding) string {
	loc := f.Path
	if f.Line > 0 {
		loc += fmt.Sprintf(":%d", f.Line)
	}
	return strings.TrimSpace(loc + " " + f.Reason)
}
