// Package report holds what all report formats share: summary counts and
// the exit code.
package report

import (
	"github.com/steffenfritz/pqcchecker/internal/checks"
	"github.com/steffenfritz/pqcchecker/internal/rules"
)

// Counts summarizes findings. Ratings are counted for outcome ok only;
// skipped, not-found and failed checks are counted separately.
type Counts struct {
	Green, Yellow, Red, Info  int
	Skipped, NotFound, Failed int
}

func Count(fs []checks.Finding) Counts {
	var c Counts
	for _, f := range fs {
		switch f.Outcome {
		case checks.Skipped:
			c.Skipped++
		case checks.NotFound:
			c.NotFound++
		case checks.Error:
			c.Failed++
		default:
			switch f.Rating {
			case rules.Green:
				c.Green++
			case rules.Yellow:
				c.Yellow++
			case rules.Red:
				c.Red++
			default:
				c.Info++
			}
		}
	}
	return c
}

// Exit codes.
const (
	ExitOK     = 0
	ExitYellow = 1
	ExitRed    = 2
	ExitError  = 3
)

// ExitCode is 3 if a checker failed, else 2 for any red, 1 for any yellow,
// else 0. Skipped and not-found checks do not change it: a run without root
// would otherwise always fail.
func ExitCode(fs []checks.Finding) int {
	c := Count(fs)
	switch {
	case c.Failed > 0:
		return ExitError
	case c.Red > 0:
		return ExitRed
	case c.Yellow > 0:
		return ExitYellow
	}
	return ExitOK
}
