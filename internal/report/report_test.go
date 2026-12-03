package report

import (
	"testing"

	"github.com/steffenfritz/pqcchecker/internal/checks"
	"github.com/steffenfritz/pqcchecker/internal/rules"
)

func f(r rules.Rating, o checks.Outcome) checks.Finding { return checks.Finding{Rating: r, Outcome: o} }

func TestExitCode(t *testing.T) {
	ok, skip := checks.OK, checks.Skipped
	tests := []struct {
		name string
		fs   []checks.Finding
		want int
	}{
		{"empty", nil, ExitOK},
		{"green only", []checks.Finding{f(rules.Green, ok), f(rules.Info, ok)}, ExitOK},
		{"skipped does not count", []checks.Finding{f(rules.Green, ok), f(rules.Info, skip), f(rules.Info, checks.NotFound)}, ExitOK},
		{"yellow", []checks.Finding{f(rules.Green, ok), f(rules.Yellow, ok)}, ExitYellow},
		{"red beats yellow", []checks.Finding{f(rules.Yellow, ok), f(rules.Red, ok)}, ExitRed},
		{"error beats red", []checks.Finding{f(rules.Red, ok), f(rules.Info, checks.Error)}, ExitError},
	}
	for _, tt := range tests {
		if got := ExitCode(tt.fs); got != tt.want {
			t.Errorf("%s: got %d, want %d", tt.name, got, tt.want)
		}
	}
}

func TestCount(t *testing.T) {
	c := Count([]checks.Finding{
		f(rules.Green, checks.OK), f(rules.Yellow, checks.OK), f(rules.Yellow, checks.OK), f(rules.Red, checks.OK),
		f(rules.Info, checks.OK), f(rules.Info, checks.Skipped), f(rules.Info, checks.NotFound), f(rules.Info, checks.Error),
	})
	if c != (Counts{Green: 1, Yellow: 2, Red: 1, Info: 1, Skipped: 1, NotFound: 1, Failed: 1}) {
		t.Errorf("got %+v", c)
	}
}
