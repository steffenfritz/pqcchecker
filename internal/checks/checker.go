// Package checks defines the contract between checkers and the rest of the
// tool, and runs registered checkers.
package checks

import (
	"context"
	"fmt"
	"slices"

	"github.com/steffenfritz/pqcchecker/internal/rules"
)

// Checker inspects one application or file type, e.g. "ssh".
type Checker interface {
	// Name is a unique short name, e.g. "ssh".
	Name() string
	// OS lists the operating systems the checker applies to:
	// any of "linux", "freebsd", "openbsd".
	OS() []string
	// Run reports findings. Expected problems such as missing files or
	// permission denied are findings, not panics.
	Run(ctx context.Context, db *rules.DB, p rules.Profile) []Finding
}

// Outcome says whether a finding rates an algorithm or explains why it could
// not.
type Outcome string

const (
	OK       Outcome = "ok"
	Skipped  Outcome = "skipped"   // e.g. permission denied
	NotFound Outcome = "not_found" // application or file not present
	Error    Outcome = "error"     // the checker failed
)

// Tristate is yes, no or unknown. The zero value is Unknown.
type Tristate int8

const (
	Unknown Tristate = iota
	Yes
	No
)

// Finding is one result of a checker. It has no field for raw file content,
// so secrets cannot end up in a report through it.
type Finding struct {
	Checker    string
	Path       string
	Line       int // 0 = unknown
	Component  rules.Component
	Algorithm  string // name as found in the config
	KeySize    int    // bits, 0 = not applicable or unknown
	Rating     rules.Rating
	Outcome    Outcome
	Reason     string
	Configured Tristate
	Supported  Tristate
	Effective  Tristate
	Hint       string
	Sources    []string
	Summary    bool // an overview of several findings; reports always show it
}

// Registry holds the checkers to run.
type Registry struct {
	checkers []Checker
}

// Register adds c. Names must be unique.
func (r *Registry) Register(c Checker) error {
	for _, have := range r.checkers {
		if have.Name() == c.Name() {
			return fmt.Errorf("checker %q is already registered", c.Name())
		}
	}
	r.checkers = append(r.checkers, c)
	return nil
}

// Run runs every checker that applies to goos (usually runtime.GOOS) in
// registration order. A panicking checker becomes an Error finding and does
// not stop the others.
func (r *Registry) Run(ctx context.Context, db *rules.DB, p rules.Profile, goos string) []Finding {
	var out []Finding
	for _, c := range r.checkers {
		if slices.Contains(c.OS(), goos) {
			out = append(out, runOne(ctx, c, db, p)...)
		}
	}
	return out
}

func runOne(ctx context.Context, c Checker, db *rules.DB, p rules.Profile) (fs []Finding) {
	defer func() {
		if v := recover(); v != nil {
			fs = append(fs, Finding{
				Checker: c.Name(),
				Rating:  rules.Info,
				Outcome: Error,
				Reason:  fmt.Sprintf("checker failed: %v", v),
			})
		}
	}()
	return c.Run(ctx, db, p)
}
