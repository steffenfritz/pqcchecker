package checks

import (
	"context"
	"slices"
	"testing"

	"github.com/steffenfritz/pqcchecker/internal/rules"
)

type fake struct {
	name string
	os   []string
	run  func() []Finding
}

func (f fake) Name() string { return f.name }
func (f fake) OS() []string { return f.os }
func (f fake) Run(context.Context, *rules.DB, rules.Profile) []Finding {
	return f.run()
}

var _ Checker = fake{}

func found(name string) func() []Finding {
	return func() []Finding { return []Finding{{Checker: name, Outcome: OK}} }
}

func TestRegisterDuplicate(t *testing.T) {
	var r Registry
	if err := r.Register(fake{name: "ssh"}); err != nil {
		t.Fatal(err)
	}
	if err := r.Register(fake{name: "ssh"}); err == nil {
		t.Error("want error for duplicate name")
	}
}

func TestRun(t *testing.T) {
	tests := []struct {
		name     string
		checkers []fake
		goos     string
		want     []string // "checker:outcome" per finding, in order
	}{
		{
			name: "filters by OS",
			checkers: []fake{
				{name: "linux-only", os: []string{"linux"}, run: found("linux-only")},
				{name: "bsd", os: []string{"freebsd", "openbsd"}, run: found("bsd")},
			},
			goos: "openbsd",
			want: []string{"bsd:ok"},
		},
		{
			name: "panicking checker does not stop others",
			checkers: []fake{
				{name: "boom", os: []string{"linux"}, run: func() []Finding { panic("bad config") }},
				{name: "good", os: []string{"linux"}, run: found("good")},
			},
			goos: "linux",
			want: []string{"boom:error", "good:ok"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var r Registry
			for _, c := range tt.checkers {
				if err := r.Register(c); err != nil {
					t.Fatal(err)
				}
			}
			var got []string
			for _, f := range r.Run(context.Background(), nil, rules.NIST, tt.goos) {
				got = append(got, f.Checker+":"+string(f.Outcome))
				if f.Outcome == Error && (f.Rating != rules.Info || f.Reason == "") {
					t.Errorf("error finding needs rating info and a reason, got %+v", f)
				}
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}
