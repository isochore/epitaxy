// SPDX-License-Identifier: Apache-2.0

package breaker

import (
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	agilityv1 "github.com/isochore/valence/proto/valence/agility/v1"
)

// Newcombe (1998), method 10, example (a): 56/70 against 48/80 at 95 percent two-sided.
func TestMoverNewcombeReference(t *testing.T) {
	got := moverLower(56, 70, 48, 80, 1.959964)
	if math.Abs(got-0.0524) > 0.00005 {
		t.Fatalf("moverLower = %.5f, want 0.0524", got)
	}
}

var defaults = Params{MinCanary: 500, MinBaseline: 500, MaxExcess: 30.0 / 10000, MaxAbsolute: 500.0 / 10000, EWMAMaxAge: 30 * time.Minute}

func TestEvaluate(t *testing.T) {
	t0 := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	type step struct {
		at           time.Duration
		base, canary Counts
		want         Verdict
		reason       string
	}
	tests := []struct {
		name  string
		steps []step
	}{
		{
			name: "canary below the minimum sample",
			steps: []step{
				{base: Counts{10000, 10}, canary: Counts{499, 0}, want: NotEnoughData},
				{base: Counts{10000, 10}, canary: Counts{4, 4}, want: NotEnoughData},
				{base: Counts{10000, 10}, canary: Counts{400, 5}, want: NotEnoughData},
				{base: Counts{10000, 10}, canary: Counts{5, 5}, want: Trip, reason: ReasonClusterBound},
				{at: time.Minute, base: Counts{20, 0}, canary: Counts{5, 5}, want: Trip, reason: ReasonEwmaBound},
			},
		},
		{
			name: "both cohorts below the minimum sample",
			steps: []step{
				{base: Counts{}, canary: Counts{5, 5}, want: Trip, reason: ReasonAbsoluteCeiling},
				{base: Counts{100, 1}, canary: Counts{5, 5}, want: Trip, reason: ReasonAbsoluteCeiling},
				{base: Counts{100, 90}, canary: Counts{100, 90}, want: NotEnoughData},
			},
		},
		{
			name:  "equal failure rates hold",
			steps: []step{{base: Counts{20000, 20}, canary: Counts{20000, 24}, want: Hold, reason: ReasonClusterBound}},
		},
		{
			// T-06 botnet case: failures from many prefixes that pass the quota force a trip, which fails safe.
			name:  "alert flood within the per-prefix caps trips",
			steps: []step{{base: Counts{20000, 20}, canary: Counts{21500, 1520}, want: Trip, reason: ReasonClusterBound}},
		},
		{
			// One prefix adds 15000 capped successes to dilute a 5 percent regression.
			name:  "masking flood capped by the per-prefix handshake cap still trips",
			steps: []step{{base: Counts{10000, 10}, canary: Counts{25000, 500}, want: Trip, reason: ReasonClusterBound}},
		},
		{
			// Without the cap the same regression hides behind one million handshakes.
			name:  "masking flood without the cap hides the regression",
			steps: []step{{base: Counts{10000, 10}, canary: Counts{1010000, 500}, want: Hold, reason: ReasonClusterBound}},
		},
		{
			// At the 98 percent step the baseline is small. Scanner failures in that small
			// sample do not move the EWMA, and the canary is compared with the pinned EWMA.
			name: "scanner noise at the 98 percent step",
			steps: []step{
				{base: Counts{20000, 20}, canary: Counts{20000, 20}, want: Hold, reason: ReasonClusterBound},
				{at: time.Minute, base: Counts{200, 150}, canary: Counts{10000, 10}, want: Hold, reason: ReasonEwmaBound},
				{at: 2 * time.Minute, base: Counts{200, 150}, canary: Counts{10000, 300}, want: Trip, reason: ReasonEwmaBound},
			},
		},
		{
			name: "EWMA expiry in an enforced stage falls back to the absolute ceiling",
			steps: []step{
				{base: Counts{20000, 20}, canary: Counts{0, 0}, want: NotEnoughData},
				{at: 30 * time.Minute, base: Counts{}, canary: Counts{10000, 300}, want: Trip, reason: ReasonEwmaBound},
				{at: 30*time.Minute + time.Second, base: Counts{}, canary: Counts{10000, 300}, want: Hold, reason: ReasonAbsoluteCeiling},
				{at: 31 * time.Minute, base: Counts{}, canary: Counts{10000, 600}, want: Trip, reason: ReasonAbsoluteCeiling},
			},
		},
		{
			name:  "no EWMA and no baseline uses the absolute ceiling",
			steps: []step{{base: Counts{}, canary: Counts{10000, 300}, want: Hold, reason: ReasonAbsoluteCeiling}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := Breaker{P: defaults}
			for i, s := range tt.steps {
				got, reason := b.Evaluate(t0.Add(s.at), s.base, s.canary)
				if got != s.want || (s.reason != "" && reason != s.reason) {
					t.Fatalf("step %d: Evaluate = %v %q, want %v %q", i, got, reason, s.want, s.reason)
				}
			}
		})
	}
}

// TestFalseTripsBelowTheMinimumSample counts how many healthy canaries trip in 30 minutes before
// they have the minimum sample. The breaker looks at the window each second, so the error
// probability of one look says little about a step.
func TestFalseTripsBelowTheMinimumSample(t *testing.T) {
	const runs, seconds, window = 500, 1800, 300
	for _, traffic := range []struct{ rate, weight float64 }{{0.2, 0.05}, {0.2, 0.5}, {1, 0.05}, {1, 0.5}, {1, 0.98}, {10, 0.05}, {10, 0.25}, {100, 0.05}} {
		for _, failures := range []float64{0, 0.01, 0.05, 0.2} {
			if traffic.weight == 0.98 && failures > defaults.MaxAbsolute {
				continue // the step starts without a baseline, and the absolute ceiling trips by design
			}
			t.Run(fmt.Sprintf("%g per second/%g%%/%g%% failures", traffic.rate, 100*traffic.weight, 100*failures), func(t *testing.T) {
				t.Parallel()
				r := rand.New(rand.NewPCG(1, 2))
				trips := 0
				for range runs {
					b := Breaker{P: defaults}
					var slices [window][2]Counts
					var sum [2]Counts
					next := r.ExpFloat64() / traffic.rate
					for second := range seconds {
						s := &slices[second%window]
						for i := range s {
							sum[i].Handshakes -= s[i].Handshakes
							sum[i].Failures -= s[i].Failures
						}
						*s = [2]Counts{}
						for ; next < float64(second+1); next += r.ExpFloat64() / traffic.rate {
							c := &s[0]
							if r.Float64() < traffic.weight {
								c = &s[1]
							}
							c.Handshakes++
							if r.Float64() < failures {
								c.Failures++
							}
						}
						for i := range s {
							sum[i].Handshakes += s[i].Handshakes
							sum[i].Failures += s[i].Failures
						}
						if v, _ := b.Evaluate(time.Unix(int64(second), 0), sum[0], sum[1]); v == Trip {
							if sum[1].Handshakes < defaults.MinCanary {
								trips++
							}
							break
						}
					}
				}
				t.Logf("%d of %d", trips, runs)
				if trips > runs/50 {
					t.Errorf("%d of %d healthy canaries tripped, want at most 2 percent", trips, runs)
				}
			})
		}
	}
}

func cohortSlice(gen uint64, start time.Time, base, canary Counts) *agilityv1.CohortSlice {
	return &agilityv1.CohortSlice{
		RolloutGeneration: gen,
		WindowStart:       timestamppb.New(start),
		WindowEnd:         timestamppb.New(start.Add(time.Second)),
		Baseline:          &agilityv1.CohortCounts{Handshakes: base.Handshakes, Failures: base.Failures},
		Canary:            &agilityv1.CohortCounts{Handshakes: canary.Handshakes, Failures: canary.Failures},
	}
}

func TestWindow(t *testing.T) {
	t0 := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	w := Window{Length: 3 * time.Second}
	add := func(s *agilityv1.CohortSlice) {
		t.Helper()
		if err := w.Add(s); err != nil {
			t.Fatal(err)
		}
	}
	add(cohortSlice(7, t0, Counts{10, 1}, Counts{5, 0}))
	add(cohortSlice(7, t0.Add(time.Second), Counts{10, 1}, Counts{5, 1}))
	add(cohortSlice(7, t0.Add(time.Second), Counts{10, 2}, Counts{5, 1})) // a resent window replaces the first copy
	if b, c := w.Sums(); b != (Counts{20, 3}) || c != (Counts{10, 1}) {
		t.Fatalf("Sums = %v %v", b, c)
	}
	add(cohortSlice(7, t0.Add(3*time.Second), Counts{1, 0}, Counts{1, 0})) // the slice at t0 leaves the window
	if b, _ := w.Sums(); b != (Counts{11, 2}) {
		t.Fatalf("after slide Sums = %v", b)
	}
	if err := w.Add(cohortSlice(6, t0.Add(4*time.Second), Counts{1, 0}, Counts{1, 0})); !errors.Is(err, ErrStale) {
		t.Fatalf("older generation: err %v", err)
	}
	add(cohortSlice(8, t0.Add(4*time.Second), Counts{2, 0}, Counts{2, 0}))
	if b, c := w.Sums(); w.Generation != 8 || b != (Counts{2, 0}) || c != (Counts{2, 0}) {
		t.Fatalf("new generation: gen %d Sums %v %v", w.Generation, b, c)
	}
	if err := w.Add(cohortSlice(8, t0.Add(5*time.Second), Counts{2, 3}, Counts{})); err == nil {
		t.Fatal("failures above handshakes were accepted")
	}
	bad := cohortSlice(8, t0, Counts{}, Counts{})
	bad.WindowEnd = bad.WindowStart
	if err := w.Add(bad); err == nil {
		t.Fatal("empty window was accepted")
	}
}
