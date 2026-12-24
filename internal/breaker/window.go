// SPDX-License-Identifier: Apache-2.0

package breaker

import (
	"errors"
	"fmt"
	"time"

	agilityv1 "github.com/isochore/valence/proto/valence/agility/v1"
)

// Window holds the CohortSlice counts of one rollout generation over the
// breaker window. A missing slice is a gap: the sums cover only the slices that
// arrived. A slice of a newer generation restarts the window.
type Window struct {
	Generation uint64
	Length     time.Duration // breakerWindow
	slices     map[time.Time]slice
	Latest     time.Time // end of the newest slice
}

type slice struct {
	end            time.Time
	base, canaryCt Counts
	groups         Groups
}

// Groups counts handshakes of the canary cohort by the TLS groups. Offered and
// Negotiated come from the probe, the Proxy fields from proxy logs of canary filter chains.
type Groups struct{ Offered, Negotiated, ProxyCanary, ProxyHybrid uint64 }

// ErrStale marks a slice of a generation older than the window.
var ErrStale = errors.New("slice of an older generation")

// Add validates s and adds it. It returns ErrStale for an older generation, and
// another error for a slice that breaks the CohortFeed contract.
func (w *Window) Add(s *agilityv1.CohortSlice) error {
	start, end := s.GetWindowStart().AsTime(), s.GetWindowEnd().AsTime()
	if !end.After(start) {
		return fmt.Errorf("slice window end %s is not after start %s", end, start)
	}
	base, err := counts(s.GetBaseline())
	if err != nil {
		return fmt.Errorf("baseline: %w", err)
	}
	canary, err := counts(s.GetCanary())
	if err != nil {
		return fmt.Errorf("canary: %w", err)
	}
	switch g := s.GetRolloutGeneration(); {
	case g < w.Generation:
		return ErrStale
	case g > w.Generation || w.slices == nil:
		w.Reset(g)
	}
	w.slices[start] = slice{end: end, base: base, canaryCt: canary, groups: Groups{
		Offered: s.GetCanary().GetHybridOffered(), Negotiated: min(s.GetCanary().GetHybridNegotiated(), s.GetCanary().GetHybridOffered()),
		ProxyCanary: s.GetProxyCanaryChainHandshakes(), ProxyHybrid: s.GetProxyCanaryChainHybridHandshakes(),
	}}
	if end.After(w.Latest) {
		w.Latest = end
	}
	for k, v := range w.slices {
		if !v.end.After(w.Latest.Add(-w.Length)) {
			delete(w.slices, k)
		}
	}
	return nil
}

// Reset empties the window for generation g.
func (w *Window) Reset(g uint64) {
	w.Generation, w.slices, w.Latest = g, map[time.Time]slice{}, time.Time{}
}

// Sums returns the baseline and canary sums of the window.
func (w *Window) Sums() (base, canary Counts) {
	for _, s := range w.slices {
		base.Handshakes += s.base.Handshakes
		base.Failures += s.base.Failures
		canary.Handshakes += s.canaryCt.Handshakes
		canary.Failures += s.canaryCt.Failures
	}
	return base, canary
}

// Groups returns the group sums of the window.
func (w *Window) Groups() Groups {
	var g Groups
	for _, s := range w.slices {
		g.Offered += s.groups.Offered
		g.Negotiated += s.groups.Negotiated
		g.ProxyCanary += s.groups.ProxyCanary
		g.ProxyHybrid += s.groups.ProxyHybrid
	}
	return g
}

func counts(c *agilityv1.CohortCounts) (Counts, error) {
	if c.GetFailures() > c.GetHandshakes() {
		return Counts{}, fmt.Errorf("%d failures exceed %d handshakes", c.GetFailures(), c.GetHandshakes())
	}
	return Counts{Handshakes: c.GetHandshakes(), Failures: c.GetFailures()}, nil
}
