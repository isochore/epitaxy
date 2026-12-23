// SPDX-License-Identifier: Apache-2.0

// Package breaker is the cluster breaker. Evaluate also returns which bound
// decided the verdict.
package breaker

import (
	"math"
	"time"
)

const (
	z95OneSided = 1.6448536269514722
	// Below MinCanary, a trip needs these stricter values. TestFalseTripsBelowTheMinimumSample
	// measures the rate of false trips that they leave.
	zEarly           = 4
	minEarlyFailures = 5
)

type Counts struct{ Handshakes, Failures uint64 }

type Params struct {
	MinCanary, MinBaseline uint64        // at least 1 (CRD validation)
	MaxExcess, MaxAbsolute float64       // maxExcessAlertBps / 10000, maxAbsoluteFailureBps / 10000
	EWMAMaxAge             time.Duration // baselineEwmaMaxAge
}

type Verdict int

const (
	Hold Verdict = iota
	Trip
	NotEnoughData
)

// Reason values are the breaker.reason enum of the CRD.
const (
	ReasonClusterBound    = "ClusterBound"
	ReasonEwmaBound       = "EwmaBound"
	ReasonAbsoluteCeiling = "AbsoluteCeiling"
)

func wilson(k, n, z float64) (lo, hi float64) {
	p := k / n
	d := 1 + z*z/n
	c := (p + z*z/(2*n)) / d
	h := (z / d) * math.Sqrt(p*(1-p)/n+z*z/(4*n*n))
	return math.Max(c-h, 0), math.Min(c+h, 1)
}

// moverLower is the lower bound of p1 - p2. Callers guarantee n1, n2 > 0 and k <= n.
func moverLower(k1, n1, k2, n2, z float64) float64 {
	p1, p2 := k1/n1, k2/n2
	l1, _ := wilson(k1, n1, z)
	_, u2 := wilson(k2, n2, z)
	return (p1 - p2) - math.Sqrt((p1-l1)*(p1-l1)+(u2-p2)*(u2-p2))
}

// Breaker keeps the baseline EWMA of one policy. The EWMA survives generation
// changes, because it describes the baseline and not the canary.
type Breaker struct {
	P       Params
	ewma    float64
	ewmaAt  time.Time
	hasEWMA bool
}

// Evaluate runs once per closed slice on the window sums of the current generation.
// The reason names the bound that decided a Hold or Trip verdict. Below MinCanary the verdict is
// Trip or NotEnoughData: a pass needs the full sample, and strong evidence of failure does not.
func (b *Breaker) Evaluate(now time.Time, base, canary Counts) (Verdict, string) {
	if base.Handshakes >= b.P.MinBaseline {
		p := float64(base.Failures) / float64(base.Handshakes)
		if b.hasEWMA {
			p = 0.3*p + 0.7*b.ewma
		}
		b.ewma, b.ewmaAt, b.hasEWMA = p, now, true
	}
	if canary.Handshakes == 0 {
		return NotEnoughData, ""
	}
	if canary.Handshakes >= b.P.MinCanary {
		trip, reason := b.compare(now, base, canary, z95OneSided)
		return verdict(trip), reason
	}
	if canary.Failures < minEarlyFailures {
		return NotEnoughData, ""
	}
	trip, reason := b.compare(now, base, canary, zEarly)
	// Without a full baseline the absolute ceiling decides, and clients that always fail can be
	// above it. The few baseline handshakes show such clients too.
	if reason == ReasonAbsoluteCeiling && base.Handshakes > 0 {
		trip = trip && b.worse(base, canary, zEarly)
	}
	if !trip {
		return NotEnoughData, ""
	}
	return Trip, reason
}

func (b *Breaker) compare(now time.Time, base, canary Counts, z float64) (trip bool, reason string) {
	l1, _ := wilson(float64(canary.Failures), float64(canary.Handshakes), z)
	switch {
	case base.Handshakes >= b.P.MinBaseline:
		return b.worse(base, canary, z), ReasonClusterBound
	case b.hasEWMA && now.Sub(b.ewmaAt) <= b.P.EWMAMaxAge:
		return l1-b.ewma > b.P.MaxExcess, ReasonEwmaBound // the pinned baseline is a known constant, not a sample
	default:
		return l1 > b.P.MaxAbsolute, ReasonAbsoluteCeiling
	}
}

func (b *Breaker) worse(base, canary Counts, z float64) bool {
	return moverLower(float64(canary.Failures), float64(canary.Handshakes), float64(base.Failures), float64(base.Handshakes), z) > b.P.MaxExcess
}

func verdict(trip bool) Verdict {
	if trip {
		return Trip
	}
	return Hold
}
