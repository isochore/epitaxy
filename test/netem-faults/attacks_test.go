//go:build faults

// SPDX-License-Identifier: Apache-2.0

// Package faults attacks the pair that decides a rollback: the per-prefix quota of the probe and
// the cluster breaker of the operator. The traffic generator (traffic.rs) runs the real probe and
// engine code and this test runs the real breaker, with the defaults of the CRD.
package faults

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protodelim"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"sigs.k8s.io/yaml"

	"github.com/isochore/epitaxy/internal/breaker"
	agilityv1 "github.com/isochore/epitaxy/proto/epitaxy/agility/v1"
)

type source struct {
	Net              uint16  `json:"net"`
	IPv6             bool    `json:"ipv6"`
	Prefixes         int     `json:"prefixes"`
	Rate             float64 `json:"rate"`
	Cohort           string  `json:"cohort"`
	CanaryFailures   float64 `json:"canary_failures"`
	BaselineFailures float64 `json:"baseline_failures"`
	From             int     `json:"from"`
}

type scenario struct {
	Seed         uint64   `json:"seed"`
	WeightBps    int      `json:"weight_bps"`
	Seconds      int      `json:"seconds"`
	Nodes        int      `json:"nodes"`
	HandshakeCap int      `json:"handshake_cap"`
	AlertCap     int      `json:"alert_cap"`
	Sources      []source `json:"sources"`
}

// defaults are the rolloutStrategy defaults of the CRD.
type defaults struct {
	params                 breaker.Params
	window                 time.Duration
	handshakeCap, alertCap int
}

func crdDefaults(t *testing.T) defaults {
	t.Helper()
	raw, err := os.ReadFile("../../config/crd/epitaxy.isochore.github.io_cryptomigrationpolicies.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var crd apiextensionsv1.CustomResourceDefinition
	if err := yaml.Unmarshal(raw, &crd); err != nil {
		t.Fatal(err)
	}
	props := crd.Spec.Versions[0].Schema.OpenAPIV3Schema.Properties["spec"].Properties["rolloutStrategy"].Properties
	number := func(name string) int {
		n, err := strconv.Atoi(string(props[name].Default.Raw))
		if err != nil {
			t.Fatalf("default of %s: %v", name, err)
		}
		return n
	}
	duration := func(name string) time.Duration {
		var s string
		if err := json.Unmarshal(props[name].Default.Raw, &s); err != nil {
			t.Fatalf("default of %s: %v", name, err)
		}
		d, err := time.ParseDuration(s)
		if err != nil {
			t.Fatalf("default of %s: %v", name, err)
		}
		return d
	}
	return defaults{
		params: breaker.Params{
			MinCanary:   uint64(number("minCanarySampleHandshakes")),
			MinBaseline: uint64(number("minBaselineSampleHandshakes")),
			MaxExcess:   float64(number("maxExcessAlertBps")) / 10000,
			MaxAbsolute: float64(number("maxAbsoluteFailureBps")) / 10000,
			EWMAMaxAge:  duration("baselineEwmaMaxAge"),
		},
		window:       duration("breakerWindow"),
		handshakeCap: number("callerPrefixHandshakeCap"),
		alertCap:     number("callerPrefixAlertCap"),
	}
}

// run feeds the slices of a scenario to a breaker and returns the second of the first trip, or -1.
func (d defaults) run(t *testing.T, s scenario) int {
	t.Helper()
	return d.feed(t, &breaker.Breaker{P: d.params}, time.Unix(0, 0), s)
}

// feed runs one rollout generation, which starts at start, on a breaker that can have a history.
func (d defaults) feed(t *testing.T, b *breaker.Breaker, start time.Time, s scenario) int {
	t.Helper()
	s.HandshakeCap, s.AlertCap = d.handshakeCap, d.alertCap
	if s.Nodes == 0 {
		s.Nodes = 1
	}
	arg, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), os.Getenv("EPITAXY_ATTACK_TRAFFIC"), string(arg))
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("EPITAXY_ATTACK_TRAFFIC: %v: %s", err, stderr.String())
	}
	w := breaker.Window{Length: d.window}
	r := bufio.NewReader(bytes.NewReader(out))
	n := 0
	for ; ; n++ {
		var slice agilityv1.CohortSlice
		if err := protodelim.UnmarshalFrom(r, &slice); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		if err := w.Add(&slice); err != nil {
			t.Fatal(err)
		}
		base, canary := w.Sums()
		if v, _ := b.Evaluate(start.Add(time.Duration(n)*time.Second), base, canary); v == breaker.Trip {
			return n
		}
	}
	if n == 0 {
		t.Fatal("no slice")
	}
	return -1
}

// callers are the ordinary clients: 2,000 IPv4 prefixes with a failure rate of 0.1 percent.
func callers(rate, canaryFailures float64) source {
	return source{Net: 0x0a00, Prefixes: 2000, Rate: rate, CanaryFailures: 0.001 + canaryFailures, BaselineFailures: 0.001}
}

// smallest returns the smallest n in [1, limit] for which ok holds, or 0. It checks the expected
// value first and searches only when that is wrong.
func smallest(want, limit int, ok func(n int) bool) int {
	switch {
	case want == 0 && !ok(limit), want == 1 && ok(1), want > 1 && ok(want) && !ok(want-1):
		return want
	}
	lo, hi := 0, 1
	for !ok(hi) {
		if hi >= limit {
			return 0
		}
		lo, hi = hi, min(2*hi, limit)
	}
	for hi-lo > 1 {
		if mid := (lo + hi) / 2; ok(mid) {
			hi = mid
		} else {
			lo = mid
		}
	}
	return hi
}

// attack is a source that sends each prefix's quota of failures or of good handshakes to one cohort.
func attack(prefixes int, perPrefix float64, cohort string, failures float64) source {
	return source{
		Net: 0x6000, Prefixes: prefixes, Rate: float64(prefixes) * perPrefix, Cohort: cohort,
		CanaryFailures: failures, BaselineFailures: failures,
	}
}

// TestAttackerBudget measures the smallest number of source prefixes that forces a wrong decision.
// The attacker sends to one node, and its handshakes come first in every second.
func TestAttackerBudget(t *testing.T) {
	d := crdDefaults(t)
	alerts, handshakes := float64(d.alertCap), float64(d.handshakeCap)
	const regression = 0.05
	tests := []struct {
		name       string
		attack     func(prefixes int) source
		regression float64 // failure rate that the canary adds
		trip       bool    // the decision that the attacker wants
		limit      int
		// Smallest number of prefixes at 100, 1,000 and 10,000 ordinary handshakes/s, by step
		// weight. 0: more than limit.
		want map[int][3]int
	}{
		{
			name: "rollback by canary failures from IPv4", trip: true, limit: 512,
			attack: func(n int) source { return attack(n, alerts, "canary", 1) },
			want:   map[int][3]int{500: {1, 1, 1}, 5000: {1, 1, 4}, 9800: {1, 1, 6}},
		},
		{
			name: "rollback by canary failures from IPv6", trip: true, limit: 512,
			attack: func(n int) source {
				s := attack(n, alerts, "canary", 1)
				s.Net, s.IPv6 = 0x2001, true
				return s
			},
			want: map[int][3]int{500: {1, 1, 1}, 5000: {1, 1, 4}, 9800: {1, 1, 6}},
		},
		{
			name: "mask by good canary handshakes", regression: regression, limit: 512,
			attack: func(n int) source { return attack(n, handshakes, "canary", 0) },
			want:   map[int][3]int{500: {2, 14, 120}, 5000: {13, 129, 0}, 9800: {13, 229, 0}},
		},
		{
			name: "mask by baseline failures", regression: regression, limit: 512,
			attack: func(n int) source { return attack(n, alerts, "baseline", 1) },
			want:   map[int][3]int{500: {1, 10, 92}, 5000: {1, 5, 50}, 9800: {1, 4, 2}},
		},
		{
			// More prefixes than the table holds, so ordinary callers share the overflow bucket.
			name: "mask by a full prefix table", regression: regression, limit: 8192,
			attack: func(n int) source { return attack(n, 1, "canary", 0) },
			want:   map[int][3]int{500: {65, 665, 3857}, 5000: {630, 3841, 4000}, 9800: {609, 3829, 4033}},
		},
	}
	for _, tt := range tests {
		for _, weight := range []int{500, 5000, 9800} {
			for i, rate := range []float64{100, 1000, 10000} {
				t.Run(fmt.Sprintf("%s/%d%%/%.0f per second", tt.name, weight/100, rate), func(t *testing.T) {
					t.Parallel()
					// Large samples vary less.
					seconds, samples := 600, uint64(3)
					if rate == 10000 {
						seconds, samples = 330, 1
					}
					got := smallest(tt.want[weight][i], tt.limit, func(n int) bool {
						for seed := range samples {
							s := scenario{Seed: seed + 1, WeightBps: weight, Seconds: seconds, Sources: []source{tt.attack(n), callers(rate, tt.regression)}}
							if tripped := d.run(t, s) >= 0; tripped != tt.trip {
								return false
							}
						}
						return true
					})
					if want := tt.want[weight][i]; got != want {
						t.Errorf("%d prefixes, want %d", got, want)
					}
				})
			}
		}
	}
}

// TestScannerNoise measures what scanners do at the 98 percent step. Scanners fail their
// handshakes from addresses that the attacker does not choose, so both cohorts get their share.
func TestScannerNoise(t *testing.T) {
	d := crdDefaults(t)
	scanners := func(perMinute int) source {
		return source{Net: 0x7000, Prefixes: 300, Rate: float64(perMinute) / 60, CanaryFailures: 1, BaselineFailures: 1}
	}
	tests := []struct {
		rate   float64
		before bool // the scanners were there at the step before
		// Smallest number of failed handshakes per minute that causes a rollback. 0: more than 6,000.
		want int
	}{
		{rate: 20, before: true, want: 122},
		{rate: 20, before: false, want: 4},
		{rate: 1000, before: true, want: 0},
		// The first seconds of the step have too few baseline handshakes for a comparison of the
		// cohorts, so the average of the earlier step decides.
		{rate: 1000, before: false, want: 225},
	}
	for _, tt := range tests {
		t.Run(fmt.Sprintf("%.0f per second/before %t", tt.rate, tt.before), func(t *testing.T) {
			t.Parallel()
			got := smallest(tt.want, 6000, func(n int) bool {
				trips := 0
				for seed := range uint64(5) {
					b := &breaker.Breaker{P: d.params}
					start := time.Unix(0, 0)
					first := []source{callers(tt.rate, 0)}
					if tt.before {
						first = append(first, scanners(n))
					}
					if d.feed(t, b, start, scenario{Seed: seed + 1, WeightBps: 5000, Seconds: 330, Sources: first}) >= 0 ||
						d.feed(t, b, start.Add(330*time.Second), scenario{Seed: seed + 100, WeightBps: 9800, Seconds: 600, Sources: []source{callers(tt.rate, 0), scanners(n)}}) >= 0 {
						trips++
					}
				}
				return trips >= 3
			})
			if got != tt.want {
				t.Errorf("%d failures per minute, want %d", got, tt.want)
			}
		})
	}
}

// TestFalseTrips counts rollbacks of a healthy canary over soaks of 30 minutes. The 95 percent of
// the bound hold for one evaluation, and a soak evaluates every second.
func TestFalseTrips(t *testing.T) {
	d := crdDefaults(t)
	const soaks = 40
	for _, tt := range []struct {
		rate, failures float64
		want           int
	}{
		{rate: 100, failures: 0.001, want: 0},
		{rate: 1000, failures: 0.001, want: 0},
		{rate: 100, failures: 0.02, want: 3},
		{rate: 1000, failures: 0.02, want: 3},
	} {
		t.Run(fmt.Sprintf("%.0f per second/%.1f%% failures", tt.rate, 100*tt.failures), func(t *testing.T) {
			t.Parallel()
			c := callers(tt.rate, 0)
			c.CanaryFailures, c.BaselineFailures = tt.failures, tt.failures
			got := 0
			for seed := range uint64(soaks) {
				if d.run(t, scenario{Seed: seed + 1, WeightBps: 2500, Seconds: 1800, Sources: []source{c}}) >= 0 {
					got++
				}
			}
			if got != tt.want {
				t.Errorf("%d of %d soaks tripped, want %d", got, soaks, tt.want)
			}
		})
	}
}
