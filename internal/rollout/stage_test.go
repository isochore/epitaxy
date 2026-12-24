// SPDX-License-Identifier: Apache-2.0

package rollout

import (
	"cmp"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	v1alpha1 "github.com/isochore/epitaxy/api/v1alpha1"
	"github.com/isochore/epitaxy/internal/breaker"
	agilityv1 "github.com/isochore/epitaxy/proto/epitaxy/agility/v1"
)

func TestCanaryReplicas(t *testing.T) {
	tests := []struct{ total, pct, want int32 }{
		{10, 5, 1},
		{10, 25, 3},
		{10, 50, 5},
		{10, 98, 10},
		{3, 5, 1},
		{3, 50, 2},
		{3, 98, 3},
		{1, 5, 1},
		{100, 98, 98},
		{7, 0, 0},
		{0, 50, 0},
	}
	for _, tt := range tests {
		if got := CanaryReplicas(tt.total, tt.pct); got != tt.want {
			t.Errorf("CanaryReplicas(%d, %d) = %d, want %d", tt.total, tt.pct, got, tt.want)
		}
	}
}

func policy(strategy string) *v1alpha1.CryptoMigrationPolicy {
	return &v1alpha1.CryptoMigrationPolicy{Spec: v1alpha1.CryptoMigrationPolicySpec{
		TargetProfile:      v1alpha1.TargetCryptoProfileSpec{CertificateStrategy: strategy, PreferredTlsGroups: []string{"X25519MLKEM768", "SecP256r1MLKEM768", "MLKEM1024"}},
		CredentialBindings: v1alpha1.CredentialBindingsSpec{DeliveryMode: EnvoySds},
		RolloutStrategy: v1alpha1.CanaryRolloutSpec{
			ExecutionMode: Downstream, CanaryStepsPercent: []int32{5, 25, 50, 98},
			StepSoakDuration: metav1.Duration{Duration: time.Minute}, MinBaselineSampleHandshakes: 500,
			MaxAbsoluteFailureBps: 500, BreakerWindow: metav1.Duration{Duration: 5 * time.Minute},
		},
		DowngradeProtection: v1alpha1.DowngradeProtectionSpec{Mode: "ProxyReject"},
	}}
}

func TestPlanFor(t *testing.T) {
	now := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	hybridAndClassical := []string{"X25519MLKEM768", "MLKEM1024", "X25519", "P-256"}
	pqOnly := []string{"X25519MLKEM768", "MLKEM1024"}
	tests := []struct {
		name         string
		stage        string
		step         int32
		breaker      string
		rolledBackIn string
		sunset       bool
		weight       int32
		slot         agilityv1.CredentialSlot
		canary, base []string
		proxyReject  bool
		stek         bool
		ackTrip      uint64
		trippedGen   int64
	}{
		{name: "Observe", stage: Observe, breaker: Closed, weight: 0},
		{name: "HybridCanary step 2", stage: HybridCanary, step: 2, breaker: Closed, weight: 2500, canary: hybridAndClassical},
		{name: "HybridCanary tripped", stage: HybridCanary, step: 2, breaker: Tripped, weight: 0, canary: hybridAndClassical, trippedGen: 7},
		{name: "HybridCanary resumed", stage: HybridCanary, step: 1, breaker: Closed, weight: 500, canary: hybridAndClassical, trippedGen: 7, ackTrip: 8},
		{name: "HybridEnforced", stage: HybridEnforced, breaker: Closed, weight: 10000, canary: pqOnly, proxyReject: true, stek: true},
		{name: "PurePQCCanary", stage: PurePQCCanary, step: 4, breaker: Closed, weight: 9800, slot: agilityv1.CredentialSlot_CREDENTIAL_SLOT_PQC, canary: hybridAndClassical, base: hybridAndClassical, stek: true},
		{name: "PurePQCEnforced", stage: PurePQCEnforced, breaker: Closed, weight: 10000, slot: agilityv1.CredentialSlot_CREDENTIAL_SLOT_PQC, canary: pqOnly, proxyReject: true, stek: true},
		{name: "rolled back from HybridEnforced", stage: RolledBack, rolledBackIn: HybridEnforced, breaker: HoldForReview, weight: 0},
		{name: "rolled back from PurePQCEnforced", stage: RolledBack, rolledBackIn: PurePQCEnforced, breaker: HoldForReview, weight: 10000, canary: pqOnly, proxyReject: true, stek: true},
		{name: "past the classical sunset", stage: HybridCanary, step: 1, breaker: Closed, sunset: true, weight: 500, canary: pqOnly},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := policy("DualStackECDSAAndMLDSA")
			p.Status = v1alpha1.CryptoMigrationPolicyStatus{
				CurrentStage: tt.stage, StepIndex: tt.step,
				Breaker: v1alpha1.BreakerStatus{State: tt.breaker, TrippedGeneration: tt.trippedGen, AcknowledgedGeneration: tt.trippedGen + min(tt.trippedGen, 1)},
			}
			if tt.rolledBackIn != "" {
				meta.SetStatusCondition(&p.Status.Conditions, metav1.Condition{Type: CondRolledBack, Status: "True", Reason: "TripIn" + tt.rolledBackIn})
			}
			if tt.sunset {
				p.Spec.DowngradeProtection.ClassicalSunsetDeadline = &metav1.Time{Time: now.Add(-time.Hour)}
			}
			pl := PlanFor(p, now, nil)
			slot := tt.slot
			if slot == 0 {
				slot = agilityv1.CredentialSlot_CREDENTIAL_SLOT_CLASSICAL
			}
			if pl.WeightBps != tt.weight || pl.CanarySlot != slot || !slices.Equal(pl.CanaryCurves, tt.canary) ||
				!slices.Equal(pl.BaselineCurves, tt.base) || pl.ProxyReject != tt.proxyReject || pl.STEK != tt.stek || pl.AckTrip != tt.ackTrip {
				t.Fatalf("plan %+v", pl)
			}
			// SecP256r1MLKEM768 is not an Envoy group, so it never reaches ecdh_curves.
			if slices.Contains(pl.CanaryCurves, "SecP256r1MLKEM768") {
				t.Fatal("a group that Envoy lacks reached ecdh_curves")
			}
		})
	}
}

func TestAdvance(t *testing.T) {
	t0 := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	soaking := func(p *v1alpha1.CryptoMigrationPolicy, at time.Time) {
		meta.SetStatusCondition(&p.Status.Conditions, metav1.Condition{Type: CondProgressing, Status: "True", Reason: ReasonSoaking, LastTransitionTime: metav1.Time{Time: at}})
	}
	base := func(stage string, step int32) *v1alpha1.CryptoMigrationPolicy {
		p := policy("DualStackECDSAAndMLDSA")
		p.Status = v1alpha1.CryptoMigrationPolicyStatus{
			CurrentStage: stage, StepIndex: step, RolloutGeneration: 5, StageGeneration: 4,
			StageEnteredAt: &metav1.Time{Time: t0}, Breaker: v1alpha1.BreakerStatus{State: Closed},
		}
		soaking(p, t0)
		return p
	}
	hold := Evidence{Generation: 5, Verdict: breaker.Hold, CanaryHandshakes: 1000, ProxyCanaryHandshakes: 1000, ProxyHybrid: 300, HybridOffered: 300, HybridNegotiated: 300, At: t0.Add(time.Minute)}
	soaked := Observation{Now: t0.Add(time.Minute), Programmed: true, STEKDrainDone: true, Evidence: hold, Callers: classicalCallers{known: true, period: time.Hour, since: t0.Add(-time.Hour), seen: t0}}

	t.Run("Observe needs the baseline sample", func(t *testing.T) {
		p := base(Observe, 0)
		if Advance(p, &p.Status, Observation{Now: t0.Add(time.Hour), BaselineInWindow: 499}).Changed {
			t.Fatal("left Observe below minBaselineSampleHandshakes")
		}
		Advance(p, &p.Status, Observation{Now: t0.Add(time.Hour), BaselineInWindow: 500})
		if p.Status.CurrentStage != PreFlight || p.Status.RolloutGeneration != 6 || p.Status.StageGeneration != 6 {
			t.Fatalf("status %+v", p.Status)
		}
	})
	t.Run("a step soaks with the data plane programmed", func(t *testing.T) {
		p := base(HybridCanary, 2)
		if Advance(p, &p.Status, Observation{Now: t0.Add(59 * time.Second), Programmed: true}).Changed {
			t.Fatal("advanced before the soak")
		}
		if Advance(p, &p.Status, Observation{Now: t0.Add(time.Hour)}).Changed {
			t.Fatal("advanced without the data plane")
		}
		Advance(p, &p.Status, soaked)
		if p.Status.StepIndex != 3 || p.Status.RolloutGeneration != 6 || p.Status.StageGeneration != 4 {
			t.Fatalf("status %+v", p.Status)
		}
		if c := meta.FindStatusCondition(p.Status.Conditions, CondProgressing); c.Reason != ReasonProgramming {
			t.Fatalf("soak did not restart: %+v", c)
		}
	})
	t.Run("a soaked step waits for a real Hold on enough canary handshakes", func(t *testing.T) {
		for name, e := range map[string]Evidence{
			"no slice":                     {},
			"older generation":             {Generation: 4, Verdict: breaker.Hold, CanaryHandshakes: 1000, ProxyCanaryHandshakes: 1000, At: t0},
			"no canary traffic":            {Generation: 5, Verdict: breaker.NotEnoughData, At: t0},
			"few canary handshakes":        {Generation: 5, Verdict: breaker.NotEnoughData, CanaryHandshakes: 499, ProxyCanaryHandshakes: 499, At: t0},
			"Envoy lacks the canary chain": {Generation: 5, Verdict: breaker.Hold, CanaryHandshakes: 1000, At: t0},
			"the feed stopped before the window": {
				Generation: 5, Verdict: breaker.Hold, CanaryHandshakes: 1000, ProxyCanaryHandshakes: 1000, ProxyHybrid: 300, At: t0.Add(time.Minute - 5*time.Minute - time.Second),
			},
		} {
			p := base(HybridCanary, 2)
			p.Spec.RolloutStrategy.MinCanarySampleHandshakes = 500
			o := soaked
			o.Evidence = e
			Advance(p, &p.Status, o)
			c := meta.FindStatusCondition(p.Status.Conditions, CondProgressing)
			if p.Status.StepIndex != 2 || c.Reason != ReasonInsufficientSamples || !c.LastTransitionTime.Time.Equal(t0) {
				t.Fatalf("%s: step %d condition %+v", name, p.Status.StepIndex, c)
			}
			// The soak start stays, so the step completes as soon as the evidence arrives.
			Advance(p, &p.Status, soaked)
			if p.Status.StepIndex != 3 {
				t.Fatalf("%s: step %d after the evidence", name, p.Status.StepIndex)
			}
		}
		// A low-traffic workload lowers minCanarySampleHandshakes; there is no bypass.
		p := base(HybridCanary, 2)
		p.Spec.RolloutStrategy.MinCanarySampleHandshakes = 20
		o := soaked
		o.Evidence.CanaryHandshakes, o.Evidence.ProxyCanaryHandshakes = 20, 20
		if Advance(p, &p.Status, o); p.Status.StepIndex != 3 {
			t.Fatal("a lowered minimum did not complete the step")
		}
	})
	t.Run("a step needs a negotiated hybrid group for the callers that offer one", func(t *testing.T) {
		for _, tt := range []struct {
			name, mode, exec    string
			offered, negotiated uint64
			proxyHybrid         uint64
			accept, reason      string
		}{
			{name: "the workload ignores the injected groups", exec: Replica, offered: 300, reason: ReasonHybridNotNegotiated},
			{name: "acceptance does not cover an ignored offer", exec: Replica, offered: 300, accept: "4", reason: ReasonHybridNotNegotiated},
			{name: "6 percent answered with a classical group", exec: Replica, offered: 300, negotiated: 282, reason: ReasonHybridNotNegotiated},
			{name: "5 percent is within maxAbsoluteFailureBps", exec: Replica, offered: 300, negotiated: 285},
			{name: "only legacy callers", exec: Replica, reason: ReasonNoHybridCallers},
			{name: "acceptance of another stage", exec: Replica, accept: "3", reason: ReasonNoHybridCallers},
			{name: "accepted legacy callers", exec: Replica, accept: "4"},
			{name: "enforcement would cut off every caller", mode: "SocketReset", exec: Replica, accept: "4", reason: ReasonNoHybridCallers},
			{name: "the Envoy canary chain is classical", exec: Downstream, offered: 300, negotiated: 300, reason: ReasonHybridNotNegotiated},
			{name: "other listeners of the Envoy pod are classical", exec: Downstream, offered: 300, proxyHybrid: 1},
		} {
			p := base(HybridCanary, 2)
			p.Spec.RolloutStrategy.ExecutionMode, p.Spec.DowngradeProtection.Mode = tt.exec, cmp.Or(tt.mode, "AuditAndAlert")
			p.Annotations = map[string]string{AnnotationAcceptClassical: tt.accept}
			o := soaked
			o.Evidence.HybridOffered, o.Evidence.HybridNegotiated, o.Evidence.ProxyHybrid = tt.offered, tt.negotiated, tt.proxyHybrid
			Advance(p, &p.Status, o)
			c := meta.FindStatusCondition(p.Status.Conditions, CondProgressing)
			if tt.reason == "" && p.Status.StepIndex != 3 || tt.reason != "" && (p.Status.StepIndex != 2 || c.Reason != tt.reason) {
				t.Errorf("%s: step %d, %s: %s", tt.name, p.Status.StepIndex, c.Reason, c.Message)
			}
			// The step completes as soon as the evidence arrives.
			if Advance(p, &p.Status, soaked); p.Status.StepIndex != 3 {
				t.Errorf("%s: step %d after the evidence", tt.name, p.Status.StepIndex)
			}
		}
	})
	t.Run("enforcement waits for callers that it would cut off", func(t *testing.T) {
		full := soaked.Callers
		with := func(set func(*classicalCallers)) classicalCallers {
			c := full
			set(&c)
			return c
		}
		legacy := with(func(c *classicalCallers) { c.names, c.latest = []string{"203.0.113.0/24"}, t0 })
		for _, tt := range []struct {
			name, mode, accept string
			callers            classicalCallers
			enters             bool
		}{
			{"ProxyReject with legacy callers", "ProxyReject", "", legacy, false},
			{"SocketReset with legacy callers", "SocketReset", "", legacy, false},
			{"no telemetry", "SocketReset", "", classicalCallers{}, false},
			{"acceptance of another stage", "SocketReset", "3", legacy, false},
			{"accepted", "SocketReset", "4", legacy, true},
			{"no legacy callers", "ProxyReject", "", full, true},
			{"a caller that the summary does not name", "ProxyReject", "", with(func(c *classicalCallers) { c.more, c.latest = true, t0 }), false},
			{"evidence of a part of the period", "ProxyReject", "", with(func(c *classicalCallers) { c.since = t0.Add(-58 * time.Minute) }), false},
			{"a period that is not examined to its end", "ProxyReject", "", with(func(c *classicalCallers) { c.seen = t0.Add(-time.Second) }), false},
			{"an engine that stopped", "ProxyReject", "", with(func(c *classicalCallers) { c.since, c.seen = t0.Add(-3*time.Hour), t0.Add(-time.Hour) }), false},
			{"a node without telemetry", "SocketReset", "", with(func(c *classicalCallers) { c.unobserved = []string{"node-1"} }), false},
			{"accepted without telemetry", "SocketReset", "4", with(func(c *classicalCallers) { c.unobserved = []string{"node-1"} }), true},
			{"AuditAndAlert", "AuditAndAlert", "", legacy, true},
		} {
			for from, to := range map[string]string{HybridCanary: HybridEnforced, PurePQCCanary: PurePQCEnforced} {
				p := base(from, 3)
				p.Spec.DowngradeProtection.Mode = tt.mode
				p.Annotations = map[string]string{AnnotationAcceptClassical: tt.accept}
				o := soaked
				o.Callers = tt.callers
				Advance(p, &p.Status, o)
				if p.Status.CurrentStage != from {
					t.Fatalf("%s: step 3 of 4 entered %s", tt.name, p.Status.CurrentStage)
				}
				p = base(from, 4)
				p.Spec.DowngradeProtection.Mode = tt.mode
				p.Annotations = map[string]string{AnnotationAcceptClassical: tt.accept}
				Advance(p, &p.Status, o)
				c := meta.FindStatusCondition(p.Status.Conditions, CondProgressing)
				if tt.enters && p.Status.CurrentStage != to || !tt.enters && (p.Status.CurrentStage != from || c.Reason != ReasonClassicalCallers) {
					t.Errorf("%s: %s, %s: %s", tt.name, p.Status.CurrentStage, c.Reason, c.Message)
				}
			}
		}
	})
	t.Run("a step waits while the cohorts or the canary configuration are not real", func(t *testing.T) {
		for reason, set := range map[string]func(*Observation){
			ReasonProxyProtocol:     func(o *Observation) { o.ProxyProtocol = "shop/edge" },
			ReasonCanaryNotInjected: func(o *Observation) { o.UninjectedCanary = []string{"web-epitaxy-canary-0"} },
		} {
			p := base(HybridCanary, 1)
			o := soaked
			set(&o)
			Advance(p, &p.Status, o)
			if c := meta.FindStatusCondition(p.Status.Conditions, CondProgressing); p.Status.StepIndex != 1 || c.Reason != reason {
				t.Errorf("step %d, %s, want %s", p.Status.StepIndex, c.Reason, reason)
			}
		}
	})
	t.Run("SocketReset completes only when the guard covers every pod", func(t *testing.T) {
		p := base(HybridEnforced, 0)
		o := soaked
		o.Unguarded = []string{"web-0"}
		Advance(p, &p.Status, o)
		if c := meta.FindStatusCondition(p.Status.Conditions, CondProgressing); p.Status.CurrentStage != HybridEnforced || c.Reason != ReasonPodsNotGuarded || !strings.Contains(c.Message, "web-0") {
			t.Fatalf("stage %s condition %+v", p.Status.CurrentStage, c)
		}
		if Advance(p, &p.Status, soaked); p.Status.CurrentStage != TrustSync {
			t.Fatalf("stage %s", p.Status.CurrentStage)
		}
	})
	t.Run("ClassicalCertWithHybridKEM ends at HybridEnforced", func(t *testing.T) {
		p := base(HybridEnforced, 0)
		p.Spec.TargetProfile.CertificateStrategy = classicalStrategy
		Advance(p, &p.Status, soaked)
		if c := meta.FindStatusCondition(p.Status.Conditions, CondProgressing); p.Status.CurrentStage != HybridEnforced || c.Reason != ReasonComplete {
			t.Fatalf("stage %s condition %+v", p.Status.CurrentStage, c)
		}
	})
	t.Run("HybridEnforced waits for the STEK drain", func(t *testing.T) {
		p := base(HybridEnforced, 0)
		o := soaked
		o.STEKDrainDone = false
		if Advance(p, &p.Status, o).Changed {
			t.Fatal("left HybridEnforced during the drain")
		}
		Advance(p, &p.Status, soaked)
		if p.Status.CurrentStage != TrustSync {
			t.Fatalf("stage %s", p.Status.CurrentStage)
		}
	})
	t.Run("TrustSync needs the PQC checks", func(t *testing.T) {
		p := base(TrustSync, 0)
		o := soaked
		o.TrustSynced = true
		if Advance(p, &p.Status, o).Changed {
			t.Fatal("left TrustSync without the PQC checks")
		}
		o.PQCChecksPassed = true
		Advance(p, &p.Status, o)
		if p.Status.CurrentStage != PurePQCCanary || p.Status.StepIndex != 1 {
			t.Fatalf("stage %s step %d", p.Status.CurrentStage, p.Status.StepIndex)
		}
	})
	t.Run("trips are idle in PreFlight", func(t *testing.T) {
		p := base(PreFlight, 0)
		if Advance(p, &p.Status, Observation{Now: t0, Trip: &Trip{Generation: 5, Reason: "ClusterBound"}}).TripStage != "" {
			t.Fatal("tripped in PreFlight")
		}
	})
	for _, tt := range []struct {
		name, stage, reason string
		sunset, rollsBack   bool
	}{
		{name: "HybridEnforced before Complete", stage: HybridEnforced, reason: ReasonSoaking, rollsBack: true},
		{name: "HybridEnforced after Complete", stage: HybridEnforced, reason: ReasonComplete},
		{name: "HybridEnforced after the sunset", stage: HybridEnforced, reason: ReasonSoaking, sunset: true},
		{name: "TrustSync", stage: TrustSync, reason: ReasonSoaking, rollsBack: true},
		{name: "TrustSync after the sunset", stage: TrustSync, reason: ReasonSoaking, sunset: true},
		{name: "HybridCanary after the sunset", stage: HybridCanary, reason: ReasonSoaking, sunset: true, rollsBack: true},
		{name: "PurePQCEnforced after Complete and the sunset", stage: PurePQCEnforced, reason: ReasonComplete, sunset: true, rollsBack: true},
	} {
		t.Run("a trip in "+tt.name, func(t *testing.T) {
			p := base(tt.stage, 0)
			meta.SetStatusCondition(&p.Status.Conditions, metav1.Condition{Type: CondProgressing, Status: "False", Reason: tt.reason})
			if tt.sunset {
				p.Spec.DowngradeProtection.ClassicalSunsetDeadline = &metav1.Time{Time: t0}
			}
			before := PlanFor(p, t0, nil)
			if before.Fuse != tt.rollsBack {
				t.Errorf("fuse armed: %t", before.Fuse)
			}
			o := soaked
			o.TrustSynced, o.PQCChecksPassed = true, true
			o.Evidence.Verdict, o.Evidence.Reason = breaker.Trip, "AbsoluteCeiling"
			o.Trip = &Trip{Generation: 5, Reason: "AbsoluteCeiling"}
			Advance(p, &p.Status, o)
			held := meta.FindStatusCondition(p.Status.Conditions, CondRollbackHeld)
			if tt.rollsBack {
				if p.Status.Breaker.State != Tripped || held != nil {
					t.Fatalf("breaker %+v condition %+v", p.Status.Breaker, held)
				}
				return
			}
			if after := PlanFor(p, t0, nil); p.Status.CurrentStage != tt.stage || !reflect.DeepEqual(after, before) {
				t.Fatalf("stage %s plan %+v, want no change of %+v", p.Status.CurrentStage, after, before)
			}
			if held == nil || held.Status != "True" || held.Reason != "AbsoluteCeiling" {
				t.Fatalf("condition %+v", held)
			}
			o.Evidence.Verdict, o.Trip = breaker.Hold, nil
			if Advance(p, &p.Status, o); meta.FindStatusCondition(p.Status.Conditions, CondRollbackHeld) != nil {
				t.Fatal("the condition stays after the failures ended")
			}
		})
	}
	t.Run("hold resumes only with the exact generation", func(t *testing.T) {
		p := base(PurePQCCanary, 3)
		Advance(p, &p.Status, Observation{Now: t0, Trip: &Trip{Generation: 5, Reason: "LocalFuse"}})
		if p.Status.Breaker.State != Tripped || p.Status.CurrentStage != PurePQCCanary || p.Status.RolloutGeneration != 6 {
			t.Fatalf("status %+v", p.Status)
		}
		Advance(p, &p.Status, Observation{Now: t0})
		if p.Status.Breaker.State != Tripped {
			t.Fatal("left Tripped before the rollback was programmed")
		}
		Advance(p, &p.Status, Observation{Now: t0, Programmed: true})
		for _, v := range []string{"", "6", "05", "5 "} {
			p.Annotations = map[string]string{AnnotationAcknowledgeTrip: v}
			if Advance(p, &p.Status, Observation{Now: t0, Programmed: true}).Changed {
				t.Fatalf("annotation %q resumed", v)
			}
		}
		p.Annotations = map[string]string{AnnotationAcknowledgeTrip: "5"}
		Advance(p, &p.Status, Observation{Now: t0, Programmed: true})
		if p.Status.Breaker.State != Closed || p.Status.StepIndex != 1 || p.Status.RolloutGeneration != 7 || p.Status.StageGeneration != 7 {
			t.Fatalf("status %+v", p.Status)
		}
	})
}
