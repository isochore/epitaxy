// SPDX-License-Identifier: Apache-2.0

package rollout_test

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1alpha1 "github.com/isochore/epitaxy/api/v1alpha1"
	"github.com/isochore/epitaxy/internal/featuregate"
	"github.com/isochore/epitaxy/internal/rollout"
	agilityv1 "github.com/isochore/epitaxy/proto/epitaxy/agility/v1"
)

// reach drives the policy to stage and step with its data plane programmed and the breaker Closed.
func reach(t *testing.T, p *op, key types.NamespacedName, ns []string, stage string, step int32) *v1alpha1.CryptoMigrationPolicy {
	t.Helper()
	soakStep := soakWhenProgrammed(soak)
	return drive(t, p, key, ns, func(pol *v1alpha1.CryptoMigrationPolicy) bool {
		c := meta.FindStatusCondition(pol.Status.Conditions, rollout.CondDataPlaneProgrammed)
		return pol.Status.CurrentStage == stage && pol.Status.StepIndex == step && pol.Status.Breaker.State == rollout.Closed &&
			c != nil && c.Status == "True"
	}, func(pol *v1alpha1.CryptoMigrationPolicy) {
		if pol.Status.CurrentStage != stage || pol.Status.StepIndex != step {
			soakStep(pol)
		}
	})
}

func objectMeta(key types.NamespacedName) metav1.ObjectMeta {
	return metav1.ObjectMeta{Namespace: key.Namespace, Name: key.Name}
}

func annotate(t *testing.T, key types.NamespacedName, value string) {
	t.Helper()
	patch := fmt.Sprintf(`{"metadata":{"annotations":{%q:%q}}}`, rollout.AnnotationAcknowledgeTrip, value)
	if err := admin.Patch(context.Background(), &v1alpha1.CryptoMigrationPolicy{ObjectMeta: objectMeta(key)}, client.RawPatch(types.MergePatchType, []byte(patch))); err != nil {
		t.Fatal(err)
	}
}

type trip struct {
	cluster       bool // cluster breaker verdict, else a local fuse report from node-a
	reason        string
	rolledBack    string // RolledBack condition reason, empty for a canary stage
	holdWeightBps int32
	resumeStage   string
}

// tripAndResume trips the breaker, checks the expected state, and
// resumes with the acknowledgement annotation.
func tripAndResume(t *testing.T, p *op, key types.NamespacedName, ns []string, tr trip) {
	t.Helper()
	before := get(t, key)
	gen := before.Status.RolloutGeneration
	if tr.cluster {
		engine.Send(key, uint64(gen), fakeClock.Now(), &agilityv1.CohortCounts{Handshakes: 1000}, &agilityv1.CohortCounts{Handshakes: 1000, Failures: 300})
	} else if _, err := agents["node-a"].Trip(key); err != nil {
		t.Fatal(err)
	}
	pol := drive(t, p, key, ns, func(pol *v1alpha1.CryptoMigrationPolicy) bool {
		return pol.Status.Breaker.State == rollout.HoldForReview
	}, nil)
	st := pol.Status
	if st.Breaker.TrippedGeneration != gen || st.Breaker.Reason != tr.reason || st.Breaker.TrippedAt == nil {
		t.Fatalf("breaker %+v, want trippedGeneration %d reason %s", st.Breaker, gen, tr.reason)
	}
	if st.CohortHash.WeightBps != tr.holdWeightBps || st.RolloutGeneration <= gen {
		t.Fatalf("hold: weight %d generation %d, want weight %d and a new generation", st.CohortHash.WeightBps, st.RolloutGeneration, tr.holdWeightBps)
	}
	if tr.rolledBack != "" {
		c := meta.FindStatusCondition(st.Conditions, rollout.CondRolledBack)
		if st.CurrentStage != rollout.RolledBack || c == nil || c.Status != "True" || c.Reason != tr.rolledBack {
			t.Fatalf("stage %s condition %+v, want RolledBack %s", st.CurrentStage, c, tr.rolledBack)
		}
	} else if st.CurrentStage != before.Status.CurrentStage {
		t.Fatalf("stage %s, want %s", st.CurrentStage, before.Status.CurrentStage)
	}
	for _, n := range nodes {
		d := agents[n].Directive(key)
		if n == "node-a" && !tr.cluster {
			continue // the tripped fence rejects the rollback directive with TRIPPED and keeps the fallback
		}
		if d.GetGeneration() != uint64(st.RolloutGeneration) || d.GetCohortHash().GetCanaryWeightBps() != uint32(tr.holdWeightBps) || d.GetAcknowledgedTripGeneration() != 0 {
			t.Fatalf("%s: rollback directive gen %d weight %d ack %d", n, d.GetGeneration(), d.GetCohortHash().GetCanaryWeightBps(), d.GetAcknowledgedTripGeneration())
		}
		// Every rollback configuration serves classical certificates in the canary cohort.
		if slot := d.GetSdsPlan().GetResources()[1].GetSlot(); slot != agilityv1.CredentialSlot_CREDENTIAL_SLOT_CLASSICAL {
			t.Fatalf("%s: rollback canary slot %s", n, slot)
		}
	}
	if spec := eppSpec(t, key.Namespace, key.Name); (tr.holdWeightBps == 0) == strings.Contains(spec, "consistent_hashing") {
		t.Fatalf("rollback patch at weight %d: %s", tr.holdWeightBps, spec)
	}

	// Only the exact trippedGeneration value resumes.
	for _, v := range []string{"yes", strconv.FormatInt(gen+1, 10), " " + strconv.FormatInt(gen, 10), "0" + strconv.FormatInt(gen, 10)} {
		annotate(t, key, v)
		for range 3 {
			drive(t, p, key, ns, func(*v1alpha1.CryptoMigrationPolicy) bool { return true }, nil)
			p.Rollout.Trigger(context.Background(), key)
		}
		if s := get(t, key).Status.Breaker.State; s != rollout.HoldForReview {
			t.Fatalf("annotation %q moved the breaker to %s", v, s)
		}
	}
	held := get(t, key).Status.RolloutGeneration
	annotate(t, key, strconv.FormatInt(gen, 10))
	pol = reach(t, p, key, ns, tr.resumeStage, 1)
	for _, n := range nodes {
		d := agents[n].Directive(key)
		if d.GetAcknowledgedTripGeneration() != uint64(held) || d.GetGeneration() != uint64(pol.Status.RolloutGeneration) {
			t.Fatalf("%s: resume directive gen %d ack %d, want gen %d ack %d", n, d.GetGeneration(), d.GetAcknowledgedTripGeneration(), pol.Status.RolloutGeneration, held)
		}
		if agents[n].Tripped(key) != 0 {
			t.Fatalf("%s: fence still tripped after the resume", n)
		}
	}
	if c := meta.FindStatusCondition(pol.Status.Conditions, rollout.CondRolledBack); tr.rolledBack != "" && (c == nil || c.Status != "False") {
		t.Fatalf("RolledBack condition after resume: %+v", c)
	}
}

func TestBreakerTripsInEveryStage(t *testing.T) {
	ns := "trip-edge"
	key := gatewayFixture(t, ns, nil)
	nss := []string{ns, envoyNamespace}
	p := startOperator(t, featuregate.Gates{featuregate.EnvoyMLDSACertificates: true})
	connectAgents(t, p)

	// Observe and PreFlight keep the breaker idle.
	pol := drive(t, p, key, nss, func(pol *v1alpha1.CryptoMigrationPolicy) bool { return pol.Status.CurrentStage == rollout.Observe }, nil)
	engine.Send(key, uint64(pol.Status.RolloutGeneration), fakeClock.Now(), &agilityv1.CohortCounts{Handshakes: 1000}, &agilityv1.CohortCounts{Handshakes: 1000, Failures: 900})
	pol = reach(t, p, key, nss, rollout.Observe, 0)
	if pol.Status.Breaker.State != rollout.Closed {
		t.Fatalf("breaker %s in Observe", pol.Status.Breaker.State)
	}

	reach(t, p, key, nss, rollout.HybridCanary, 1)
	tripAndResume(t, p, key, nss, trip{cluster: true, reason: "ClusterBound", holdWeightBps: 0, resumeStage: rollout.HybridCanary})

	// A fuse report of a generation before the current stage is stale.
	pol = reach(t, p, key, nss, rollout.HybridCanary, 2)
	if err := agents["node-a"].SendFuse(key, uint64(pol.Status.StageGeneration-1)); err != nil {
		t.Fatal(err)
	}
	pol = reach(t, p, key, nss, rollout.HybridCanary, 2)
	if pol.Status.Breaker.State != rollout.Closed {
		t.Fatalf("a stale fuse report tripped the breaker: %+v", pol.Status.Breaker)
	}

	reach(t, p, key, nss, rollout.HybridEnforced, 0)
	tripAndResume(t, p, key, nss, trip{cluster: true, reason: "ClusterBound", rolledBack: "TripInHybridEnforced", holdWeightBps: 0, resumeStage: rollout.HybridCanary})

	reach(t, p, key, nss, rollout.TrustSync, 0)
	tripAndResume(t, p, key, nss, trip{reason: "LocalFuse", rolledBack: "TripInTrustSync", holdWeightBps: 0, resumeStage: rollout.HybridCanary})

	reach(t, p, key, nss, rollout.TrustSync, 0)
	annotateSynced(t, ns, "late")
	reach(t, p, key, nss, rollout.PurePQCCanary, 1)
	tripAndResume(t, p, key, nss, trip{reason: "LocalFuse", holdWeightBps: 0, resumeStage: rollout.PurePQCCanary})

	reach(t, p, key, nss, rollout.PurePQCEnforced, 0)
	tripAndResume(t, p, key, nss, trip{cluster: true, reason: "ClusterBound", rolledBack: "TripInPurePQCEnforced", holdWeightBps: 10000, resumeStage: rollout.PurePQCCanary})

	var rm metricdata.ResourceMetrics
	if err := metricReader.Collect(context.Background(), &rm); err != nil {
		t.Fatal(err)
	}
	got := map[string]int64{}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name != "epitaxy.rollout.circuit_breaker_trips" {
				continue
			}
			for _, dp := range m.Data.(metricdata.Sum[int64]).DataPoints {
				if v, _ := dp.Attributes.Value(attribute.Key("policy")); v.AsString() != key.Name {
					continue
				}
				stage, _ := dp.Attributes.Value("stage")
				tier, _ := dp.Attributes.Value("tier")
				got[stage.AsString()+"/"+tier.AsString()] += dp.Value
			}
		}
	}
	want := map[string]int64{"HybridCanary/cluster": 1, "HybridEnforced/cluster": 1, "TrustSync/local": 1, "PurePQCCanary/local": 1, "PurePQCEnforced/cluster": 1}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("trip metric %v, want %v", got, want)
	}
}

// TestFinishedMigrationKeepsItsGroups sends the failures that roll back an enforced stage to a policy that is
// complete. The fuse of one node tripped just before, and its report did not arrive.
func TestFinishedMigrationKeepsItsGroups(t *testing.T) {
	ns := "trip-finished"
	key := gatewayFixture(t, ns, func(p *v1alpha1.CryptoMigrationPolicy) {
		p.Spec.TargetProfile.CertificateStrategy = "ClassicalCertWithHybridKEM"
	})
	nss := []string{ns, envoyNamespace}
	p := startOperator(t, nil)
	connectAgents(t, p)
	soakStep := soakWhenProgrammed(soak)
	drive(t, p, key, nss, func(pol *v1alpha1.CryptoMigrationPolicy) bool {
		c := meta.FindStatusCondition(pol.Status.Conditions, rollout.CondProgressing)
		d := agents["node-a"].Directive(key)
		if pol.Status.CurrentStage == rollout.HybridEnforced && d.GetFuse() != nil && d.GetGeneration() == uint64(pol.Status.RolloutGeneration) {
			if _, err := agents["node-a"].TripFence(key); err != nil {
				t.Fatal(err)
			}
		}
		return c != nil && c.Reason == rollout.ReasonComplete
	}, soakStep)
	programmed := func(pol *v1alpha1.CryptoMigrationPolicy) bool {
		for _, n := range nodes {
			d := agents[n].Directive(key)
			if d.GetGeneration() != uint64(pol.Status.RolloutGeneration) || d.GetFuse() != nil || agents[n].Tripped(key) != 0 {
				return false
			}
		}
		return meta.IsStatusConditionTrue(pol.Status.Conditions, rollout.CondDataPlaneProgrammed)
	}
	pol := drive(t, p, key, nss, programmed, nil)
	gen, spec := pol.Status.RolloutGeneration, eppSpec(t, ns, key.Name)

	engine.Send(key, uint64(gen), fakeClock.Now(), &agilityv1.CohortCounts{}, &agilityv1.CohortCounts{Handshakes: 1000, Failures: 900})
	fakeClock.Step(time.Second) // drive sends a healthy slice, which would replace one of the same second
	pol = drive(t, p, key, nss, func(pol *v1alpha1.CryptoMigrationPolicy) bool {
		p.Rollout.Trigger(context.Background(), key)
		return meta.IsStatusConditionTrue(pol.Status.Conditions, rollout.CondRollbackHeld)
	}, nil)
	if pol.Status.CurrentStage != rollout.HybridEnforced || pol.Status.Breaker.State != rollout.Closed || pol.Status.RolloutGeneration != gen || eppSpec(t, ns, key.Name) != spec {
		t.Fatalf("a trip changed the data plane: %+v", pol.Status)
	}
}
