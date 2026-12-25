// SPDX-License-Identifier: Apache-2.0

package rollout_test

import (
	"fmt"
	"net"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"

	v1alpha1 "github.com/isochore/epitaxy/api/v1alpha1"
	"github.com/isochore/epitaxy/internal/rollout"
	agilityv1 "github.com/isochore/epitaxy/proto/epitaxy/agility/v1"
)

func replicaPolicy(p *v1alpha1.CryptoMigrationPolicy) {
	p.Spec.RolloutStrategy.ExecutionMode = "ReplicaCanary"
	p.Spec.RolloutStrategy.RequirePreFlightChecks = ptr.To(false)
}

// programmed drives without moving the clock until the data plane of the current generation is programmed.
func programmed(t *testing.T, p *op, key types.NamespacedName, ns []string) *v1alpha1.CryptoMigrationPolicy {
	t.Helper()
	return drive(t, p, key, ns, func(pol *v1alpha1.CryptoMigrationPolicy) bool {
		c := meta.FindStatusCondition(pol.Status.Conditions, rollout.CondDataPlaneProgrammed)
		return c != nil && c.Status == "True" && c.Message == programmedMessage(pol)
	}, nil)
}

func programmedMessage(pol *v1alpha1.CryptoMigrationPolicy) string {
	return fmt.Sprintf("generation %d is programmed", pol.Status.RolloutGeneration)
}

// continuity checks that a new process continued the rollout from the status:
// same generation, stage, step, seed and breaker, and the same soak start.
func continuity(t *testing.T, before, after *v1alpha1.CryptoMigrationPolicy) {
	t.Helper()
	b, a := before.Status, after.Status
	if a.RolloutGeneration != b.RolloutGeneration || a.CurrentStage != b.CurrentStage || a.StepIndex != b.StepIndex ||
		a.CohortHash.Seed != b.CohortHash.Seed || a.Breaker.State != b.Breaker.State || a.StageGeneration != b.StageGeneration {
		t.Fatalf("status changed across the restart:\nbefore %+v\nafter  %+v", b, a)
	}
	cb := meta.FindStatusCondition(b.Conditions, rollout.CondProgressing)
	ca := meta.FindStatusCondition(a.Conditions, rollout.CondProgressing)
	if !cb.LastTransitionTime.Equal(&ca.LastTransitionTime) || ca.Reason != rollout.ReasonSoaking {
		t.Fatalf("soak restarted: before %+v after %+v", cb, ca)
	}
}

func TestRestartMidRollout(t *testing.T) {
	ns := "restart"
	nss := []string{ns}
	key := deploymentFixture(t, ns, 3, replicaPolicy)
	a := startOperator(t, nil)
	connectAgents(t, a)
	before := reach(t, a, key, nss, rollout.HybridCanary, 2)
	a.stop()

	b := startOperator(t, nil)
	connectAgents(t, b)
	after := programmed(t, b, key, nss)
	continuity(t, before, after)
	// The persisted soak start counts: one soak from the original start completes the step.
	fakeClock.Step(soak + time.Second)
	drive(t, b, key, nss, stageIs(rollout.HybridCanary, 3), nil)

	// A trip and its HoldForReview state survive a restart, and the annotation resumes the new process.
	gen := programmed(t, b, key, nss).Status.RolloutGeneration
	engine.Send(key, uint64(gen), fakeClock.Now(), &agilityv1.CohortCounts{Handshakes: 1000}, &agilityv1.CohortCounts{Handshakes: 1000, Failures: 300})
	held := drive(t, b, key, nss, func(p *v1alpha1.CryptoMigrationPolicy) bool { return p.Status.Breaker.State == rollout.HoldForReview }, nil)
	b.stop()
	c := startOperator(t, nil)
	connectAgents(t, c)
	if p := programmed(t, c, key, nss); !equality.Semantic.DeepEqual(p.Status.Breaker, held.Status.Breaker) || p.Status.RolloutGeneration != held.Status.RolloutGeneration {
		t.Fatalf("breaker after restart %+v gen %d, want %+v gen %d", p.Status.Breaker, p.Status.RolloutGeneration, held.Status.Breaker, held.Status.RolloutGeneration)
	}
	annotate(t, key, fmt.Sprint(gen))
	reach(t, c, key, nss, rollout.HybridCanary, 1)
}

func TestLeaderChangeMidRollout(t *testing.T) {
	ns := "leader"
	nss := []string{ns}
	key := deploymentFixture(t, ns, 3, replicaPolicy)
	a, b := startOperator(t, nil), startOperator(t, nil)
	leader, follower := a, b
	if !waitUntil(t, 20*time.Second, func() bool { return listening(a.addr) || listening(b.addr) }) {
		t.Fatal("no leader")
	}
	if listening(b.addr) {
		leader, follower = b, a
	}
	if listening(follower.addr) {
		t.Fatal("both operators serve AgentSync")
	}
	connectAgents(t, leader)
	before := reach(t, leader, key, nss, rollout.HybridCanary, 2)
	leader.stop()

	connectAgents(t, follower)
	after := programmed(t, follower, key, nss)
	continuity(t, before, after)
	fakeClock.Step(soak + time.Second)
	drive(t, follower, key, nss, stageIs(rollout.HybridCanary, 3), nil)
}

func listening(addr string) bool {
	c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}
