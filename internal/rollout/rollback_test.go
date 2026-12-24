// SPDX-License-Identifier: Apache-2.0

package rollout_test

import (
	"os"
	"slices"
	"strconv"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/types"

	v1alpha1 "github.com/isochore/valence/api/v1alpha1"
	"github.com/isochore/valence/internal/featuregate"
	"github.com/isochore/valence/internal/rollout"
	agilityv1 "github.com/isochore/valence/proto/valence/agility/v1"
)

// TestRollbackLatency measures the time from the cohort slice that trips the breaker to the
// rollback directive on every node. VALENCE_ROLLBACK_ROUNDS sets the number of trips.
func TestRollbackLatency(t *testing.T) {
	rounds := 3
	if v := os.Getenv("VALENCE_ROLLBACK_ROUNDS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			t.Fatal(err)
		}
		rounds = n
	}
	ns := "rollback-time"
	key := gatewayFixture(t, ns, nil)
	nss := []string{ns, envoyNamespace}
	p := startOperator(t, featuregate.Gates{featuregate.EnvoyMLDSACertificates: true})
	connectAgents(t, p)

	var took []time.Duration
	for range rounds {
		pol := reach(t, p, key, nss, rollout.HybridCanary, 1)
		gen := pol.Status.RolloutGeneration
		took = append(took, tripTime(t, key, gen))
		drive(t, p, key, nss, func(pol *v1alpha1.CryptoMigrationPolicy) bool {
			return pol.Status.Breaker.State == rollout.HoldForReview
		}, nil)
		annotate(t, key, strconv.FormatInt(gen, 10))
	}
	slices.Sort(took)
	ms := func(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }
	p50, p99 := took[(len(took)-1)/2], took[(len(took)-1)*99/100]
	t.Logf("RESULT slice_to_rollback_directive {\"samples\":%d,\"p50_ms\":%.1f,\"p99_ms\":%.1f,\"max_ms\":%.1f}", len(took), ms(p50), ms(p99), ms(took[len(took)-1]))
	if worst := took[len(took)-1]; worst > 2*time.Second {
		t.Errorf("the slowest rollback directive took %s, the target is 2 s", worst)
	}
}

func tripTime(t *testing.T, key types.NamespacedName, gen int64) time.Duration {
	t.Helper()
	start := time.Now()
	engine.Send(key, uint64(gen), fakeClock.Now(), &agilityv1.CohortCounts{Handshakes: 1000}, &agilityv1.CohortCounts{Handshakes: 1000, Failures: 300})
	for _, n := range nodes {
		for agents[n].Directive(key).GetGeneration() <= uint64(gen) {
			if time.Since(start) > 30*time.Second {
				t.Fatalf("%s got no rollback directive", n)
			}
			time.Sleep(time.Millisecond)
		}
	}
	return time.Since(start)
}
