// SPDX-License-Identifier: Apache-2.0

package rollout

import (
	"context"
	"errors"
	"sync"
	"time"

	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/event"

	v1alpha1 "github.com/isochore/epitaxy/api/v1alpha1"
	"github.com/isochore/epitaxy/internal/breaker"
	agilityv1 "github.com/isochore/epitaxy/proto/epitaxy/agility/v1"
)

// policyState is the in-memory state of one policy. It holds only values that the
// feed and the agents rebuild after a restart: the breaker window, the EWMA,
// a pending cluster trip verdict and the directive content of the generation.
type policyState struct {
	mu       sync.Mutex
	window   breaker.Window
	br       breaker.Breaker
	armed    bool
	trip     *Trip
	evidence Evidence
	hashGen  int64
	hash     string
	cancel   context.CancelFunc
}

func (r *Reconciler) runtimeFor(p *v1alpha1.CryptoMigrationPolicy) *policyState {
	r.mu.Lock()
	defer r.mu.Unlock()
	if rt := r.rts[p.UID]; rt != nil {
		return rt
	}
	rt := &policyState{}
	rt.window.Reset(uint64(p.Status.RolloutGeneration))
	r.rts[p.UID] = rt
	if r.Feed != nil {
		ctx, cancel := context.WithCancel(r.base)
		rt.cancel = cancel
		key := types.NamespacedName{Namespace: p.Namespace, Name: p.Name}
		go r.Feed.Watch(ctx, p.Namespace, p.Name, rt.generation, r.deliver(ctx, key, rt))
	}
	return rt
}

func (r *Reconciler) forget(uid types.UID) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if rt := r.rts[uid]; rt != nil && rt.cancel != nil {
		rt.cancel()
	}
	delete(r.rts, uid)
}

func (rt *policyState) generation() uint64 {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return rt.window.Generation
}

// sync aligns the runtime with the persisted status before a reconcile reads it.
func (rt *policyState) sync(p *v1alpha1.CryptoMigrationPolicy, now time.Time) {
	rs := p.Spec.RolloutStrategy
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if g := uint64(p.Status.RolloutGeneration); g > rt.window.Generation {
		rt.window.Reset(g)
	}
	rt.window.Length = rs.BreakerWindow.Duration
	rt.br.P = breaker.Params{
		MinCanary:   uint64(max(rs.MinCanarySampleHandshakes, 1)),
		MinBaseline: uint64(max(rs.MinBaselineSampleHandshakes, 1)),
		MaxExcess:   float64(rs.MaxExcessAlertBps) / 10000,
		MaxAbsolute: float64(rs.MaxAbsoluteFailureBps) / 10000,
		EWMAMaxAge:  rs.BaselineEwmaMaxAge.Duration,
	}
	rt.armed = p.Status.Breaker.State == Closed && breakerArmed(p.Status.CurrentStage) && !holdsRollback(p, now)
	if rt.trip != nil && rt.trip.Generation < p.Status.RolloutGeneration {
		rt.trip = nil
	}
}

// lastEvidence is the verdict of the last evaluated slice.
func (rt *policyState) lastEvidence() Evidence {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return rt.evidence
}

func (rt *policyState) baselineInWindow() uint64 {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	b, _ := rt.window.Sums()
	return b.Handshakes
}

// clusterTrip returns the pending cluster trip verdict of generation gen. The
// verdict stays until the status leaves that generation, so a reconcile that
// fails to write the status does not lose it.
func (rt *policyState) clusterTrip(gen int64) *Trip {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if rt.trip == nil || rt.trip.Generation != gen {
		return nil
	}
	return rt.trip
}

// deliver evaluates the breaker after every slice and
// wakes the reconciler on a trip, so the rollback does not wait for a requeue.
func (r *Reconciler) deliver(ctx context.Context, key types.NamespacedName, rt *policyState) func(*agilityv1.CohortSlice) {
	log := r.Log.WithValues("policy", key)
	return func(s *agilityv1.CohortSlice) {
		rt.mu.Lock()
		// Only sync advances the generation. The feed names a policy without its UID, so a late slice of a
		// deleted policy with the same name can have a higher one. The window would then refuse all
		// slices of this policy.
		if s.GetRolloutGeneration() > rt.window.Generation {
			rt.mu.Unlock()
			return
		}
		err := rt.window.Add(s)
		var tripped bool
		if err == nil {
			base, canary := rt.window.Sums()
			v, reason := rt.br.Evaluate(r.Clock.Now(), base, canary)
			hy := rt.window.Groups()
			rt.evidence = Evidence{
				Generation: int64(rt.window.Generation), Verdict: v, Reason: reason, CanaryHandshakes: canary.Handshakes,
				ProxyCanaryHandshakes: hy.ProxyCanary, HybridOffered: hy.Offered, HybridNegotiated: hy.Negotiated, ProxyHybrid: hy.ProxyHybrid,
				At: rt.window.Latest,
			}
			if v == breaker.Trip && rt.armed && rt.trip == nil {
				rt.trip = &Trip{Generation: int64(rt.window.Generation), Reason: reason}
				tripped = true
			}
		}
		rt.mu.Unlock()
		switch {
		case errors.Is(err, breaker.ErrStale):
			return
		case err != nil:
			log.Error(err, "drop invalid cohort slice", "generation", s.GetRolloutGeneration())
			return
		}
		if !tripped {
			return
		}
		log.Info("cluster breaker verdict: trip", "generation", s.GetRolloutGeneration())
		ev := event.GenericEvent{Object: &v1alpha1.CryptoMigrationPolicy{}}
		ev.Object.SetNamespace(key.Namespace)
		ev.Object.SetName(key.Name)
		select {
		case r.Events <- ev:
		case <-ctx.Done():
		}
	}
}
