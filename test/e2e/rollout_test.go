// SPDX-License-Identifier: Apache-2.0

//go:build e2e

package e2e

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1alpha1 "github.com/isoyuki/valence/api/v1alpha1"
	"github.com/isoyuki/valence/internal/rollout"
)

const (
	hybrid = "X25519MLKEM768"
	mldsa  = "MLDSA"
)

func (c *cluster) policy(t *testing.T, name string) *v1alpha1.CryptoMigrationPolicy {
	t.Helper()
	var p v1alpha1.CryptoMigrationPolicy
	if err := c.Get(context.Background(), client.ObjectKey{Namespace: c.ns, Name: name}, &p); err != nil {
		t.Fatal(err)
	}
	return &p
}

// reaches waits for a policy state and logs each change of the rollout on the way.
func (c *cluster) reaches(t *testing.T, name, what string, timeout time.Duration, done func(*v1alpha1.CryptoMigrationPolicy) bool) *v1alpha1.CryptoMigrationPolicy {
	t.Helper()
	start, last := time.Now(), ""
	for {
		p := c.policy(t, name)
		st := p.Status
		now := fmt.Sprintf("%s/%d breaker %s %s", st.CurrentStage, st.StepIndex, st.Breaker.State, st.Breaker.Reason)
		if now != last {
			t.Logf("%s %4.0fs generation %d: %s", name, time.Since(start).Seconds(), st.RolloutGeneration, now)
			last = now
		}
		if done(p) {
			return p
		}
		if time.Since(start) > timeout {
			b, _ := json.MarshalIndent(st, "", " ")
			t.Fatalf("policy %s: %s not within %s; status:\n%s", name, what, timeout, b)
		}
		time.Sleep(time.Second)
	}
}

func complete(stage string) func(*v1alpha1.CryptoMigrationPolicy) bool {
	return func(p *v1alpha1.CryptoMigrationPolicy) bool {
		c := meta.FindStatusCondition(p.Status.Conditions, rollout.CondProgressing)
		return p.Status.CurrentStage == stage && c != nil && c.Reason == rollout.ReasonComplete
	}
}

func inStage(stage string) func(*v1alpha1.CryptoMigrationPolicy) bool {
	return func(p *v1alpha1.CryptoMigrationPolicy) bool { return p.Status.CurrentStage == stage }
}

// second is one line of the client output.
type second struct {
	Time        time.Time
	OK, Failed  int
	Groups      map[string]int
	Sigs        map[string]int
	Servers     map[string]int
	Errors      map[string]int
	Starts      []time.Time
	LastFailure *time.Time
}

// traffic sums the output of all client pods of a name since a time. A failure counts when its
// connection started after that time.
func (c *cluster) traffic(t *testing.T, name string, since time.Time) (sum second, lines []second) {
	t.Helper()
	var pods corev1.PodList
	if err := c.List(context.Background(), &pods, client.InNamespace(c.ns), client.MatchingLabels{"client": name}); err != nil {
		t.Fatal(err)
	}
	sum = second{Groups: map[string]int{}, Sigs: map[string]int{}, Servers: map[string]int{}, Errors: map[string]int{}}
	for _, p := range pods.Items {
		out, err := c.try("logs", "-n", c.ns, p.Name, "--since-time="+since.UTC().Format(time.RFC3339))
		if err != nil {
			continue // the pod starts or stops
		}
		for line := range strings.Lines(out) {
			var s second
			if json.Unmarshal([]byte(line), &s) != nil || s.Time.Before(since) {
				continue
			}
			s.Starts = slices.DeleteFunc(s.Starts, func(start time.Time) bool { return start.Before(since) })
			if s.Failed = len(s.Starts); s.Failed == 0 {
				s.Errors = nil
			}
			lines = append(lines, s)
			sum.OK, sum.Failed = sum.OK+s.OK, sum.Failed+s.Failed
			for _, m := range []struct{ to, from map[string]int }{{sum.Groups, s.Groups}, {sum.Sigs, s.Sigs}, {sum.Servers, s.Servers}, {sum.Errors, s.Errors}} {
				for k, v := range m.from {
					m.to[k] += v
				}
			}
		}
	}
	slices.SortFunc(lines, func(a, b second) int { return a.Time.Compare(b.Time) })
	return sum, lines
}

// serving waits until every pod of the clients connects without a failure and returns the time. The
// nodes program a new Service some seconds after its pods are ready.
func (c *cluster) serving(t *testing.T, name string) time.Time {
	t.Helper()
	c.rolledOut(t, c.ns, "deployment/"+name)
	eventually(t, 3*time.Minute, "service for "+name, func() error {
		if s, _ := c.traffic(t, name, time.Now().Add(-3*time.Second)); s.OK == 0 || s.Failed > 0 {
			return fmt.Errorf("%d connections, %d failed: %v", s.OK, s.Failed, s.Errors)
		}
		return nil
	})
	return time.Now()
}

// healthy fails the test when a client of the name had a failed connection since a time.
func (c *cluster) healthy(t *testing.T, name string, since time.Time) second {
	t.Helper()
	s, _ := c.traffic(t, name, since)
	t.Logf("%s since %s: %d connections, %d failed, groups %v, signatures %v", name, since.Format(time.TimeOnly), s.OK, s.Failed, s.Groups, s.Sigs)
	if s.OK == 0 || s.Failed > 0 {
		t.Errorf("%s: %d connections, %d failed: %v", name, s.OK, s.Failed, s.Errors)
	}
	return s
}

// settled waits until every new connection of the clients has the group and, when set, the signature.
func (c *cluster) settled(t *testing.T, name, group, sig string) {
	t.Helper()
	eventually(t, 2*time.Minute, name+" negotiate "+group+" "+sig, func() error {
		s, _ := c.traffic(t, name, time.Now().Add(-5*time.Second))
		sigs := slices.Collect(maps.Keys(s.Sigs))
		if s.OK == 0 || s.Failed > 0 || s.Groups[group] != s.OK || (sig != "" && (len(sigs) != 1 || !strings.Contains(strings.ReplaceAll(sigs[0], "-", ""), sig))) {
			return fmt.Errorf("%d connections, %d failed, groups %v, signatures %v", s.OK, s.Failed, s.Groups, s.Sigs)
		}
		return nil
	})
}

// acceptClassical expects the rollout to wait before enforcement, because enforcement would cut off the
// classical callers, and then accepts that as a person does.
func (c *cluster) acceptClassical(t *testing.T, policy string) {
	t.Helper()
	waits := func(p *v1alpha1.CryptoMigrationPolicy) bool {
		cond := meta.FindStatusCondition(p.Status.Conditions, rollout.CondProgressing)
		return cond != nil && cond.Reason == "ClassicalCallersBlockEnforcement"
	}
	c.reaches(t, policy, "the wait for the classical callers", 8*time.Minute, func(p *v1alpha1.CryptoMigrationPolicy) bool {
		if p.Status.CurrentStage == rollout.HybridEnforced {
			t.Fatal("the rollout cut off the classical callers without an acceptance")
		}
		return waits(p)
	})
	// Longer than a soak: the wait does not end by itself.
	time.Sleep(20 * time.Second)
	p := c.policy(t, policy)
	if !waits(p) {
		t.Fatalf("the wait ended without an acceptance: %s/%d", p.Status.CurrentStage, p.Status.StepIndex)
	}
	c.kubectl(t, "annotate", "-n", c.ns, "cryptomigrationpolicy/"+policy, "--overwrite",
		rollout.AnnotationAcceptClassical+"="+strconv.FormatInt(p.Status.StageGeneration, 10))
}

// blocked waits until every connection of the clients fails.
func (c *cluster) blocked(t *testing.T, name string) {
	t.Helper()
	eventually(t, 2*time.Minute, name+" are rejected", func() error {
		s, _ := c.traffic(t, name, time.Now().Add(-10*time.Second))
		if s.Failed == 0 || s.OK > 0 {
			return fmt.Errorf("%d connections, %d failed", s.OK, s.Failed)
		}
		t.Logf("%s: %v", name, s.Errors)
		return nil
	})
}

// downstream: a Gateway listener goes through every stage with its real clients. At enforcement,
// Envoy rejects a classical client, and the hybrid clients lose no connection.
func downstream(t *testing.T, c *cluster) {
	c.trust(t)
	c.apply(t, "gateway.yaml", nil)
	start := time.Now()
	addr := "-addr=" + c.ns + ".envoy-gateway-system.svc:443"
	// Enough addresses that the source hash puts some on each side of every split.
	c.clients(t, "modern", "get", 12, 2, addr, "-name=edge.example.com")
	c.clients(t, "classical", "get", 4, 1, addr, "-name=edge.example.com", "-groups=x25519")
	c.rolledOut(t, c.ns, "deployment/classical")
	serving := c.serving(t, "modern")

	c.reaches(t, "edge", "the hybrid canary", 4*time.Minute, func(p *v1alpha1.CryptoMigrationPolicy) bool {
		return p.Status.CurrentStage == rollout.HybridCanary && meta.IsStatusConditionTrue(p.Status.Conditions, rollout.CondDataPlaneProgrammed)
	})
	eventually(t, time.Minute, "a split of the clients", func() error {
		if s, _ := c.traffic(t, "modern", time.Now().Add(-5*time.Second)); len(s.Groups) != 2 {
			return fmt.Errorf("groups %v", s.Groups)
		}
		return nil
	})
	if s := c.healthy(t, "classical", serving); s.Groups["X25519"] != s.OK {
		t.Errorf("the canary changed the group of a classical client: %v", s.Groups)
	}
	c.acceptClassical(t, "edge")
	c.reaches(t, "edge", "enforcement", 6*time.Minute, inStage(rollout.HybridEnforced))
	c.settled(t, "modern", hybrid, "")
	c.blocked(t, "classical")
	c.reaches(t, "edge", "the terminal stage", 6*time.Minute, complete(rollout.HybridEnforced))
	c.healthy(t, "modern", serving)
	t.Logf("Observe to the terminal stage: %s", time.Since(start).Round(time.Second))
}

// upstream: the backend of a gateway moves to hybrid groups by route weight.
func upstream(t *testing.T, c *cluster) {
	c.trust(t)
	c.apply(t, "upstream.yaml", nil)
	c.rolledOut(t, c.ns, "deployment/shop")
	c.clients(t, "users", "get", 2, 15, "-addr="+c.ns+".envoy-gateway-system.svc:443", "-name=shop.example.com")
	serving := c.serving(t, "users")
	c.reaches(t, "shop", "the canary", 5*time.Minute, func(p *v1alpha1.CryptoMigrationPolicy) bool {
		return p.Status.CurrentStage == rollout.HybridCanary && meta.IsStatusConditionTrue(p.Status.Conditions, rollout.CondDataPlaneProgrammed)
	})
	eventually(t, time.Minute, "requests on a canary pod", func() error {
		s, _ := c.traffic(t, "users", time.Now().Add(-10*time.Second))
		for pod := range s.Servers {
			if strings.HasPrefix(pod, "shop-valence-canary-") {
				return nil
			}
		}
		return fmt.Errorf("servers %v", s.Servers)
	})
	c.reaches(t, "shop", "the terminal stage", 8*time.Minute, complete(rollout.HybridEnforced))
	c.healthy(t, "users", serving)
	eventually(t, time.Minute, "only hybrid handshakes at the backend", func() error {
		var s v1alpha1.WorkloadCryptoSummary
		if err := c.json(&s, "workloadcryptosummaries", "-n", c.ns, "deployment-shop"); err != nil {
			return err
		}
		if g := s.Status.HandshakesByGroupClass; g == nil || g.HybridMLKEM == 0 || g.Classical > 0 {
			return fmt.Errorf("handshakes %+v", g)
		}
		return nil
	})
}

// replica: native pods go from classical TLS to hybrid groups and ML-DSA certificates.
func replica(t *testing.T, c *cluster) {
	c.trust(t)
	c.apply(t, "replica.yaml", map[string]any{"Steps": "[25, 75]"})
	c.rolledOut(t, c.ns, "deployment/shop")
	c.clients(t, "callers", "get", 2, 15, "-addr=shop."+c.ns+".svc:8443")
	serving := c.serving(t, "callers")
	c.reaches(t, "shop", "hybrid enforcement", 8*time.Minute, inStage(rollout.HybridEnforced))
	c.reaches(t, "shop", "the ML-DSA canary", 6*time.Minute, inStage(rollout.PurePQCCanary))
	c.reaches(t, "shop", "the terminal stage", 8*time.Minute, complete(rollout.PurePQCEnforced))
	c.settled(t, "callers", hybrid, mldsa)
	c.healthy(t, "callers", serving)
}

// podCertificates: pods with kubelet keys and the kernel guard. At enforcement, the guard stops a
// classical client, and the restart of the workload costs the hybrid clients no connection.
func podCertificates(t *testing.T, c *cluster) {
	c.trust(t)
	c.apply(t, "pod-certificates.yaml", nil)
	c.reaches(t, "shop", "a resolved target", time.Minute, func(p *v1alpha1.CryptoMigrationPolicy) bool { return p.Status.TargetPodSelector != nil })
	c.kubectl(t, "scale", "-n", c.ns, "deployment/shop", "--replicas=4")
	c.rolledOut(t, c.ns, "deployment/shop")
	c.clients(t, "modern", "get", 2, 15, "-addr=shop."+c.ns+".svc:8443")
	c.clients(t, "classical", "get", 1, 2, "-addr=shop."+c.ns+".svc:8443", "-groups=x25519")
	c.rolledOut(t, c.ns, "deployment/classical")
	serving := c.serving(t, "modern")
	c.acceptClassical(t, "shop")
	c.reaches(t, "shop", "enforcement", 8*time.Minute, inStage(rollout.HybridEnforced))
	c.reaches(t, "shop", "the terminal stage", 6*time.Minute, complete(rollout.HybridEnforced))
	c.settled(t, "modern", hybrid, "")
	c.blocked(t, "classical")
	c.healthy(t, "modern", serving)
}

// failingCanary: clients on every node reject the ML-DSA certificate. First the local fuse and then
// the cluster breaker ends the canary. The policy holds until the exact acknowledgement.
func failingCanary(t *testing.T, c *cluster) {
	c.trust(t)
	c.apply(t, "replica.yaml", map[string]any{"Steps": "[50]"})
	c.rolledOut(t, c.ns, "deployment/shop")
	addr := "-addr=shop." + c.ns + ".svc:8443"
	c.clients(t, "callers", "get", 2, 15, addr)
	c.clients(t, "old", "get", 0, 5, addr, "-reject-mldsa")
	c.rolledOut(t, c.ns, "deployment/callers", "daemonset/old")

	held := func(p *v1alpha1.CryptoMigrationPolicy) bool { return p.Status.Breaker.State == rollout.HoldForReview }
	trip := func(reasons ...string) {
		t.Helper()
		// The fuse can open before the first look at the stage. The acknowledgement waits for the closed breaker.
		p := c.reaches(t, "shop", "the ML-DSA canary", 12*time.Minute, func(p *v1alpha1.CryptoMigrationPolicy) bool {
			return p.Status.CurrentStage == rollout.PurePQCCanary
		})
		start := p.Status.StageEnteredAt.Time
		p = c.reaches(t, "shop", "the hold for review", 3*time.Minute, held)
		if !slices.Contains(reasons, p.Status.Breaker.Reason) {
			t.Errorf("the canary ended by %s, want %v", p.Status.Breaker.Reason, reasons)
		}
		c.settled(t, "old", hybrid, "ECDSA")
		_, lines := c.traffic(t, "old", start)
		var first, last time.Time
		failed := 0
		for _, l := range lines {
			if l.Failed == 0 {
				continue
			}
			failed += l.Failed
			if start := slices.MinFunc(l.Starts, time.Time.Compare); first.IsZero() || start.Before(first) {
				first = start
			}
			if l.LastFailure.After(last) {
				last = *l.LastFailure
			}
		}
		if failed == 0 {
			t.Fatal("no client failed, so nothing explains the trip")
		}
		t.Logf("%s: %d failed connections; from the first to the last failed client: %s", p.Status.Breaker.Reason, failed, last.Sub(first).Round(100*time.Millisecond))
		// The hold does not end by itself, and a wrong value does not end it.
		c.kubectl(t, "annotate", "-n", c.ns, "cryptomigrationpolicy/shop", rollout.AnnotationAcknowledgeTrip+"="+strconv.FormatInt(p.Status.Breaker.TrippedGeneration-1, 10), "--overwrite")
		time.Sleep(10 * time.Second)
		if p := c.policy(t, "shop"); !held(p) {
			t.Fatalf("the policy resumed on a wrong acknowledgement: %+v", p.Status.Breaker)
		}
	}
	acknowledge := func() {
		t.Helper()
		gen := c.policy(t, "shop").Status.Breaker.TrippedGeneration
		c.kubectl(t, "annotate", "-n", c.ns, "cryptomigrationpolicy/shop", rollout.AnnotationAcknowledgeTrip+"="+strconv.FormatInt(gen, 10), "--overwrite")
		c.reaches(t, "shop", "the resume", time.Minute, func(p *v1alpha1.CryptoMigrationPolicy) bool { return p.Status.Breaker.State == rollout.Closed })
	}
	trip("LocalFuse")
	// The fuse needs more prefixes than the cluster has nodes, so only the cluster breaker is left.
	c.kubectl(t, "patch", "-n", c.ns, "cryptomigrationpolicy/shop", "--type=merge", "-p", `{"spec":{"rolloutStrategy":{"localEmergencyFuseDistinctPrefixes":1000}}}`)
	acknowledge()
	trip("ClusterBound", "EwmaBound", "AbsoluteCeiling")
	c.kubectl(t, "delete", "-n", c.ns, "daemonset/old", "--wait=true")
	acknowledge()
	c.reaches(t, "shop", "the terminal stage", 8*time.Minute, complete(rollout.PurePQCEnforced))
	c.settled(t, "callers", hybrid, mldsa)
}
