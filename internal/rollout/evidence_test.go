// SPDX-License-Identifier: Apache-2.0

package rollout_test

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1alpha1 "github.com/isochore/epitaxy/api/v1alpha1"
	"github.com/isochore/epitaxy/internal/featuregate"
	"github.com/isochore/epitaxy/internal/rollout"
	agilityv1 "github.com/isochore/epitaxy/proto/epitaxy/agility/v1"
)

// A step completes only on breaker evidence. Soak time alone never advances it.
func TestStepNeedsEvidence(t *testing.T) {
	ns := "evidence-edge"
	nss := []string{ns, envoyNamespace}
	key := gatewayFixture(t, ns, nil)
	p := startOperator(t, featuregate.Gates{featuregate.EnvoyMLDSACertificates: true})
	connectAgents(t, p)
	reach(t, p, key, nss, rollout.HybridCanary, 1)

	for _, tc := range []struct {
		name, want string
		starve     func() func()
	}{
		{"no canary traffic", "0 of 500 canary handshakes, verdict NotEnoughData", func() func() {
			old := canaryWindow
			canaryWindow = func() *agilityv1.CohortCounts { return &agilityv1.CohortCounts{} }
			return func() { canaryWindow = old }
		}},
		{"Envoy silently lacks the canary chain", "0 of 500 on the Envoy canary chain", func() func() {
			engine.NoProxyEvidence.Store(true)
			return func() { engine.NoProxyEvidence.Store(false) }
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The soak starts when the step is programmed; move the clock only after that.
			step := get(t, key).Status.StepIndex
			reach(t, p, key, nss, rollout.HybridCanary, step)
			restore := sync.OnceFunc(tc.starve())
			defer restore()
			var pol *v1alpha1.CryptoMigrationPolicy
			for range 5 {
				fakeClock.Step(10 * soak)
				pol = drive(t, p, key, nss, func(pol *v1alpha1.CryptoMigrationPolicy) bool {
					c := meta.FindStatusCondition(pol.Status.Conditions, rollout.CondProgressing)
					return c != nil && c.Reason == rollout.ReasonInsufficientSamples && strings.Contains(c.Message, tc.want)
				}, nil)
			}
			if pol.Status.StepIndex != step || pol.Status.CurrentStage != rollout.HybridCanary {
				t.Fatalf("advanced to %s/%d without evidence", pol.Status.CurrentStage, pol.Status.StepIndex)
			}
			restore()
			// With evidence the soaked step completes at once.
			drive(t, p, key, nss, stageIs(rollout.HybridCanary, step+1), nil)
		})
	}
}

// PreFlight reads the engine evidence of the WorkloadCryptoSummary.
func TestPreFlightEvidenceFromSummaries(t *testing.T) {
	ns := "evidence-summary"
	key := deploymentFixture(t, ns, 2, func(p *v1alpha1.CryptoMigrationPolicy) {
		p.Spec.RolloutStrategy.ExecutionMode = "ReplicaCanary"
		p.Spec.TargetProfile = v1alpha1.TargetCryptoProfileSpec{CertificateStrategy: "PureMLDSA", TargetSignatureAlgorithm: "ML-DSA-65"}
		p.Spec.CredentialBindings.PqcIssuerRef = issuer("pqc-ca")
		p.Spec.DowngradeProtection.Mode = "SocketReset"
	})
	nss := []string{ns}
	p := startOperator(t, nil)
	connectAgents(t, p)
	// CredentialReload has no evidence yet, so the policy stays in PreFlight while the summary changes.
	reach(t, p, key, nss, rollout.PreFlight, 0)
	for _, tc := range []struct {
		name   string
		mutate func(*v1alpha1.WorkloadCryptoSummaryStatus)
		check  string
		status metav1.ConditionStatus
		reason string
	}{
		{"no MSS percentile", func(s *v1alpha1.WorkloadCryptoSummaryStatus) { s.PathMssP1Bytes = 0 }, "PathMss", "Unknown", "NoTelemetry"},
		{"low MSS percentile", func(s *v1alpha1.WorkloadCryptoSummaryStatus) { s.PathMssP1Bytes = 1280 }, "PathMss", "False", "PathMssBelowMinimum"},
		{"retransmissions above the ratio", func(s *v1alpha1.WorkloadCryptoSummaryStatus) { s.PathMssP1Bytes, s.HandshakeRetransPerMille = 1400, 21 }, "PathMss", "False", "HandshakeRetransmissions"},
		{"retransmissions at the ratio", func(s *v1alpha1.WorkloadCryptoSummaryStatus) { s.HandshakeRetransPerMille = 20 }, "PathMss", "True", "Passed"},
		{"guard failed on a node", func(s *v1alpha1.WorkloadCryptoSummaryStatus) {
			s.KernelGuard = &v1alpha1.KernelGuardStatus{PassedNodes: 1, FailedNodes: []string{"node-b"}}
		}, "KernelGuard", "False", "KernelGuardUnsupported"},
		{"guard not reported", func(s *v1alpha1.WorkloadCryptoSummaryStatus) {
			s.KernelGuard = &v1alpha1.KernelGuardStatus{PassedNodes: 1, UnreportedNodes: []string{"node-b"}}
		}, "KernelGuard", "Unknown", "NodesNotReported"},
		{"guard passed", func(s *v1alpha1.WorkloadCryptoSummaryStatus) {
			s.KernelGuard = &v1alpha1.KernelGuardStatus{PassedNodes: 2}
		}, "KernelGuard", "True", "Passed"},
		// An ML-DSA-65 chain with CertificateVerify exceeds three times one 1,200-byte Initial.
		{"QUIC listener without Retry", func(s *v1alpha1.WorkloadCryptoSummaryStatus) {
			s.HasQuicListener, s.QuicServerHandshakes, s.QuicRetries = true, 100, 0
		}, "QuicAmplification", "False", "AmplificationLimitExceeded"},
		{"QUIC listener with Retry", func(s *v1alpha1.WorkloadCryptoSummaryStatus) {
			s.HasQuicListener, s.QuicServerHandshakes, s.QuicRetries = true, 100, 95
		}, "QuicAmplification", "True", "Passed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var wcs v1alpha1.WorkloadCryptoSummary
			if err := admin.Get(context.Background(), client.ObjectKey{Namespace: ns, Name: "deployment-shop"}, &wcs); err != nil {
				t.Fatal(err)
			}
			tc.mutate(&wcs.Status)
			if err := admin.Status().Update(context.Background(), &wcs); err != nil {
				t.Fatal(err)
			}
			drive(t, p, key, nss, func(pol *v1alpha1.CryptoMigrationPolicy) bool {
				c := meta.FindStatusCondition(pol.Status.Conditions, "PreFlight"+tc.check)
				return c != nil && c.Status == tc.status && c.Reason == tc.reason
			}, func(*v1alpha1.CryptoMigrationPolicy) { fakeClock.Step(time.Minute) })
		})
	}
}

// Pod bindings are outside the generation:
// a pod change sends new bindings and no new directive, and a hello gets the
// bindings before the directives.
func TestPodChangeKeepsGeneration(t *testing.T) {
	ns := "bindings-edge"
	nss := []string{ns, envoyNamespace}
	key := gatewayFixture(t, ns, nil)
	p := startOperator(t, featuregate.Gates{featuregate.EnvoyMLDSACertificates: true})
	connectAgents(t, p)
	before := reach(t, p, key, nss, rollout.HybridCanary, 1)
	b := agents["node-a"].Bindings(key)
	if len(b.GetPods()) != 1 || b.GetPods()[0].GetSpiffeId() != "spiffe://cluster.local/ns/envoy-gateway-system/sa/default" ||
		len(b.GetPods()[0].GetDnsNames()) != 1 || b.GetPods()[0].GetDnsNames()[0] != "pay."+ns+".example" {
		t.Fatalf("bindings %v", b)
	}

	labels := map[string]string{"gateway.envoyproxy.io/owning-gateway-name": "edge", "gateway.envoyproxy.io/owning-gateway-namespace": ns}
	spec := corev1.PodSpec{NodeName: "node-a", Containers: container()}
	namespace(t, ns+"-attacker")
	extra := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: envoyNamespace, Name: "envoy-" + ns + "-extra", Labels: labels}, Spec: spec}
	create(t,
		&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: ns + "-attacker", Name: "not-envoy", Labels: labels}, Spec: spec},
		&corev1.Pod{ObjectMeta: metav1.ObjectMeta{
			Namespace: envoyNamespace, Name: "mirror-" + ns, Labels: labels, Annotations: map[string]string{corev1.MirrorPodAnnotationKey: "0"},
		}, Spec: spec},
		extra,
	)
	if !waitUntil(t, 20*time.Second, func() bool { return len(agents["node-a"].Bindings(key).GetPods()) == 2 }) {
		t.Fatal("the new pod got no binding")
	}
	if err := admin.Delete(context.Background(), extra, client.GracePeriodSeconds(0)); err != nil {
		t.Fatal(err)
	}
	if !waitUntil(t, 20*time.Second, func() bool { return len(agents["node-a"].Bindings(key).GetPods()) == 1 }) {
		t.Fatal("the deleted pod keeps its binding")
	}
	if after := programmed(t, p, key, nss); after.Status.RolloutGeneration != before.Status.RolloutGeneration {
		t.Fatalf("a pod change moved the generation from %d to %d", before.Status.RolloutGeneration, after.Status.RolloutGeneration)
	}

	if err := agents["node-a"].Connect(context.Background(), p.addr, filepath.Join(tlsDir, "ca.crt")); err != nil { // a new stream and hello
		t.Fatal(err)
	}
	// The agent also gets the policies of earlier tests, which may still change.
	ours := func() []string {
		return slices.DeleteFunc(agents["node-a"].Order(), func(m string) bool { return !strings.HasSuffix(m, " "+key.String()) })
	}
	want := []string{"bindings " + key.String(), "directive " + key.String()}
	if !waitUntil(t, 10*time.Second, func() bool { return len(ours()) >= len(want) }) || !slices.Equal(ours(), want) {
		t.Fatalf("after a hello the agent got %v, want %v", ours(), want)
	}
}

// PreFlight check CredentialReload reads the CredentialReload reports of the agents.
func TestCredentialReloadEvidence(t *testing.T) {
	ns := "reload"
	nss := []string{ns}
	key := deploymentFixture(t, ns, 2, func(p *v1alpha1.CryptoMigrationPolicy) { p.Spec.RolloutStrategy.ExecutionMode = "ReplicaCanary" })
	// No MSS evidence keeps the policy in PreFlight while the reload reports change.
	var wcs v1alpha1.WorkloadCryptoSummary
	if err := admin.Get(context.Background(), client.ObjectKey{Namespace: ns, Name: "deployment-shop"}, &wcs); err != nil {
		t.Fatal(err)
	}
	wcs.Status.PathMssP1Bytes = 0
	if err := admin.Status().Update(context.Background(), &wcs); err != nil {
		t.Fatal(err)
	}
	p := startOperator(t, nil)
	connectAgents(t, p)
	pol := reach(t, p, key, nss, rollout.PreFlight, 0)
	gen := uint64(pol.Status.StageGeneration)
	want := func(status metav1.ConditionStatus, reason string) {
		t.Helper()
		drive(t, p, key, nss, func(pol *v1alpha1.CryptoMigrationPolicy) bool {
			c := meta.FindStatusCondition(pol.Status.Conditions, "PreFlightCredentialReload")
			return c != nil && c.Status == status && c.Reason == reason
		}, nil)
	}
	want("Unknown", "Pending")
	now := time.Now()
	report := func(opened *time.Time) {
		for _, n := range nodes {
			for _, b := range agents[n].Bindings(key).GetPods() {
				if err := agents[n].SendReload(key, gen, b.GetPodUid(), opened); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	report(&now)
	want("True", "Passed")
	report(nil)
	want("False", "CredentialNotReloaded")
}

// A trip in UpstreamBackendWeighted restores the Service and the target, and deletion restores them too.
func TestUpstreamRollbackRestores(t *testing.T) {
	ns := "upstream-rollback"
	nss := []string{ns}
	key := deploymentFixture(t, ns, 4, func(p *v1alpha1.CryptoMigrationPolicy) {
		p.Spec.RolloutStrategy.RequirePreFlightChecks = ptr.To(false)
	})
	// A kubelet can keep such a pod, so the end of the canary must not wait for it.
	create(t, &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
		Namespace: ns, Name: "mirror", Annotations: map[string]string{corev1.MirrorPodAnnotationKey: "0"},
		Labels: map[string]string{rollout.LabelCohort: "canary", rollout.LabelCanaryOf: "shop"},
	}, Spec: corev1.PodSpec{NodeName: "node-a", Containers: container()}})
	p := startOperator(t, nil)
	connectAgents(t, p)
	pol := reach(t, p, key, nss, rollout.HybridCanary, 1)
	checkSplit(t, ns, "HybridCanary/1", true)
	engine.Send(key, uint64(pol.Status.RolloutGeneration), fakeClock.Now(), &agilityv1.CohortCounts{Handshakes: 1000}, &agilityv1.CohortCounts{Handshakes: 1000, Failures: 300})
	drive(t, p, key, nss, func(pol *v1alpha1.CryptoMigrationPolicy) bool {
		return pol.Status.Breaker.State == rollout.HoldForReview
	}, nil)
	checkSplit(t, ns, "HoldForReview", false)
	annotate(t, key, fmt.Sprint(pol.Status.RolloutGeneration))
	reach(t, p, key, nss, rollout.HybridCanary, 1)
	checkSplit(t, ns, "resumed", true)

	if err := admin.Delete(context.Background(), get(t, key)); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, 60*time.Second, func() bool {
		_ = kube.Settle(context.Background(), nss...)
		var c v1alpha1.CryptoMigrationPolicy
		return apierrors.IsNotFound(admin.Get(context.Background(), key, &c))
	})
	checkSplit(t, ns, "deleted", false)
}
