// SPDX-License-Identifier: Apache-2.0

package rollout_test

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gwapiv1 "sigs.k8s.io/gateway-api/apis/v1"

	v1alpha1 "github.com/isochore/valence/api/v1alpha1"
	"github.com/isochore/valence/internal/agentsync"
	"github.com/isochore/valence/internal/featuregate"
	"github.com/isochore/valence/internal/rollout"
	agilityv1 "github.com/isochore/valence/proto/valence/agility/v1"
)

// walk drives the policy to its terminal stage and returns the visited stages and steps.
func walk(t *testing.T, p *op, key types.NamespacedName, namespaces []string, check func(*v1alpha1.CryptoMigrationPolicy)) []string {
	t.Helper()
	// A watch sees every status write, also stages that pass faster than one drive iteration.
	var mu sync.Mutex
	var seen []string
	entered := map[string]time.Time{}
	record := func(pol *v1alpha1.CryptoMigrationPolicy) {
		mu.Lock()
		defer mu.Unlock()
		if pol.Status.CurrentStage == "" {
			return
		}
		s := fmt.Sprintf("%s/%d", pol.Status.CurrentStage, pol.Status.StepIndex)
		if len(seen) == 0 || seen[len(seen)-1] != s {
			seen = append(seen, s)
		}
		if at := pol.Status.StageEnteredAt; at != nil {
			entered[pol.Status.CurrentStage] = at.Time
		}
	}
	wc, err := client.NewWithWatch(env.Admin, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	first := get(t, key)
	record(first)
	w, err := wc.Watch(context.Background(), &v1alpha1.CryptoMigrationPolicyList{}, client.InNamespace(key.Namespace),
		client.MatchingFields{"metadata.name": key.Name}, &client.ListOptions{Raw: &metav1.ListOptions{ResourceVersion: first.ResourceVersion}})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for ev := range w.ResultChan() {
			if pol, ok := ev.Object.(*v1alpha1.CryptoMigrationPolicy); ok {
				record(pol)
			}
		}
	}()
	soakStep := soakWhenProgrammed(soak)
	drive(t, p, key, namespaces, func(pol *v1alpha1.CryptoMigrationPolicy) bool {
		c := meta.FindStatusCondition(pol.Status.Conditions, rollout.CondProgressing)
		return c != nil && c.Reason == rollout.ReasonComplete
	}, func(pol *v1alpha1.CryptoMigrationPolicy) {
		if c := meta.FindStatusCondition(pol.Status.Conditions, rollout.CondDataPlaneProgrammed); c != nil && c.Status == "True" && check != nil {
			check(pol)
		}
		// The caller without evidence is the only unsynced one; give it the annotation.
		if st := pol.Status; st.CurrentStage == rollout.TrustSync && slices.Contains(st.UnsyncedTrustCallers, key.Namespace+"/late") {
			if len(st.UnsyncedTrustCallers) != 1 {
				t.Errorf("unsynced callers %v, want only %s/late", st.UnsyncedTrustCallers, key.Namespace)
			}
			annotateSynced(t, key.Namespace, "late")
		}
		soakStep(pol)
	})
	w.Stop()
	<-done
	mu.Lock()
	defer mu.Unlock()
	// The kubelets of the callers need time to write the anchors into the volumes.
	if from, to := entered[rollout.TrustSync], entered[rollout.PurePQCCanary]; !to.IsZero() && to.Sub(from) < 2*time.Minute {
		t.Errorf("PurePQCCanary started %s after TrustSync, before the anchors reached the callers", to.Sub(from))
	}
	return slices.Clone(seen)
}

func want(stages ...string) []string { return stages }

func canarySteps(stage string, n int) []string {
	var out []string
	for i := 1; i <= n; i++ {
		out = append(out, fmt.Sprintf("%s/%d", stage, i))
	}
	return out
}

func eppSpec(t *testing.T, ns, policy string) string {
	t.Helper()
	epp := &unstructured.Unstructured{}
	epp.SetAPIVersion("gateway.envoyproxy.io/v1alpha1")
	epp.SetKind("EnvoyPatchPolicy")
	if err := admin.Get(context.Background(), client.ObjectKey{Namespace: ns, Name: "valence-" + policy}, epp); err != nil {
		t.Fatal(err)
	}
	return directiveJSON(t, epp.Object["spec"])
}

func TestWalkDownstreamDualStack(t *testing.T) {
	ns := "walk-edge"
	key := gatewayFixture(t, ns, nil)
	p := startOperator(t, featuregate.Gates{featuregate.EnvoyMLDSACertificates: true}, ns)
	connectAgents(t, p)

	checked := map[string]bool{}
	seen := walk(t, p, key, []string{ns, envoyNamespace}, func(pol *v1alpha1.CryptoMigrationPolicy) {
		st := pol.Status
		spec := eppSpec(t, ns, key.Name)
		d := agents["node-a"].Directive(key)
		if d == nil || d.GetGeneration() != uint64(st.RolloutGeneration) {
			return
		}
		at := fmt.Sprintf("%s/%d", st.CurrentStage, st.StepIndex)
		checked[at] = true
		weight := st.CohortHash.WeightBps
		if d.GetCohortHash().GetCanaryWeightBps() != uint32(weight) {
			t.Errorf("%s: directive weight %d, status %d", at, d.GetCohortHash().GetCanaryWeightBps(), weight)
		}
		switch weight {
		case 0:
			if strings.Contains(spec, "consistent_hashing") {
				t.Errorf("%s: weight 0 patch keeps the canary match", at)
			}
		default:
			if !strings.Contains(spec, fmt.Sprintf(`"threshold":%d`, 10000-weight)) || !strings.Contains(spec, "valence-canary-gw-0") {
				t.Errorf("%s: patch lacks threshold %d: %s", at, 10000-weight, spec)
			}
		}
		pqcSlot := d.GetSdsPlan().GetResources()[1].GetSlot() == agilityv1.CredentialSlot_CREDENTIAL_SLOT_PQC
		if wantPQC := st.CurrentStage == rollout.PurePQCCanary || st.CurrentStage == rollout.PurePQCEnforced; pqcSlot != wantPQC {
			t.Errorf("%s: canary slot PQC %v, want %v", at, pqcSlot, wantPQC)
		}
		enforced := st.CurrentStage == rollout.HybridEnforced || st.CurrentStage == rollout.TrustSync || st.CurrentStage == rollout.PurePQCEnforced
		if enforced && (!strings.Contains(spec, "TLSv1_3") || !strings.Contains(spec, "valence-exempt-gw-0-0") || !strings.Contains(spec, "/stek")) {
			t.Errorf("%s: enforced ProxyReject patch lacks TLSv1_3, the exemption chain or the STEK", at)
		}
		if enforced && (d.GetStekRing().GetActive() == nil || st.ActiveStekEpoch == 0) {
			t.Errorf("%s: no STEK ring in the directive", at)
		}
	})
	expected := slices.Concat(want("Observe/0", "PreFlight/0"), canarySteps("HybridCanary", 4),
		want("HybridEnforced/0", "TrustSync/0"), canarySteps("PurePQCCanary", 4), want("PurePQCEnforced/0"))
	if !slices.Equal(seen, expected) {
		t.Fatalf("stages %v\nwant %v", seen, expected)
	}
	for _, s := range []string{"HybridCanary/2", "HybridEnforced/0", "TrustSync/0", "PurePQCCanary/4", "PurePQCEnforced/0"} {
		if !checked[s] {
			t.Errorf("data plane of %s was not checked", s)
		}
	}
	pol := get(t, key)
	for _, c := range pol.Status.Conditions {
		if strings.HasPrefix(c.Type, "PreFlight") && c.Status != "True" {
			t.Errorf("condition %s=%s %s", c.Type, c.Status, c.Reason)
		}
	}
	if pol.Status.WorkloadSummaryRef == "" || pol.Status.MinObservedPathMssBytes != 1400 || len(pol.Status.BlockingLegacyPeers) != 1 ||
		pol.Status.ObservedPqcHandshakeRatio != "0.400" {
		t.Errorf("summary fields not copied: %+v", pol.Status)
	}
}

func annotateSynced(t *testing.T, ns, pod string) {
	t.Helper()
	patch := fmt.Sprintf(`{"metadata":{"annotations":{%q:%q}}}`, rollout.AnnotationTrustSynced, rollout.BundleDigest(kube.Issuers["pqc-ca"].PEM))
	obj := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: pod}}
	if err := admin.Patch(context.Background(), obj, client.RawPatch(types.MergePatchType, []byte(patch))); err != nil {
		t.Fatal(err)
	}
}

func TestWalkUpstreamClassical(t *testing.T) {
	ns := "walk-upstream"
	key := deploymentFixture(t, ns, 4, func(p *v1alpha1.CryptoMigrationPolicy) {
		p.Spec.RolloutStrategy.CanaryStepsPercent = []int32{10, 50, 98}
		p.Spec.RolloutStrategy.RequirePreFlightChecks = ptr.To(false)
	})
	p := startOperator(t, nil, ns)
	connectAgents(t, p)
	weighted := false
	kube.Observe = func(ctx context.Context, o client.Object) {
		var rt gwapiv1.HTTPRoute
		if o.GetNamespace() != ns || o.GetName() != "shop-valence-canary" || admin.Get(ctx, client.ObjectKey{Namespace: ns, Name: "shop"}, &rt) != nil {
			return
		}
		for _, ref := range rt.Spec.Rules[0].BackendRefs {
			if string(ref.Name) != o.GetName() || *ref.Weight == 0 {
				continue
			}
			weighted = true
			switch canary := o.(type) {
			case *appsv1.Deployment:
				if canary.Status.AvailableReplicas == 0 || *canary.Spec.Replicas == 0 {
					t.Errorf("the route sends %d percent to a canary with %d of %d pods available", *ref.Weight, canary.Status.AvailableReplicas, *canary.Spec.Replicas)
				}
			case *discoveryv1.EndpointSlice:
				if len(canary.Endpoints) == 0 {
					t.Errorf("the route sends %d percent to a canary Service without endpoints", *ref.Weight)
				}
			}
		}
	}
	t.Cleanup(func() { kube.Observe = nil })
	checked := map[string]bool{}
	seen := walk(t, p, key, []string{ns}, func(pol *v1alpha1.CryptoMigrationPolicy) {
		st := pol.Status
		at := fmt.Sprintf("%s/%d", st.CurrentStage, st.StepIndex)
		var rt gwapiv1.HTTPRoute
		var target, canary appsv1.Deployment
		if err := admin.Get(context.Background(), client.ObjectKey{Namespace: ns, Name: "shop"}, &rt); err != nil {
			t.Fatal(err)
		}
		if err := admin.Get(context.Background(), client.ObjectKey{Namespace: ns, Name: "shop"}, &target); err != nil {
			t.Fatal(err)
		}
		_ = admin.Get(context.Background(), client.ObjectKey{Namespace: ns, Name: "shop-valence-canary"}, &canary)
		refs := rt.Spec.Rules[0].BackendRefs
		pct := st.CohortHash.WeightBps / 100
		split := st.CurrentStage == rollout.HybridCanary
		checkSplit(t, ns, at, split)
		switch st.CurrentStage {
		case rollout.HybridCanary:
			c := (4*pct + 99) / 100
			if len(refs) != 2 || *refs[0].Weight != 100-pct || *refs[1].Weight != pct || string(refs[1].Name) != "shop-valence-canary" {
				t.Errorf("%s: backendRefs %s", at, directiveJSON(t, refs))
			}
			// The target keeps all replicas; the canary adds its own.
			if *canary.Spec.Replicas != c || *target.Spec.Replicas != 4 {
				t.Errorf("%s: canary %d target %d, want %d and 4", at, *canary.Spec.Replicas, *target.Spec.Replicas, c)
			}
		case rollout.HybridEnforced:
			if len(refs) != 1 || *refs[0].Weight != 1 {
				t.Errorf("%s: backendRefs %s", at, directiveJSON(t, refs))
			}
			if *canary.Spec.Replicas != 0 || *target.Spec.Replicas != 4 || target.Spec.Template.Annotations[rollout.AnnotationRestartedAt] == "" {
				t.Errorf("%s: canary %d target %d restart %q", at, *canary.Spec.Replicas, *target.Spec.Replicas, target.Spec.Template.Annotations[rollout.AnnotationRestartedAt])
			}
		}
		checked[at] = true
	})
	if !weighted {
		t.Error("the test never saw a canary weight")
	}
	expected := slices.Concat(want("Observe/0", "PreFlight/0"), canarySteps("HybridCanary", 3), want("HybridEnforced/0"))
	if !slices.Equal(seen, expected) {
		t.Fatalf("stages %v\nwant %v", seen, expected)
	}
	for _, s := range []string{"HybridCanary/1", "HybridCanary/2", "HybridCanary/3", "HybridEnforced/0"} {
		if !checked[s] {
			t.Errorf("data plane of %s was not checked", s)
		}
	}
	pol := get(t, key)
	if c := meta.FindStatusCondition(pol.Status.Conditions, "PreFlightCredentialReload"); c == nil || c.Status != "Unknown" {
		t.Errorf("CredentialReload %+v, want Unknown and reported", c)
	}
	if c := meta.FindStatusCondition(pol.Status.Conditions, rollout.CondSessionTickets); c == nil || c.Status != "True" {
		t.Errorf("SessionTicketsNotManaged %+v", c)
	}
}

// checkSplit checks the baseline Service of UpstreamBackendWeighted: during a
// canary stage it selects only baseline pods, never zero pods, and outside it
// the Service and the target template are back to their own form.
func checkSplit(t *testing.T, ns, at string, split bool) {
	t.Helper()
	var svc corev1.Service
	var target appsv1.Deployment
	if err := admin.Get(context.Background(), client.ObjectKey{Namespace: ns, Name: "shop"}, &svc); err != nil {
		t.Fatal(err)
	}
	if err := admin.Get(context.Background(), client.ObjectKey{Namespace: ns, Name: "shop"}, &target); err != nil {
		t.Fatal(err)
	}
	narrowed := svc.Spec.Selector[rollout.LabelCohort] == "baseline"
	if narrowed != split || (target.Spec.Template.Labels[rollout.LabelCohort] == "baseline") != split {
		t.Errorf("%s: Service selector %v, template labels %v, want split %v", at, svc.Spec.Selector, target.Spec.Template.Labels, split)
	}
	var pods corev1.PodList
	if err := admin.List(context.Background(), &pods, client.InNamespace(ns), client.MatchingLabels(svc.Spec.Selector)); err != nil {
		t.Fatal(err)
	}
	live := 0
	for _, p := range pods.Items {
		if p.Labels[rollout.LabelCohort] == "canary" && split {
			t.Errorf("%s: the baseline Service selects canary pod %s", at, p.Name)
		}
		if p.DeletionTimestamp == nil {
			live++
		}
	}
	if live == 0 {
		t.Errorf("%s: the baseline Service selects no pod", at)
	}
}

func TestWalkReplicaPureMLDSA(t *testing.T) {
	ns := "walk-replica"
	key := deploymentFixture(t, ns, 3, func(p *v1alpha1.CryptoMigrationPolicy) {
		p.Spec.RolloutStrategy.ExecutionMode = "ReplicaCanary"
		p.Spec.TargetProfile = v1alpha1.TargetCryptoProfileSpec{CertificateStrategy: "PureMLDSA", TargetSignatureAlgorithm: "ML-DSA-44"}
		p.Spec.CredentialBindings.DeliveryMode = "ControlPlanePodCertificateRequest"
		p.Spec.CredentialBindings.PqcIssuerRef = issuer("pqc-ca")
	})
	p := startOperator(t, featuregate.Gates{featuregate.PodCertificateMLDSA: true}, ns)
	connectAgents(t, p)
	seen := walk(t, p, key, []string{ns}, func(pol *v1alpha1.CryptoMigrationPolicy) {
		st := pol.Status
		var target, canary appsv1.Deployment
		_ = admin.Get(context.Background(), client.ObjectKey{Namespace: ns, Name: "shop"}, &target)
		_ = admin.Get(context.Background(), client.ObjectKey{Namespace: ns, Name: "shop-valence-canary"}, &canary)
		if st.CurrentStage == rollout.HybridCanary || st.CurrentStage == rollout.PurePQCCanary {
			// One target pod stays, also at 98 percent of 3.
			c := min((3*(st.CohortHash.WeightBps/100)+99)/100, 2)
			if canary.Spec.Replicas == nil || *canary.Spec.Replicas != c || *target.Spec.Replicas != 3-c {
				t.Errorf("%s/%d: canary %v target %d, want %d", st.CurrentStage, st.StepIndex, canary.Spec.Replicas, *target.Spec.Replicas, c)
			}
		}
	})
	expected := slices.Concat(want("Observe/0", "PreFlight/0"), canarySteps("HybridCanary", 4),
		want("HybridEnforced/0", "TrustSync/0"), canarySteps("PurePQCCanary", 4), want("PurePQCEnforced/0"))
	if !slices.Equal(seen, expected) {
		t.Fatalf("stages %v\nwant %v", seen, expected)
	}

	// The webhook marks the pods of an enforced stage as canary. Without the policy they are not.
	podsOf := func() []corev1.Pod {
		var pods corev1.PodList
		if err := admin.List(context.Background(), &pods, client.InNamespace(ns), client.MatchingLabels{"app": "shop"}); err != nil {
			t.Fatal(err)
		}
		return pods.Items
	}
	for _, pod := range podsOf() {
		patch := fmt.Sprintf(`{"metadata":{"labels":{%q:"canary"}}}`, rollout.LabelCohort)
		if err := admin.Patch(context.Background(), &pod, client.RawPatch(types.MergePatchType, []byte(patch))); err != nil {
			t.Fatal(err)
		}
	}
	if err := admin.Delete(context.Background(), get(t, key)); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, 60*time.Second, func() bool {
		_ = kube.Settle(context.Background(), ns)
		var c v1alpha1.CryptoMigrationPolicy
		return apierrors.IsNotFound(admin.Get(context.Background(), key, &c))
	})
	pods := podsOf()
	if len(pods) != 3 {
		t.Errorf("%d pods after the deletion, want 3", len(pods))
	}
	for _, pod := range pods {
		if c, ok := pod.Labels[rollout.LabelCohort]; ok {
			t.Errorf("pod %s still has cohort %q", pod.Name, c)
		}
	}
}

// A cluster that has no ML-DSA pod keys must stop the policy before a canary
// proves a classical certificate.
func TestPodKeyTypeUnsupported(t *testing.T) {
	ns := "no-mldsa-keys"
	key := deploymentFixture(t, ns, 2, func(p *v1alpha1.CryptoMigrationPolicy) {
		p.Spec.RolloutStrategy.ExecutionMode = "ReplicaCanary"
		p.Spec.TargetProfile = v1alpha1.TargetCryptoProfileSpec{CertificateStrategy: "PureMLDSA", TargetSignatureAlgorithm: "ML-DSA-65"}
		p.Spec.CredentialBindings.DeliveryMode = "ControlPlanePodCertificateRequest"
		p.Spec.CredentialBindings.PqcIssuerRef = issuer("pqc-ca")
	})
	noMLDSAPodKeys.Store(true)
	t.Cleanup(func() { noMLDSAPodKeys.Store(false) })
	p := startOperator(t, featuregate.Gates{featuregate.PodCertificateMLDSA: true})
	connectAgents(t, p)
	holds(t, p, key, []string{ns}, rollout.PreFlight, "PreFlightFeatureGates", "PodCertificateKeyUnsupported", "MLDSA65")
}

// certificateRequests counts the CertificateRequests in ns.
func certificateRequests(t *testing.T, ns string) int {
	t.Helper()
	list := &unstructured.UnstructuredList{}
	list.SetGroupVersionKind(agentsync.CertificateRequestGVK.GroupVersion().WithKind("CertificateRequestList"))
	if err := admin.List(context.Background(), list, client.InNamespace(ns)); err != nil {
		t.Fatal(err)
	}
	return len(list.Items)
}

func existingCertificate(p *v1alpha1.CryptoMigrationPolicy) {
	p.Spec.TargetProfile = v1alpha1.TargetCryptoProfileSpec{CertificateStrategy: "ClassicalCertWithHybridKEM"}
	p.Spec.CredentialBindings = v1alpha1.CredentialBindingsSpec{DeliveryMode: rollout.ExistingCertificate}
}

func TestWalkGatewayWithExistingCertificate(t *testing.T) {
	ctx := context.Background()
	ns := "walk-own-cert"
	key := gatewayFixture(t, ns, existingCertificate)
	nss := []string{ns, envoyNamespace}
	p := startOperator(t, nil)
	connectAgents(t, p)

	// The Envoy pods have no volume for the telemetry client certificate yet.
	soakStep := soakWhenProgrammed(soak)
	drive(t, p, key, nss, func(pol *v1alpha1.CryptoMigrationPolicy) bool {
		c := meta.FindStatusCondition(pol.Status.Conditions, "PreFlightCredentialDelivery")
		return c != nil && c.Status == "False" && c.Reason == "TelemetryVolumeMissing"
	}, soakStep)
	var pods corev1.PodList
	if err := admin.List(ctx, &pods, client.InNamespace(envoyNamespace), client.MatchingLabels{"gateway.envoyproxy.io/owning-gateway-namespace": ns}); err != nil {
		t.Fatal(err)
	}
	for i := range pods.Items {
		old := &pods.Items[i]
		if err := admin.Delete(ctx, old, client.GracePeriodSeconds(0)); err != nil {
			t.Fatal(err)
		}
		create(t, &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: old.Namespace, Name: old.Name + "-new", Labels: old.Labels, OwnerReferences: old.OwnerReferences},
			Spec: corev1.PodSpec{NodeName: old.Spec.NodeName, Containers: container(), Volumes: []corev1.Volume{{Name: "valence", VolumeSource: corev1.VolumeSource{CSI: &corev1.CSIVolumeSource{
				Driver: rollout.CSIDriver, VolumeAttributes: map[string]string{"mode": "telemetry", "policy": ns + "/" + key.Name},
			}}}}},
		})
	}

	canary := false
	walk(t, p, key, nss, func(pol *v1alpha1.CryptoMigrationPolicy) {
		spec := eppSpec(t, ns, key.Name)
		if strings.Contains(spec, "valence/"+ns+"/") || strings.Contains(spec, "session_ticket_keys") {
			t.Errorf("%s: the patch names a secret of the policy: %s", pol.Status.CurrentStage, spec)
		}
		canary = canary || (strings.Contains(spec, "consistent_hashing") && strings.Contains(spec, "X25519MLKEM768"))
		if d := agents["node-a"].Directive(key); d.GetSdsPlan() != nil || d.GetStekRing() != nil {
			t.Errorf("%s: the directive has credentials: %v", pol.Status.CurrentStage, d)
		}
	})
	pol := get(t, key)
	if !canary || pol.Status.CurrentStage != rollout.HybridEnforced || !meta.IsStatusConditionTrue(pol.Status.Conditions, rollout.CondSessionTickets) {
		t.Fatalf("canary %v, status %+v", canary, pol.Status)
	}
	for _, name := range []string{"CertificateIssuance", "QuicAmplification", "KeyUsage"} {
		if c := meta.FindStatusCondition(pol.Status.Conditions, "PreFlight"+name); c == nil || c.Reason != "NotApplicable" {
			t.Errorf("PreFlight%s %+v", name, c)
		}
	}
	if n := certificateRequests(t, ns); n != 0 {
		t.Errorf("%d CertificateRequests for a policy that keeps its certificate", n)
	}

	// The next migration of the same listener moves the certificates.
	patch := `{"spec":{"credentialBindings":{"deliveryMode":"EnvoySds","classicalFallbackIssuerRef":{"name":"classical-ca"}}}}`
	if err := admin.Patch(ctx, pol, client.RawPatch(types.MergePatchType, []byte(patch))); err != nil {
		t.Fatal(err)
	}
	pol = drive(t, p, key, nss, func(pol *v1alpha1.CryptoMigrationPolicy) bool {
		d := agents["node-a"].Directive(key)
		return d.GetSdsPlan() != nil && d.GetGeneration() == uint64(pol.Status.RolloutGeneration) &&
			meta.IsStatusConditionTrue(pol.Status.Conditions, rollout.CondDataPlaneProgrammed)
	}, nil)
	if c := meta.FindStatusCondition(pol.Status.Conditions, rollout.CondSessionTickets); c != nil {
		t.Errorf("the operator manages the session tickets now: %+v", c)
	}
	if spec := eppSpec(t, ns, key.Name); pol.Status.CurrentStage != rollout.HybridEnforced || !strings.Contains(spec, "valence/"+ns+"/gw/canary") || !strings.Contains(spec, "X25519MLKEM768") {
		t.Fatalf("stage %s, patch %s", pol.Status.CurrentStage, spec)
	}
}

func TestWalkPodsWithExistingCertificate(t *testing.T) {
	ns := "walk-own-pods"
	key := deploymentFixture(t, ns, 4, func(p *v1alpha1.CryptoMigrationPolicy) {
		existingCertificate(p)
		p.Spec.RolloutStrategy.ExecutionMode = rollout.Replica
	})
	p := startOperator(t, nil)
	connectAgents(t, p)
	seen := walk(t, p, key, []string{ns}, func(pol *v1alpha1.CryptoMigrationPolicy) {
		for _, n := range nodes {
			if d := agents[n].Directive(key); d.GetSdsPlan() != nil || d.GetStekRing() != nil {
				t.Errorf("%s: the directive has credentials: %v", pol.Status.CurrentStage, d)
			}
		}
	})
	if want := slices.Concat(want("Observe/0", "PreFlight/0"), canarySteps("HybridCanary", 4), want("HybridEnforced/0")); !slices.Equal(seen, want) {
		t.Fatalf("stages %v\nwant %v", seen, want)
	}
	for _, c := range get(t, key).Status.Conditions {
		if strings.HasPrefix(c.Type, "PreFlight") && c.Status != "True" {
			t.Errorf("condition %s=%s %s", c.Type, c.Status, c.Reason)
		}
	}
	if n := certificateRequests(t, ns); n != 0 {
		t.Errorf("%d CertificateRequests for a policy that keeps its certificate", n)
	}

	// A second policy finds no canary Deployment, but the operator still owns the replicas of the target.
	ctx := context.Background()
	old := get(t, key)
	if err := admin.Delete(ctx, old); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, 60*time.Second, func() bool {
		_ = kube.Settle(ctx, ns)
		return apierrors.IsNotFound(admin.Get(ctx, key, &v1alpha1.CryptoMigrationPolicy{}))
	})
	canary := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "shop-valence-canary"}}
	if err := admin.Delete(ctx, canary); err != nil {
		t.Fatal(err)
	}
	create(t, &v1alpha1.CryptoMigrationPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: key.Name}, Spec: old.Spec})
	waitUntil(t, 60*time.Second, func() bool {
		_ = kube.Settle(ctx, ns)
		return meta.IsStatusConditionTrue(get(t, key).Status.Conditions, rollout.CondDataPlaneProgrammed)
	})
	var target appsv1.Deployment
	if err := admin.Get(ctx, client.ObjectKey{Namespace: ns, Name: "shop"}, &target); err != nil {
		t.Fatal(err)
	}
	if *target.Spec.Replicas != 4 {
		t.Errorf("%d replicas with a second policy, want 4", *target.Spec.Replicas)
	}

	// The engine can still close a window of the deleted policy, which had more generations.
	waitUntil(t, 30*time.Second, func() bool { return engine.Watchers(key) == 1 })
	late := uint64(old.Status.RolloutGeneration)
	engine.Send(key, late, fakeClock.Now(), &agilityv1.CohortCounts{Handshakes: 1}, &agilityv1.CohortCounts{})
	if again := walk(t, p, key, []string{ns}, nil); !slices.Equal(again, seen) {
		t.Errorf("stages of the second policy %v\nwant %v", again, seen)
	}
}
