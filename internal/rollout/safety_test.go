// SPDX-License-Identifier: Apache-2.0

package rollout_test

import (
	"context"
	"strings"
	"testing"
	"time"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gwapiv1 "sigs.k8s.io/gateway-api/apis/v1"

	v1alpha1 "github.com/isochore/valence/api/v1alpha1"
	"github.com/isochore/valence/internal/admission"
	"github.com/isochore/valence/internal/featuregate"
	"github.com/isochore/valence/internal/rollout"
	agilityv1 "github.com/isochore/valence/proto/valence/agility/v1"
)

// holds waits for a condition while the soak passes again and again, and
// checks that the policy is still in stage.
func holds(t *testing.T, p *op, key types.NamespacedName, nss []string, stage, condition, reason, message string) *v1alpha1.CryptoMigrationPolicy {
	t.Helper()
	for range 3 {
		drive(t, p, key, nss, func(pol *v1alpha1.CryptoMigrationPolicy) bool {
			c := meta.FindStatusCondition(pol.Status.Conditions, condition)
			return pol.Status.CurrentStage == stage && c != nil && c.Reason == reason && strings.Contains(c.Message, message)
		}, soakWhenProgrammed(soak))
		fakeClock.Step(2 * soak)
	}
	pol := get(t, key)
	if pol.Status.CurrentStage != stage {
		t.Fatalf("the policy left %s for %s", stage, pol.Status.CurrentStage)
	}
	return pol
}

func patchPolicy(t *testing.T, key types.NamespacedName, patch string) {
	t.Helper()
	if err := admin.Patch(context.Background(), &v1alpha1.CryptoMigrationPolicy{ObjectMeta: objectMeta(key)}, client.RawPatch(types.MergePatchType, []byte(patch))); err != nil {
		t.Fatal(err)
	}
}

func window(t *testing.T, c *agilityv1.CohortCounts) {
	t.Helper()
	old := canaryWindow
	canaryWindow = func() *agilityv1.CohortCounts { return c }
	t.Cleanup(func() { canaryWindow = old })
}

// A workload that ignores the injected groups completes handshakes without a
// failure, so only the group evidence stops it, before enforcement cuts its callers off.
func TestIgnoredGroupsStopBeforeEnforcement(t *testing.T) {
	ns := "ignores-groups"
	nss := []string{ns}
	key := deploymentFixture(t, ns, 2, func(p *v1alpha1.CryptoMigrationPolicy) {
		replicaPolicy(p)
		p.Spec.DowngradeProtection.Mode = "SocketReset"
	})
	p := startOperator(t, nil)
	connectAgents(t, p)
	window(t, &agilityv1.CohortCounts{Handshakes: 1000, HybridOffered: 400})
	pol := holds(t, p, key, nss, rollout.HybridCanary, rollout.CondProgressing, rollout.ReasonHybridNotNegotiated, "only 0 of ")
	if pol.Status.StepIndex != 1 {
		t.Fatalf("step %d", pol.Status.StepIndex)
	}
	// The fixed workload passes the canary steps. The summary still lists three handshakes without
	// an offer, which SocketReset would cut off, so the last step waits for a decision.
	window(t, &agilityv1.CohortCounts{Handshakes: 1000, HybridOffered: 400, HybridNegotiated: 400})
	pol = holds(t, p, key, nss, rollout.HybridCanary, rollout.CondProgressing, rollout.ReasonClassicalCallers, "203.0.113.0/24")
	if c := meta.FindStatusCondition(pol.Status.Conditions, rollout.CondClassicalCallers); c == nil || c.Status != "True" || c.Reason != "CutOffByEnforcement" {
		t.Fatalf("ClassicalCallers %+v", c)
	}
}

// With mode AuditAndAlert, a workload with only legacy callers waits, names the
// reason and the remedy, and continues after the acceptance.
func TestLegacyCallersOnly(t *testing.T) {
	ns := "legacy-only"
	nss := []string{ns}
	key := deploymentFixture(t, ns, 2, replicaPolicy)
	p := startOperator(t, nil)
	connectAgents(t, p)
	window(t, &agilityv1.CohortCounts{Handshakes: 1000})
	pol := holds(t, p, key, nss, rollout.HybridCanary, rollout.CondProgressing, rollout.ReasonNoHybridCallers, rollout.AnnotationAcceptClassical)
	msg := meta.FindStatusCondition(pol.Status.Conditions, rollout.CondProgressing).Message
	_, value, _ := strings.Cut(msg, rollout.AnnotationAcceptClassical+": ")
	patchPolicy(t, key, `{"metadata":{"annotations":{"`+rollout.AnnotationAcceptClassical+`":`+value+`}}}`)
	reach(t, p, key, nss, rollout.HybridEnforced, 0)
}

// Checks that no setting skips: the policy cannot work as written.
func TestPreFlightStopsUnsupportedPolicies(t *testing.T) {
	p := startOperator(t, featuregate.Gates{
		featuregate.CompositeMLDSA: true, featuregate.TrustAnchorIDs: true, featuregate.MerkleTreeCertificates: true, featuregate.EnvoyMLDSACertificates: true,
	})
	connectAgents(t, p)
	noChecks := func(f func(*v1alpha1.CryptoMigrationPolicy)) func(*v1alpha1.CryptoMigrationPolicy) {
		return func(p *v1alpha1.CryptoMigrationPolicy) {
			p.Spec.RolloutStrategy.RequirePreFlightChecks = ptr.To(false)
			f(p)
		}
	}
	profile := func(strategy, alg string, elide bool) v1alpha1.TargetCryptoProfileSpec {
		return v1alpha1.TargetCryptoProfileSpec{CertificateStrategy: strategy, TargetSignatureAlgorithm: alg, EnableTrustAnchorIdElision: elide}
	}
	native := func(delivery string, prof v1alpha1.TargetCryptoProfileSpec) func(*v1alpha1.CryptoMigrationPolicy) {
		return noChecks(func(p *v1alpha1.CryptoMigrationPolicy) {
			p.Spec.RolloutStrategy.ExecutionMode, p.Spec.CredentialBindings.DeliveryMode, p.Spec.TargetProfile = "ReplicaCanary", delivery, prof
			p.Spec.CredentialBindings.PqcIssuerRef = issuer("pqc-ca")
		})
	}
	for _, tt := range []struct {
		name, check, reason string
		edge                bool
		mutate              func(*v1alpha1.CryptoMigrationPolicy)
	}{
		{"composite-envoy", "CredentialDelivery", "EnvoyCredentialUnsupported", true, noChecks(func(p *v1alpha1.CryptoMigrationPolicy) {
			p.Spec.TargetProfile = profile("CompositeMLDSA", "id-MLDSA65-ECDSA-P256-SHA512", false)
		})},
		{"tai-envoy", "CredentialDelivery", "EnvoyCredentialUnsupported", true, noChecks(func(p *v1alpha1.CryptoMigrationPolicy) {
			p.Spec.TargetProfile = profile("PureMLDSA", "ML-DSA-65", true)
		})},
		{"mtc-podcert", "CredentialDelivery", "DeliveryModeUnsupported", false, native("ControlPlanePodCertificateRequest", profile("CompactMerkleTreeCertExperimental", "ML-DSA-44", false))},
		{"composite-rsa", "CredentialDelivery", "AgentKeyUnsupported", false, native("ValenceCsiEphemeral", profile("CompositeMLDSA", "id-MLDSA65-RSA3072-PSS-SHA512", false))},
		{"socketreset-envoy", "KernelGuard", "SocketResetNeedsNativePods", true, noChecks(func(p *v1alpha1.CryptoMigrationPolicy) {
			p.Spec.DowngradeProtection = v1alpha1.DowngradeProtectionSpec{Mode: "SocketReset"}
		})},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ns := "stop-" + tt.name
			if tt.edge {
				key := gatewayFixture(t, ns, tt.mutate)
				holds(t, p, key, []string{ns, envoyNamespace}, rollout.PreFlight, "PreFlight"+tt.check, tt.reason, "")
				return
			}
			key := deploymentFixture(t, ns, 1, tt.mutate)
			holds(t, p, key, []string{ns}, rollout.PreFlight, "PreFlight"+tt.check, tt.reason, "")
		})
	}
}

func trafficPolicy(ns, name string, spec map[string]any) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "gateway.envoyproxy.io/v1alpha1", "kind": "ClientTrafficPolicy", "metadata": map[string]any{"namespace": ns, "name": name}, "spec": spec,
	}}
}

// A listener with the PROXY protocol stops in PreFlight, and a step stops when it appears later.
func TestProxyProtocolListener(t *testing.T) {
	ns := "proxy-protocol"
	nss := []string{ns, envoyNamespace}
	key := gatewayFixture(t, ns, func(p *v1alpha1.CryptoMigrationPolicy) { p.Spec.RolloutStrategy.RequirePreFlightChecks = ptr.To(false) })
	// The policy names the other listener of port 443: both share one Envoy listener.
	ctp := trafficPolicy(ns, "lb", map[string]any{
		"targetRefs":    []any{map[string]any{"group": "gateway.networking.k8s.io", "kind": "Gateway", "name": "edge", "sectionName": "admin"}},
		"proxyProtocol": map[string]any{"optional": true},
	})
	create(t, ctp)
	p := startOperator(t, featuregate.Gates{featuregate.EnvoyMLDSACertificates: true})
	connectAgents(t, p)
	holds(t, p, key, nss, rollout.PreFlight, "PreFlightClientAddress", rollout.ReasonProxyProtocol, "ClientTrafficPolicy "+ns+"/lb")

	if err := admin.Delete(context.Background(), ctp); err != nil {
		t.Fatal(err)
	}
	reach(t, p, key, nss, rollout.HybridCanary, 1)
	create(t, trafficPolicy(ns, "selected", map[string]any{
		"targetSelectors": []any{map[string]any{"kind": "Gateway", "matchLabels": map[string]any{}}}, "enableProxyProtocol": true,
	}))
	if pol := holds(t, p, key, nss, rollout.HybridCanary, rollout.CondProgressing, rollout.ReasonProxyProtocol, ns+"/selected"); pol.Status.StepIndex != 1 {
		t.Fatalf("step %d", pol.Status.StepIndex)
	}
}

// One policy moves two listeners of a port. A second policy for the same Gateway gets a conflict, also
// for another listener: the Envoy pods are the same, and the certificate broker refuses a pod with two policies.
func TestTwoListenersOfOneGateway(t *testing.T) {
	ns := "two-listeners"
	nss := []string{ns, envoyNamespace}
	admin2 := gwapiv1.LocalPolicyTargetReferenceWithSectionName{
		LocalPolicyTargetReference: gwapiv1.LocalPolicyTargetReference{Group: gwapiv1.GroupName, Kind: "Gateway", Name: "edge"},
		SectionName:                ptr.To(gwapiv1.SectionName("admin")),
	}
	key := gatewayFixture(t, ns, func(p *v1alpha1.CryptoMigrationPolicy) { p.Spec.TargetRefs = append(p.Spec.TargetRefs, admin2) })
	// HTTP/3 of one listener gives every listener of the port a chain on the QUIC listener.
	create(t, trafficPolicy(ns, "h3", map[string]any{
		"targetRefs": []any{map[string]any{"group": "gateway.networking.k8s.io", "kind": "Gateway", "name": "edge", "sectionName": "admin"}}, "http3": map[string]any{},
	}))
	p := startOperator(t, featuregate.Gates{featuregate.EnvoyMLDSACertificates: true})
	connectAgents(t, p)
	first := reach(t, p, key, nss, rollout.HybridCanary, 1)
	spec := eppSpec(t, ns, key.Name)
	for _, s := range []string{"valence-canary-gw-0", "valence-canary-gw-1", ns + "/edge/admin", ns + "/edge/https-quic"} {
		if !strings.Contains(spec, s) {
			t.Errorf("the patch lacks %s: %s", s, spec)
		}
	}

	second := first.DeepCopy()
	second.ObjectMeta = metav1.ObjectMeta{Namespace: ns, Name: "second"}
	second.Status = v1alpha1.CryptoMigrationPolicyStatus{}
	second.Spec.TargetRefs = []gwapiv1.LocalPolicyTargetReferenceWithSectionName{admin2}
	create(t, second)
	pol := drive(t, p, client.ObjectKeyFromObject(second), nss, func(pol *v1alpha1.CryptoMigrationPolicy) bool {
		return meta.IsStatusConditionTrue(pol.Status.Conditions, rollout.CondConflict)
	}, nil)
	if pol.Status.TargetPodSelector != nil {
		t.Errorf("the policy in conflict still selects pods: %v", pol.Status.TargetPodSelector)
	}
}

// injectWithWebhook lets the real pod webhook change the pods that the stand-in controllers create.
func injectWithWebhook(t *testing.T, key types.NamespacedName, skip func(*corev1.Pod) bool) {
	t.Helper()
	h := &admission.Pods{Clock: fakeClock}
	kube.Inject = func(pod *corev1.Pod) {
		if pod.Namespace == key.Namespace && !skip(pod) {
			h.Mutate(pod, get(t, key))
		}
	}
	t.Cleanup(func() { kube.Inject = nil })
}

// In mode SocketReset, enforcement puts every pod into the state that the kernel
// guard covers, and a pod that the webhook missed is visible and holds the policy.
func TestSocketResetGuardsEveryPod(t *testing.T) {
	ns := "guarded"
	nss := []string{ns}
	key := deploymentFixture(t, ns, 3, func(p *v1alpha1.CryptoMigrationPolicy) {
		p.Spec.RolloutStrategy.RequirePreFlightChecks = ptr.To(false)
		p.Spec.DowngradeProtection.Mode = "SocketReset"
	})
	missed := false
	injectWithWebhook(t, key, func(pod *corev1.Pod) bool { return missed && strings.HasSuffix(pod.Name, "-1") })
	p := startOperator(t, nil)
	connectAgents(t, p)
	pol := holds(t, p, key, nss, rollout.HybridCanary, rollout.CondProgressing, rollout.ReasonClassicalCallers, "")
	if c := meta.FindStatusCondition(pol.Status.Conditions, rollout.CondPodsGuarded); c != nil {
		t.Fatalf("PodsGuarded before enforcement: %+v", c)
	}
	missed = true // the webhook is down for one pod of the enforcement restart
	_, value, _ := strings.Cut(meta.FindStatusCondition(pol.Status.Conditions, rollout.CondProgressing).Message, rollout.AnnotationAcceptClassical+": ")
	patchPolicy(t, key, `{"metadata":{"annotations":{"`+rollout.AnnotationAcceptClassical+`":`+value+`}}}`)
	pol = holds(t, p, key, nss, rollout.HybridEnforced, rollout.CondProgressing, rollout.ReasonPodsNotGuarded, "-1;")
	if c := meta.FindStatusCondition(pol.Status.Conditions, rollout.CondPodsGuarded); c == nil || c.Status != "False" || !strings.Contains(c.Message, "restart the workload") {
		t.Fatalf("PodsGuarded %+v", c)
	}
	// Deleting the pod gives the webhook another chance.
	missed = false
	var pods corev1.PodList
	if err := admin.List(context.Background(), &pods, client.InNamespace(ns), client.MatchingLabels{"app": "shop"}); err != nil {
		t.Fatal(err)
	}
	for i := range pods.Items {
		if pods.Items[i].Annotations[rollout.AnnotationInjected] == "" {
			if err := admin.Delete(context.Background(), &pods.Items[i], client.GracePeriodSeconds(0)); err != nil {
				t.Fatal(err)
			}
		}
	}
	pol = drive(t, p, key, nss, func(pol *v1alpha1.CryptoMigrationPolicy) bool {
		c := meta.FindStatusCondition(pol.Status.Conditions, rollout.CondProgressing)
		return pol.Status.CurrentStage == rollout.HybridEnforced && c.Reason == rollout.ReasonComplete
	}, soakWhenProgrammed(soak))
	if c := meta.FindStatusCondition(pol.Status.Conditions, rollout.CondPodsGuarded); c == nil || c.Status != "True" {
		t.Fatalf("PodsGuarded %+v", c)
	}
	if err := admin.List(context.Background(), &pods, client.InNamespace(ns), client.MatchingLabels{"app": "shop"}); err != nil {
		t.Fatal(err)
	}
	for _, pod := range pods.Items {
		if pod.Labels[rollout.LabelCohort] != "canary" || pod.Annotations[rollout.AnnotationInjected] == "" || len(pod.Spec.Containers[0].Env) == 0 {
			t.Errorf("pod %s: labels %v annotations %v env %v", pod.Name, pod.Labels, pod.Annotations, pod.Spec.Containers[0].Env)
		}
	}
}

// A canary pod without the webhook runs neither the groups nor the certificate of the canary.
func TestMissedCanaryPodHoldsTheStep(t *testing.T) {
	ns := "missed-canary"
	nss := []string{ns}
	key := deploymentFixture(t, ns, 2, replicaPolicy)
	injectWithWebhook(t, key, func(pod *corev1.Pod) bool { return strings.Contains(pod.Name, "valence-canary") })
	p := startOperator(t, nil)
	connectAgents(t, p)
	holds(t, p, key, nss, rollout.HybridCanary, rollout.CondProgressing, rollout.ReasonCanaryNotInjected, "shop-valence-canary-")
}

// Issuers that cannot serve an alpha strategy hold the policy before PurePQCCanary, with the reason.
func TestAlphaStrategyWithoutItsIssuer(t *testing.T) {
	p := startOperator(t, featuregate.Gates{featuregate.CompositeMLDSA: true, featuregate.TrustAnchorIDs: true, featuregate.MerkleTreeCertificates: true})
	connectAgents(t, p)
	for _, tt := range []struct {
		name, check, reason string
		prof                v1alpha1.TargetCryptoProfileSpec
	}{
		{"mtc", "TrustAnchors", "NotMerkleTreeCertificate", v1alpha1.TargetCryptoProfileSpec{CertificateStrategy: "CompactMerkleTreeCertExperimental", TargetSignatureAlgorithm: "ML-DSA-44"}},
		{"tai", "TrustAnchors", "TrustAnchorIDMissing", v1alpha1.TargetCryptoProfileSpec{CertificateStrategy: "PureMLDSA", TargetSignatureAlgorithm: "ML-DSA-65", EnableTrustAnchorIdElision: true}},
		{"composite", "CertificateIssuance", "IssuanceFailed", v1alpha1.TargetCryptoProfileSpec{CertificateStrategy: "CompositeMLDSA", TargetSignatureAlgorithm: "id-MLDSA65-ECDSA-P256-SHA512"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ns := "issuer-" + tt.name
			key := deploymentFixture(t, ns, 1, func(p *v1alpha1.CryptoMigrationPolicy) {
				replicaPolicy(p)
				p.Spec.TargetProfile = tt.prof
				p.Spec.CredentialBindings.PqcIssuerRef = issuer("pqc-ca")
			})
			annotateSynced(t, ns, "late")
			holds(t, p, key, []string{ns}, rollout.TrustSync, "PreFlight"+tt.check, tt.reason, "")
		})
	}
}

// The cert-manager webhook rejects every composite CSR. An admission policy with its
// message stands in for it; the kind suite runs the real webhook.
func TestCompositeRequestRejected(t *testing.T) {
	ns := "composite-rejected"
	deny := admissionregistrationv1.Deny
	fail := admissionregistrationv1.Fail
	create(t,
		&admissionregistrationv1.ValidatingAdmissionPolicy{ObjectMeta: metav1.ObjectMeta{Name: ns}, Spec: admissionregistrationv1.ValidatingAdmissionPolicySpec{
			FailurePolicy: &fail,
			MatchConstraints: &admissionregistrationv1.MatchResources{ResourceRules: []admissionregistrationv1.NamedRuleWithOperations{{RuleWithOperations: admissionregistrationv1.RuleWithOperations{
				Operations: []admissionregistrationv1.OperationType{admissionregistrationv1.Create},
				Rule:       admissionregistrationv1.Rule{APIGroups: []string{"cert-manager.io"}, APIVersions: []string{"v1"}, Resources: []string{"certificaterequests"}},
			}}}},
			Validations: []admissionregistrationv1.Validation{{
				Expression: "object.metadata.annotations['valence.isochore.github.io/slot'] != 'pqc'", Message: "x509: cannot verify signature: algorithm unimplemented",
			}},
		}},
		&admissionregistrationv1.ValidatingAdmissionPolicyBinding{ObjectMeta: metav1.ObjectMeta{Name: ns}, Spec: admissionregistrationv1.ValidatingAdmissionPolicyBindingSpec{
			PolicyName: ns, ValidationActions: []admissionregistrationv1.ValidationAction{deny},
			MatchResources: &admissionregistrationv1.MatchResources{NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": ns}}},
		}},
	)
	key := deploymentFixture(t, ns, 1, func(p *v1alpha1.CryptoMigrationPolicy) {
		p.Spec.RolloutStrategy.ExecutionMode = "ReplicaCanary"
		p.Spec.TargetProfile = v1alpha1.TargetCryptoProfileSpec{CertificateStrategy: "CompositeMLDSA", TargetSignatureAlgorithm: "id-MLDSA65-ECDSA-P256-SHA512"}
		p.Spec.CredentialBindings.PqcIssuerRef = issuer("pqc-ca")
	})
	// The API server starts to enforce a new admission policy some time after its creation.
	probe := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "cert-manager.io/v1", "kind": "CertificateRequest",
		"metadata": map[string]any{"namespace": ns, "name": "probe", "annotations": map[string]any{"valence.isochore.github.io/slot": "pqc"}},
		"spec":     map[string]any{"request": "AAAA", "issuerRef": map[string]any{"name": "pqc-ca"}},
	}}
	if !waitUntil(t, 60*time.Second, func() bool {
		err := admin.Create(context.Background(), probe.DeepCopy(), client.DryRunAll)
		return err != nil && strings.Contains(err.Error(), "algorithm unimplemented")
	}) {
		t.Fatal("the admission policy is not active")
	}
	p := startOperator(t, featuregate.Gates{featuregate.CompositeMLDSA: true})
	connectAgents(t, p)
	holds(t, p, key, []string{ns}, rollout.PreFlight, "PreFlightCertificateIssuance", "CompositeRequestRejected", "kubectl label namespace "+ns+" cert-manager.io/disable-validation=true")
}
