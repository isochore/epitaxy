// SPDX-License-Identifier: Apache-2.0

package rollout_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	certificatesv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/utils/ptr"
	gwapiv1 "sigs.k8s.io/gateway-api/apis/v1"

	v1alpha1 "github.com/isochore/epitaxy/api/v1alpha1"
	"github.com/isochore/epitaxy/internal/rollout"
)

const envoyNamespace = "envoy-gateway-system"

var soak = time.Minute

func issuer(name string) *v1alpha1.ExternalIssuerReference {
	return &v1alpha1.ExternalIssuerReference{Name: name, Kind: "Issuer", Group: "cert-manager.io"}
}

func container() []corev1.Container { return []corev1.Container{{Name: "app", Image: "app"}} }

// summaries creates the WorkloadCryptoSummary and the LiveCBOM of a workload, as the engine and the API server would.
func summaries(t *testing.T, ns, name string, callers ...string) {
	t.Helper()
	ctx := context.Background()
	wcs := &v1alpha1.WorkloadCryptoSummary{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name},
		Spec:       v1alpha1.WorkloadCryptoSummarySpec{WorkloadRef: v1alpha1.WorkloadReference{Group: "apps", Kind: "Deployment", Name: name}},
	}
	create(t, wcs)
	wcs.Status = v1alpha1.WorkloadCryptoSummaryStatus{
		MinObservedPathMssBytes: 1400, PathMssP1Bytes: 1400, HandshakeRetransPerMille: 3,
		HandshakesByGroupClass: &v1alpha1.GroupClassCounts{Classical: 60, HybridMLKEM: 40},
		KernelGuard:            &v1alpha1.KernelGuardStatus{PassedNodes: 2}, TopBlockingLegacyCallers: []v1alpha1.LegacyCaller{{Identity: "203.0.113.0/24", NamedGroup: 29, TlsVersion: 0x0304, Handshakes: 3, WithoutHybridOffer: 3}},
		HandshakesWithoutHybridOffer: ptr.To[int64](3),
		// The tests move a fake clock, and no engine moves the end of the evidence with it.
		CallerEvidence: &v1alpha1.CallerEvidence{
			Since: metav1.NewTime(time.Now().Add(-48 * time.Hour)), Until: ptr.To(metav1.NewTime(time.Now().AddDate(1, 0, 0))), PeriodSeconds: 86400,
			Callers: []v1alpha1.ClassicalPeer{{Identity: "203.0.113.0/24", NamedGroup: 29, TlsVersion: 0x0304, Handshakes: 3, LastSeen: metav1.Now()}},
		},
	}
	if err := admin.Status().Update(ctx, wcs); err != nil {
		t.Fatal(err)
	}
	var comps []any
	for _, c := range callers {
		comps = append(comps, map[string]any{"type": "cryptographic-asset", "name": "edge", "properties": []any{
			map[string]any{"name": "epitaxy:role", "value": "server"}, map[string]any{"name": "epitaxy:edge:peer", "value": c},
		}})
	}
	lc := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "agility.epitaxy.isochore.github.io/v1alpha1", "kind": "LiveCBOM",
		"metadata": map[string]any{"namespace": ns, "name": name},
		"spec":     map[string]any{},
		"bom":      map[string]any{"bomFormat": "CycloneDX", "specVersion": "1.7", "components": comps},
	}}
	create(t, lc)
}

// projectingPod is a caller with a projected ClusterTrustBundle.
func projectingPod(ns string, ref corev1.ClusterTrustBundleProjection) *corev1.Pod {
	ref.Path = "ca.pem"
	return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "projected"}, Spec: corev1.PodSpec{Containers: container(), Volumes: []corev1.Volume{{
		Name: "trust", VolumeSource: corev1.VolumeSource{Projected: &corev1.ProjectedVolumeSource{Sources: []corev1.VolumeProjection{{ClusterTrustBundle: &ref}}}},
	}}}}
}

// spireBundle is the bundle with the new root that the SPIRE k8s_clustertrustbundle BundlePublisher writes.
func spireBundle(ns string) *certificatesv1.ClusterTrustBundle {
	return &certificatesv1.ClusterTrustBundle{
		ObjectMeta: metav1.ObjectMeta{Name: "spire-" + ns, Labels: map[string]string{"epitaxy.isochore.github.io/trust": ns}},
		Spec:       certificatesv1.ClusterTrustBundleSpec{TrustBundle: string(kube.Issuers["pqc-ca"].PEM)},
	}
}

// callerPods creates callers of the workload with each kind of TrustSync
// evidence, and one caller without evidence. It returns that caller.
func callerPods(t *testing.T, ns string) []string {
	t.Helper()
	pqc := kube.Issuers["pqc-ca"]
	create(t,
		&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "annotated", Annotations: map[string]string{rollout.AnnotationTrustSynced: rollout.BundleDigest(pqc.PEM)}},
			Spec:       corev1.PodSpec{Containers: container()},
		},
		projectingPod(ns, corev1.ClusterTrustBundleProjection{
			SignerName: ptr.To("epitaxy.isochore.github.io/workload"), LabelSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"epitaxy.isochore.github.io/policy-namespace": ns}},
		}),
		&corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "spire-client"}},
		&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "spire"}, Spec: corev1.PodSpec{
			Containers: container(), ServiceAccountName: "spire-client",
			Volumes: []corev1.Volume{{Name: "spiffe", VolumeSource: corev1.VolumeSource{CSI: &corev1.CSIVolumeSource{Driver: "csi.spiffe.io"}}}},
		}},
		&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "late"}, Spec: corev1.PodSpec{Containers: container()}},
	)
	create(t, spireBundle(ns))
	return []string{ns + "/annotated", ns + "/projected", "spiffe://cluster.local/ns/" + ns + "/sa/spire-client", ns + "/late", "203.0.113.0/24"}
}

// gatewayFixture is a Gateway with two HTTPS listeners on port 443 and its Envoy pods.
func gatewayFixture(t *testing.T, ns string, mutate func(*v1alpha1.CryptoMigrationPolicy)) types.NamespacedName {
	t.Helper()
	namespace(t, ns)
	tls := &gwapiv1.ListenerTLSConfig{Mode: ptr.To(gwapiv1.TLSModeTerminate), CertificateRefs: []gwapiv1.SecretObjectReference{{Name: "epitaxy-sds"}}}
	create(t, &gwapiv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "edge"},
		Spec: gwapiv1.GatewaySpec{GatewayClassName: "eg", Listeners: []gwapiv1.Listener{
			{Name: "https", Port: 443, Protocol: gwapiv1.HTTPSProtocolType, Hostname: ptr.To(gwapiv1.Hostname("pay." + ns + ".example")), TLS: tls},
			{Name: "admin", Port: 443, Protocol: gwapiv1.HTTPSProtocolType, Hostname: ptr.To(gwapiv1.Hostname("admin." + ns + ".example")), TLS: tls},
		}},
	})
	deploy := "envoy-" + ns + "-edge-0a1b2c3d"
	for i, n := range nodes {
		create(t, &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: envoyNamespace, Name: deploy + "-7d9f-" + n, Labels: map[string]string{
				"gateway.envoyproxy.io/owning-gateway-name": "edge", "gateway.envoyproxy.io/owning-gateway-namespace": ns, "pod-template-hash": "7d9f",
			}, OwnerReferences: []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: deploy + "-7d9f", UID: types.UID("rs-" + ns), Controller: ptr.To(true)}}},
			Spec: corev1.PodSpec{NodeName: nodes[i], Containers: container()},
		})
	}
	callers := callerPods(t, ns)
	summaries(t, envoyNamespace, "deployment-"+deploy, callers...)
	p := &v1alpha1.CryptoMigrationPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "gw"},
		Spec: v1alpha1.CryptoMigrationPolicySpec{
			TargetRefs: []gwapiv1.LocalPolicyTargetReferenceWithSectionName{{
				LocalPolicyTargetReference: gwapiv1.LocalPolicyTargetReference{Group: gwapiv1.GroupName, Kind: "Gateway", Name: "edge"},
				SectionName:                ptr.To(gwapiv1.SectionName("https")),
			}},
			TargetProfile: v1alpha1.TargetCryptoProfileSpec{
				PreferredTlsGroups:  []string{"X25519MLKEM768", "MLKEM1024"},
				CertificateStrategy: "DualStackECDSAAndMLDSA", TargetSignatureAlgorithm: "ML-DSA-65",
			},
			CredentialBindings: v1alpha1.CredentialBindingsSpec{
				DeliveryMode: "EnvoySds", PqcIssuerRef: issuer("pqc-ca"), ClassicalFallbackIssuerRef: issuer("classical-ca"),
				TrustBundleSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"epitaxy.isochore.github.io/trust": ns}},
				StekDrainDuration:   metav1.Duration{Duration: time.Minute},
			},
			RolloutStrategy:     v1alpha1.CanaryRolloutSpec{ExecutionMode: "DownstreamListenerWeighted", StepSoakDuration: metav1.Duration{Duration: soak}},
			DowngradeProtection: v1alpha1.DowngradeProtectionSpec{Mode: "ProxyReject", Exemptions: []v1alpha1.DowngradeExemption{{SourceCIDRs: []string{"203.0.113.0/24"}}}},
		},
	}
	if mutate != nil {
		mutate(p)
	}
	create(t, p)
	return types.NamespacedName{Namespace: ns, Name: p.Name}
}

// deploymentFixture is a Deployment with a Service and an HTTPRoute that references it.
func deploymentFixture(t *testing.T, ns string, replicas int32, mutate func(*v1alpha1.CryptoMigrationPolicy)) types.NamespacedName {
	t.Helper()
	namespace(t, ns)
	labels := map[string]string{"app": "shop"}
	create(t,
		&appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "shop"},
			Spec: appsv1.DeploymentSpec{
				Replicas: &replicas, Selector: &metav1.LabelSelector{MatchLabels: labels},
				Template: corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: labels}, Spec: corev1.PodSpec{Containers: container()}},
			},
		},
		&corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "shop"}, Spec: corev1.ServiceSpec{
			Selector: labels,
			Ports:    []corev1.ServicePort{{Name: "https", Port: 443, TargetPort: intstr.FromInt32(8443)}},
		}},
		&gwapiv1.HTTPRoute{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "shop"}, Spec: gwapiv1.HTTPRouteSpec{
			CommonRouteSpec: gwapiv1.CommonRouteSpec{ParentRefs: []gwapiv1.ParentReference{{Name: "edge"}}},
			Rules: []gwapiv1.HTTPRouteRule{{BackendRefs: []gwapiv1.HTTPBackendRef{{BackendRef: gwapiv1.BackendRef{
				BackendObjectReference: gwapiv1.BackendObjectReference{Name: "shop", Port: ptr.To(gwapiv1.PortNumber(443))},
			}}}}},
		}},
	)
	callers := callerPods(t, ns)
	summaries(t, ns, "deployment-shop", callers...)
	p := &v1alpha1.CryptoMigrationPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "shop"},
		Spec: v1alpha1.CryptoMigrationPolicySpec{
			WorkloadSelector: &metav1.LabelSelector{MatchLabels: labels},
			TargetProfile:    v1alpha1.TargetCryptoProfileSpec{CertificateStrategy: "ClassicalCertWithHybridKEM"},
			CredentialBindings: v1alpha1.CredentialBindingsSpec{
				DeliveryMode: "EpitaxyCsiEphemeral", ClassicalFallbackIssuerRef: issuer("classical-ca"),
				TrustBundleSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"epitaxy.isochore.github.io/trust": ns}},
			},
			RolloutStrategy: v1alpha1.CanaryRolloutSpec{ExecutionMode: "UpstreamBackendWeighted", StepSoakDuration: metav1.Duration{Duration: soak}},
		},
	}
	if mutate != nil {
		mutate(p)
	}
	create(t, p)
	return types.NamespacedName{Namespace: ns, Name: p.Name}
}

func directiveJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
