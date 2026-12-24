// SPDX-License-Identifier: Apache-2.0

package agentsync_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/rest"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	gwapiv1 "sigs.k8s.io/gateway-api/apis/v1"

	v1alpha1 "github.com/isochore/valence/api/v1alpha1"
	"github.com/isochore/valence/internal/agentsync"
	agilityv1 "github.com/isochore/valence/proto/valence/agility/v1"
)

// A gateway verifies the name of the baseline Service on the canary pods too,
// also while the operator keeps these pods out of that Service.
func TestCanaryPodKeepsTheServiceName(t *testing.T) {
	svc := func(name string, sel map[string]string) *corev1.Service {
		return &corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: name}, Spec: corev1.ServiceSpec{Selector: sel}}
	}
	b := agentsync.Broker{TrustDomain: "cluster.local", ClusterDomain: "cluster.local", Client: fake.NewClientBuilder().WithObjects(
		svc("web", map[string]string{"app": "web", "valence.isochore.github.io/cohort": "baseline"}),
		svc("web-valence-canary", map[string]string{"valence.isochore.github.io/cohort": "canary", "valence.isochore.github.io/canary-of": "web"}),
		svc("other", map[string]string{"app": "other", "valence.isochore.github.io/cohort": "baseline"}),
		svc("cohort-only", map[string]string{"valence.isochore.github.io/cohort": "baseline"}),
	).Build()}
	p := &v1alpha1.CryptoMigrationPolicy{}
	p.Spec.RolloutStrategy.ExecutionMode = "UpstreamBackendWeighted"
	for name, tc := range map[string]struct {
		labels map[string]string
		want   []string
	}{
		"baseline": {map[string]string{"app": "web", "valence.isochore.github.io/cohort": "baseline"}, []string{"web.shop.svc", "web.shop.svc.cluster.local"}},
		"canary": {
			map[string]string{"app": "web", "valence.isochore.github.io/cohort": "canary", "valence.isochore.github.io/canary-of": "web"},
			[]string{"web-valence-canary.shop.svc", "web-valence-canary.shop.svc.cluster.local", "web.shop.svc", "web.shop.svc.cluster.local"},
		},
	} {
		id, err := b.Identities(t.Context(), p, &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Labels: tc.labels}})
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(id.DNS, tc.want) {
			t.Errorf("%s pod: names %v, want %v", name, id.DNS, tc.want)
		}
	}
}

// The probe and the CBOM engine test the same cases.
func TestSelects(t *testing.T) {
	labels := map[string]string{"app": "web"}
	for _, tc := range []struct {
		mode, namespace string
		want            bool
	}{
		{"DownstreamListenerWeighted", "shop", true},
		{"DownstreamListenerWeighted", "gateways", true},
		{"DownstreamListenerWeighted", "attacker", false},
		{"DownstreamListenerWeighted", "envoy-gateway-system", false},
		{"ReplicaCanary", "shop", true},
		{"ReplicaCanary", "gateways", false},
	} {
		p := &v1alpha1.CryptoMigrationPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: "shop"}}
		p.Spec.RolloutStrategy.ExecutionMode = tc.mode
		p.Status.TargetPodSelector = &metav1.LabelSelector{MatchLabels: labels}
		pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: tc.namespace, Labels: labels}}
		if got := agentsync.Selects(p, pod, "gateways"); got != tc.want {
			t.Errorf("%s, pod in %s: %t, want %t", tc.mode, tc.namespace, got, tc.want)
		}
		pod.Annotations = map[string]string{corev1.MirrorPodAnnotationKey: "0"}
		if agentsync.Selects(p, pod, "gateways") {
			t.Errorf("%s: a mirror pod in %s is selected", tc.mode, tc.namespace)
		}
	}
}

// refused asks the operator for the certificate of the policy as the agent of node-a.
func refused(t *testing.T, pod *corev1.Pod, policy, uri string, dns ...string) {
	t.Helper()
	waitUntil(t, func() bool {
		return server.Broker.Client.Get(t.Context(), client.ObjectKeyFromObject(pod), &corev1.Pod{}) == nil
	})
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	r, err := agent(t, "node-a").Issue(t.Context(), &agilityv1.IssueRequest{
		RequestId: pod.Name, PodUid: string(pod.UID), PolicyNamespace: ns, PolicyName: policy,
		Slot: agilityv1.CredentialSlot_CREDENTIAL_SLOT_CLASSICAL, CsrPem: csr(t, key, uri, dns...),
	})
	if err != nil {
		t.Fatal(err)
	}
	if r.GetCertificateChainPem() != "" || !strings.Contains(r.GetError(), "selected by 0 policies") {
		t.Fatalf("pod %s/%s got the certificate for %v: %t, error %q", pod.Namespace, pod.Name, dns, r.GetCertificateChainPem() != "", r.GetError())
	}
}

// Every user can put the labels of a Gateway proxy on a pod.
func TestPodWithGatewayLabelsInAnotherNamespace(t *testing.T) {
	labels := map[string]string{"gateway.envoyproxy.io/owning-gateway-name": "victim", "gateway.envoyproxy.io/owning-gateway-namespace": ns}
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "attacker", Name: "not-envoy", Labels: labels},
		Spec:       corev1.PodSpec{NodeName: "node-a", Containers: []corev1.Container{{Name: "c", Image: "c"}}},
	}
	for _, o := range []client.Object{
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "attacker"}}, pod,
		&gwapiv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "victim"}, Spec: gwapiv1.GatewaySpec{
			GatewayClassName: "eg",
			Listeners:        []gwapiv1.Listener{{Name: "https", Port: 443, Protocol: gwapiv1.HTTPSProtocolType, Hostname: ptr.To(gwapiv1.Hostname("pay.victim.example"))}},
		}},
	} {
		if err := admin.Create(t.Context(), o); err != nil {
			t.Fatal(err)
		}
	}
	brokerPolicy(t, "victim", "EnvoySds", func(p *v1alpha1.CryptoMigrationPolicy) {
		p.Spec.WorkloadSelector = nil
		p.Spec.TargetRefs = []gwapiv1.LocalPolicyTargetReferenceWithSectionName{{
			LocalPolicyTargetReference: gwapiv1.LocalPolicyTargetReference{Group: gwapiv1.GroupName, Kind: "Gateway", Name: "victim"},
			SectionName:                ptr.To(gwapiv1.SectionName("https")),
		}}
		p.Spec.RolloutStrategy.ExecutionMode = "DownstreamListenerWeighted"
	}, &metav1.LabelSelector{MatchLabels: labels})
	refused(t, pod, "victim", "spiffe://cluster.local/ns/attacker/sa/default", "pay.victim.example")
}

// NodeRestriction lets the kubelet of a node create a mirror pod in every namespace.
func TestMirrorPodOfACompromisedNode(t *testing.T) {
	node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "node-a"}}
	if err := admin.Create(t.Context(), node); err != nil {
		t.Fatal(err)
	}
	cfg := rest.CopyConfig(env.Admin)
	cfg.Impersonate = rest.ImpersonationConfig{UserName: "system:node:node-a", Groups: []string{"system:nodes", "system:authenticated"}}
	kubelet, err := client.New(cfg, client.Options{Scheme: admin.Scheme()})
	if err != nil {
		t.Fatal(err)
	}
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns, Name: "static-node-a", Labels: map[string]string{"app": "web"},
			Annotations:     map[string]string{corev1.MirrorPodAnnotationKey: "0123456789abcdef0123456789abcdef"},
			OwnerReferences: []metav1.OwnerReference{{APIVersion: "v1", Kind: "Node", Name: node.Name, UID: node.UID, Controller: ptr.To(true)}},
		},
		Spec: corev1.PodSpec{NodeName: node.Name, Containers: []corev1.Container{{Name: "c", Image: "c"}}},
	}
	if err := kubelet.Create(t.Context(), pod); err != nil {
		t.Fatal(err)
	}
	brokerPolicy(t, "web", "ValenceCsiEphemeral", nil)
	refused(t, pod, "web", "spiffe://cluster.local/ns/"+ns+"/sa/default", "web."+ns+".svc", "web."+ns+".svc.cluster.local")
}
