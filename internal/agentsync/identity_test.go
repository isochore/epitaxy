// SPDX-License-Identifier: Apache-2.0

package agentsync_test

import (
	"slices"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	v1alpha1 "github.com/isoyuki/valence/api/v1alpha1"
	"github.com/isoyuki/valence/internal/agentsync"
)

// A gateway verifies the name of the baseline Service on the canary pods too,
// also while the operator keeps these pods out of that Service.
func TestCanaryPodKeepsTheServiceName(t *testing.T) {
	svc := func(name string, sel map[string]string) *corev1.Service {
		return &corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: name}, Spec: corev1.ServiceSpec{Selector: sel}}
	}
	b := agentsync.Broker{TrustDomain: "cluster.local", ClusterDomain: "cluster.local", Client: fake.NewClientBuilder().WithObjects(
		svc("web", map[string]string{"app": "web", "valence.yukiku.me/cohort": "baseline"}),
		svc("web-valence-canary", map[string]string{"valence.yukiku.me/cohort": "canary", "valence.yukiku.me/canary-of": "web"}),
		svc("other", map[string]string{"app": "other", "valence.yukiku.me/cohort": "baseline"}),
		svc("cohort-only", map[string]string{"valence.yukiku.me/cohort": "baseline"}),
	).Build()}
	p := &v1alpha1.CryptoMigrationPolicy{}
	p.Spec.RolloutStrategy.ExecutionMode = "UpstreamBackendWeighted"
	for name, tc := range map[string]struct {
		labels map[string]string
		want   []string
	}{
		"baseline": {map[string]string{"app": "web", "valence.yukiku.me/cohort": "baseline"}, []string{"web.shop.svc", "web.shop.svc.cluster.local"}},
		"canary": {
			map[string]string{"app": "web", "valence.yukiku.me/cohort": "canary", "valence.yukiku.me/canary-of": "web"},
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
