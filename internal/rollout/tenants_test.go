// SPDX-License-Identifier: Apache-2.0

package rollout_test

import (
	"bytes"
	"context"
	"slices"
	"testing"

	certificatesv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1alpha1 "github.com/isochore/valence/api/v1alpha1"
	"github.com/isochore/valence/internal/featuregate"
	"github.com/isochore/valence/internal/rollout"
)

// A tenant copies the labels of another tenant to its own trust bundle, which also holds the same anchors.
// The bundle must stay in the namespace selection of its tenant, and must not count as evidence for the other one.
func TestTrustBundleOfAnotherTenant(t *testing.T) {
	ctx := context.Background()
	ns := "trust-shop"
	evil := gatewayFixture(t, "trust-evil", func(p *v1alpha1.CryptoMigrationPolicy) {
		p.Spec.CredentialBindings.TrustBundleSelector.MatchLabels["valence.isochore.github.io/trust"] = ns
	})
	victim := gatewayFixture(t, ns, nil)
	replace := func(ref corev1.ClusterTrustBundleProjection) {
		t.Helper()
		pod := projectingPod(ns, ref)
		if err := admin.Delete(ctx, pod.DeepCopy(), client.GracePeriodSeconds(0)); err != nil {
			t.Fatal(err)
		}
		create(t, pod)
	}
	signer := ptr.To(rollout.SignerName)
	trust := map[string]string{"valence.isochore.github.io/trust": ns}
	replace(corev1.ClusterTrustBundleProjection{SignerName: signer, LabelSelector: &metav1.LabelSelector{MatchLabels: trust}})
	if err := admin.Delete(ctx, spireBundle(ns)); err != nil {
		t.Fatal(err)
	}

	p := startOperator(t, featuregate.Gates{featuregate.EnvoyMLDSACertificates: true})
	connectAgents(t, p)
	bundles := func(labels map[string]string) (names []string) {
		var l certificatesv1.ClusterTrustBundleList
		if err := admin.List(ctx, &l, client.MatchingLabels(labels)); err != nil {
			t.Fatal(err)
		}
		for _, b := range l.Items {
			names = append(names, b.Name)
		}
		slices.Sort(names)
		return names
	}
	name := func(key types.NamespacedName) string {
		return "valence.isochore.github.io:workload:" + key.Namespace + "." + key.Name + ".pqc"
	}
	drive(t, p, evil, []string{evil.Namespace, envoyNamespace}, func(*v1alpha1.CryptoMigrationPolicy) bool {
		return slices.Contains(bundles(trust), name(evil))
	}, soakWhenProgrammed(soak))

	unsynced := func(want ...string) {
		t.Helper()
		slices.Sort(want)
		drive(t, p, victim, []string{ns, envoyNamespace}, func(pol *v1alpha1.CryptoMigrationPolicy) bool {
			got := slices.Sorted(slices.Values(pol.Status.UnsyncedTrustCallers))
			return pol.Status.CurrentStage == rollout.TrustSync && slices.Equal(got, want)
		}, soakWhenProgrammed(soak))
	}
	late, projected, spire := ns+"/late", ns+"/projected", "spiffe://cluster.local/ns/"+ns+"/sa/spire-client"
	unsynced(late, projected, spire)
	for _, key := range []types.NamespacedName{evil, victim} {
		if got := bundles(map[string]string{rollout.LabelPolicyNamespace: key.Namespace}); !slices.Equal(got, []string{name(key)}) {
			t.Errorf("the namespace label of %s selects %v, want only its own bundle", key.Namespace, got)
		}
	}

	replace(corev1.ClusterTrustBundleProjection{Name: ptr.To(name(victim))})
	unsynced(late, spire)
	replace(corev1.ClusterTrustBundleProjection{Name: ptr.To(name(evil))})
	unsynced(late, projected, spire)
	create(t, spireBundle(ns))
	unsynced(late, projected)
}

func TestTicketKeysOfTwoTenants(t *testing.T) {
	a := gatewayFixture(t, "shop", func(p *v1alpha1.CryptoMigrationPolicy) { p.Name = "prod-gw" })
	b := gatewayFixture(t, "shop-prod", nil)
	p := startOperator(t, featuregate.Gates{featuregate.EnvoyMLDSACertificates: true})
	connectAgents(t, p)
	key := func(k types.NamespacedName) []byte {
		drive(t, p, k, []string{k.Namespace, envoyNamespace}, func(*v1alpha1.CryptoMigrationPolicy) bool {
			return agents["node-a"].Directive(k).GetStekRing().GetActive() != nil
		}, soakWhenProgrammed(soak))
		return agents["node-a"].Directive(k).GetStekRing().GetActive().GetKey()
	}
	if bytes.Equal(key(a), key(b)) {
		t.Fatalf("policies %s and %s share their session ticket keys", a, b)
	}
}
