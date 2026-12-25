// SPDX-License-Identifier: Apache-2.0

package rollout

import (
	"testing"

	certificatesv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
)

func TestProjects(t *testing.T) {
	const other = "example.com/ca"
	matchLabels := func(kv ...string) *metav1.LabelSelector {
		s := &metav1.LabelSelector{MatchLabels: map[string]string{}}
		for i := 0; i < len(kv); i += 2 {
			s.MatchLabels[kv[i]] = kv[i+1]
		}
		return s
	}
	expr := func(op metav1.LabelSelectorOperator, values ...string) *metav1.LabelSelector {
		return &metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{{Key: LabelPolicyNamespace, Operator: op, Values: values}}}
	}
	for _, tt := range []struct {
		name, signer string
		sel          *metav1.LabelSelector
		want         bool
	}{
		{"namespace label", SignerName, matchLabels(LabelPolicyNamespace, "shop"), true},
		{"namespace label and a label of the tenant", SignerName, matchLabels(LabelPolicyNamespace, "shop", "team", "a"), true},
		{"another namespace", SignerName, matchLabels(LabelPolicyNamespace, "evil"), false},
		{"list of namespaces", SignerName, expr(metav1.LabelSelectorOpIn, "payments", "shop"), true},
		{"any namespace", SignerName, expr(metav1.LabelSelectorOpExists), false},
		{"all namespaces but one", SignerName, expr(metav1.LabelSelectorOpNotIn, "payments"), false},
		{"only a label of the tenant", SignerName, matchLabels("team", "a"), false},
		{"empty selector", SignerName, &metav1.LabelSelector{}, false},
		{"no selector", SignerName, nil, false},
		{"empty selector of another signer", other, &metav1.LabelSelector{}, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			b := &certificatesv1.ClusterTrustBundle{
				ObjectMeta: metav1.ObjectMeta{Name: "b", Labels: map[string]string{LabelPolicyNamespace: "shop", "team": "a"}},
				Spec:       certificatesv1.ClusterTrustBundleSpec{SignerName: tt.signer},
			}
			if got := projects(&corev1.ClusterTrustBundleProjection{SignerName: ptr.To(tt.signer), LabelSelector: tt.sel}, b); got != tt.want {
				t.Fatalf("projects = %v, want %v", got, tt.want)
			}
		})
	}
}
