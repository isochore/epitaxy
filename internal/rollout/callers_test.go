// SPDX-License-Identifier: Apache-2.0

package rollout

import (
	"slices"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	v1alpha1 "github.com/isochore/epitaxy/api/v1alpha1"
)

// The canary Deployment serves a part of the callers, so a gap on one of its nodes counts. Its
// evidence starts with its first handshake, which is not a gap.
func TestGapsOfTheCanaryCount(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Second)
	at := func(ago time.Duration) metav1.Time { return metav1.NewTime(now.Add(-ago)) }
	gap := at(2 * time.Hour)
	for _, tt := range []struct {
		name       string
		canary     v1alpha1.CallerEvidence
		since      metav1.Time
		unobserved []string
	}{
		{"no gap", v1alpha1.CallerEvidence{Since: at(time.Hour)}, at(30 * time.Hour), nil},
		{"a gap", v1alpha1.CallerEvidence{Since: gap, LastGap: &gap}, gap, nil},
		{"a silent node", v1alpha1.CallerEvidence{Since: gap, LastGap: &gap, UnobservedNodes: []string{"b", "c"}}, gap, []string{"a", "b", "c"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			canary := &v1alpha1.WorkloadCryptoSummary{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: canaryName("deployment-api")}}
			canary.Status.CallerEvidence = &tt.canary
			r := &Reconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(canary).Build()}
			wcs := &v1alpha1.WorkloadCryptoSummary{}
			wcs.Status.CallerEvidence = &v1alpha1.CallerEvidence{Since: at(30 * time.Hour), Until: ptr.To(at(time.Minute)), PeriodSeconds: 86400}
			if len(tt.unobserved) > 0 {
				wcs.Status.CallerEvidence.UnobservedNodes = []string{"a", "b"}
			}
			target := &target{deployment: &appsv1.Deployment{}, summaryNamespace: "shop", summaryName: "deployment-api"}
			c, err := r.classicalCallers(t.Context(), &v1alpha1.CryptoMigrationPolicy{}, target, wcs, now)
			if err != nil || !c.since.Equal(tt.since.Time) || !c.seen.Equal(now.Add(-time.Minute)) || !slices.Equal(c.unobserved, tt.unobserved) {
				t.Fatalf("since %s, unobserved %v, %v", c.since, c.unobserved, err)
			}
		})
	}
}
