// SPDX-License-Identifier: Apache-2.0

package admission

import (
	"context"
	"fmt"
	"slices"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	v1alpha1 "github.com/isochore/epitaxy/api/v1alpha1"
)

// ConditionConfirmed is the condition that the controller sets on every CryptoSunsetRule.
const ConditionConfirmed = "Confirmed"

// SunsetRules reconciles CryptoSunsetRule status: condition Confirmed and
// matchedWorkloads, the number of workloads outside the protected namespaces
// whose observed posture matches a confirmed rule, before or after notAfter.
type SunsetRules struct {
	Client    client.Client
	Protected []string
}

func (r *SunsetRules) SetupWithManager(mgr ctrl.Manager) error {
	all := handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, _ client.Object) []reconcile.Request {
		var list v1alpha1.CryptoSunsetRuleList
		if err := r.Client.List(ctx, &list); err != nil {
			ctrl.LoggerFrom(ctx).Error(err, "list CryptoSunsetRules")
			return nil
		}
		out := make([]reconcile.Request, 0, len(list.Items))
		for _, rule := range list.Items {
			out = append(out, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&rule)})
		}
		return out
	})
	return ctrl.NewControllerManagedBy(mgr).Named("cryptosunsetrule").
		For(&v1alpha1.CryptoSunsetRule{}).
		Watches(&v1alpha1.WorkloadCryptoSummary{}, all).
		Complete(r)
}

func (r *SunsetRules) Reconcile(ctx context.Context, req reconcile.Request) (reconcile.Result, error) {
	var rule v1alpha1.CryptoSunsetRule
	if err := r.Client.Get(ctx, req.NamespacedName, &rule); err != nil {
		return reconcile.Result{}, client.IgnoreNotFound(err)
	}
	st := rule.Status.DeepCopy()
	c := metav1.Condition{
		Type: ConditionConfirmed, Status: metav1.ConditionFalse, Reason: "NotConfirmed", ObservedGeneration: rule.Generation,
		Message: "the controller ignores the rule until a person sets spec.confirmed after checking the date and the source",
	}
	st.MatchedWorkloads = 0
	if rule.Spec.Confirmed {
		c.Status, c.Reason, c.Message = metav1.ConditionTrue, "Confirmed", "the rule applies from notAfter, or now when it has none"
		n, err := r.matched(ctx, &rule)
		if err != nil {
			return reconcile.Result{}, err
		}
		st.MatchedWorkloads = n
	}
	meta.SetStatusCondition(&st.Conditions, c)
	if equality.Semantic.DeepEqual(st, &rule.Status) {
		return reconcile.Result{}, nil
	}
	rule.Status = *st
	if err := r.Client.Status().Update(ctx, &rule); err != nil {
		return reconcile.Result{}, fmt.Errorf("update CryptoSunsetRule status: %w", err)
	}
	return reconcile.Result{}, nil
}

func (r *SunsetRules) matched(ctx context.Context, rule *v1alpha1.CryptoSunsetRule) (int32, error) {
	sel := labels.Everything()
	if rule.Spec.NamespaceSelector != nil {
		var err error
		// An invalid selector selects nothing, as in the webhook.
		if sel, err = metav1.LabelSelectorAsSelector(rule.Spec.NamespaceSelector); err != nil {
			sel = labels.Nothing()
		}
	}
	var nss corev1.NamespaceList
	if err := r.Client.List(ctx, &nss); err != nil {
		return 0, fmt.Errorf("list namespaces: %w", err)
	}
	var list v1alpha1.WorkloadCryptoSummaryList
	if err := r.Client.List(ctx, &list); err != nil {
		return 0, fmt.Errorf("list WorkloadCryptoSummaries: %w", err)
	}
	var n int32
	for i := range list.Items {
		wcs := &list.Items[i]
		ok := slices.ContainsFunc(nss.Items, func(ns corev1.Namespace) bool { return ns.Name == wcs.Namespace && sel.Matches(labels.Set(ns.Labels)) })
		if ok && !slices.Contains(r.Protected, wcs.Namespace) && len(ruleHits(rule, postureUses(wcs))) > 0 {
			n++
		}
	}
	return n, nil
}
