// SPDX-License-Identifier: Apache-2.0

package admission

import (
	"encoding/base64"
	"fmt"
	"strings"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/utils/ptr"
)

// Objects that the operator renders itself, so the protected namespace lists cannot drift.
const (
	MutatingName   = "valence-pods"
	ValidatingName = "valence-sunset"
	APIServiceName = "v1alpha1.agility.valence.isochore.github.io"
	CanaryName     = "v1alpha1.canary.agility.valence.isochore.github.io"
	CanaryGroup    = "canary.agility.valence.isochore.github.io"

	Namespace     = "valence-system"
	ServiceName   = "valence-operator"
	WebhookPort   = 9443
	CanaryPort    = 9444
	APIServerName = "valence-apiserver"

	PathPods   = "/mutate-pods"
	PathSunset = "/validate-sunset"
	PathBypass = "/count-bypass"
)

func celList(names []string) string {
	q := make([]string, len(names))
	for i, n := range names {
		q[i] = "'" + n + "'"
	}
	return "[" + strings.Join(q, ", ") + "]"
}

const bypassExpr = "has(object.metadata.annotations) && '" + AnnotationBypass + "' in object.metadata.annotations && object.metadata.annotations['" + AnnotationBypass + "'] == 'true'"

// excluded is the double exclusion of the protected namespaces, plus the break-glass condition when bypass is set.
func excluded(protected []string, bypass string) (*metav1.LabelSelector, []admissionregistrationv1.MatchCondition) {
	sel := &metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{{
		Key: "kubernetes.io/metadata.name", Operator: metav1.LabelSelectorOpNotIn, Values: protected,
	}}}
	conds := []admissionregistrationv1.MatchCondition{{Name: "not-protected", Expression: "!(request.namespace in " + celList(protected) + ")"}}
	if bypass != "" {
		conds = append(conds, admissionregistrationv1.MatchCondition{Name: "break-glass", Expression: bypass})
	}
	return sel, conds
}

func clientConfig(caBundle []byte, path string) admissionregistrationv1.WebhookClientConfig {
	return admissionregistrationv1.WebhookClientConfig{
		Service:  &admissionregistrationv1.ServiceReference{Namespace: Namespace, Name: ServiceName, Path: &path, Port: ptr.To[int32](WebhookPort)},
		CABundle: caBundle,
	}
}

// Every field that the API server defaults is set, so a read-back compares equal.
func rule(group, version string, ops []admissionregistrationv1.OperationType, resources ...string) admissionregistrationv1.RuleWithOperations {
	return admissionregistrationv1.RuleWithOperations{Operations: ops, Rule: admissionregistrationv1.Rule{
		APIGroups: []string{group}, APIVersions: []string{version}, Resources: resources, Scope: ptr.To(admissionregistrationv1.NamespacedScope),
	}}
}

var createUpdate = []admissionregistrationv1.OperationType{admissionregistrationv1.Create, admissionregistrationv1.Update}

// SunsetRules are the resources of webhook sunset.valence.isochore.github.io. BackendTrafficPolicy
// has no ecdhCurves in Envoy Gateway v1.10; Backend and EnvoyProxy have them.
var sunsetRules = []admissionregistrationv1.RuleWithOperations{
	rule("cert-manager.io", "v1", createUpdate, "certificates"),
	rule("gateway.envoyproxy.io", "v1alpha1", createUpdate, "clienttrafficpolicies", "backends", "envoyproxies"),
	rule("valence.isochore.github.io", "v1alpha1", createUpdate, "cryptomigrationpolicies"),
	rule("apps", "v1", createUpdate, "deployments", "statefulsets", "daemonsets"),
}

// MutatingConfig renders webhook pods.valence.isochore.github.io.
func MutatingConfig(caBundle []byte, protected []string) *admissionregistrationv1.MutatingWebhookConfiguration {
	sel, conds := excluded(protected, "!("+bypassExpr+")")
	return &admissionregistrationv1.MutatingWebhookConfiguration{
		ObjectMeta: metav1.ObjectMeta{Name: MutatingName},
		Webhooks: []admissionregistrationv1.MutatingWebhook{{
			Name: "pods.valence.isochore.github.io", ClientConfig: clientConfig(caBundle, PathPods),
			Rules:             []admissionregistrationv1.RuleWithOperations{rule("", "v1", []admissionregistrationv1.OperationType{admissionregistrationv1.Create}, "pods")},
			FailurePolicy:     ptr.To(admissionregistrationv1.Ignore),
			MatchPolicy:       ptr.To(admissionregistrationv1.Equivalent),
			NamespaceSelector: sel, ObjectSelector: &metav1.LabelSelector{}, MatchConditions: conds,
			SideEffects:             ptr.To(admissionregistrationv1.SideEffectClassNone),
			TimeoutSeconds:          ptr.To[int32](5),
			AdmissionReviewVersions: []string{"v1"},
			ReinvocationPolicy:      ptr.To(admissionregistrationv1.NeverReinvocationPolicy),
		}},
	}
}

// ValidatingConfig renders webhooks sunset.valence.isochore.github.io and bypass.valence.isochore.github.io.
// The bypass webhook sees only objects with the break-glass annotation, so it
// can count them; it always allows, with failurePolicy Ignore and a short timeout.
func ValidatingConfig(caBundle []byte, protected []string, failurePolicy admissionregistrationv1.FailurePolicyType) *admissionregistrationv1.ValidatingWebhookConfiguration {
	sel, sunsetConds := excluded(protected, "!("+bypassExpr+")")
	_, bypassConds := excluded(protected, bypassExpr)
	hook := func(name, path string, fp admissionregistrationv1.FailurePolicyType, timeout int32, conds []admissionregistrationv1.MatchCondition) admissionregistrationv1.ValidatingWebhook {
		return admissionregistrationv1.ValidatingWebhook{
			Name: name, ClientConfig: clientConfig(caBundle, path), Rules: sunsetRules,
			FailurePolicy: ptr.To(fp), MatchPolicy: ptr.To(admissionregistrationv1.Equivalent),
			NamespaceSelector: sel, ObjectSelector: &metav1.LabelSelector{}, MatchConditions: conds,
			SideEffects: ptr.To(admissionregistrationv1.SideEffectClassNone), TimeoutSeconds: ptr.To(timeout),
			AdmissionReviewVersions: []string{"v1"},
		}
	}
	return &admissionregistrationv1.ValidatingWebhookConfiguration{
		ObjectMeta: metav1.ObjectMeta{Name: ValidatingName},
		Webhooks: []admissionregistrationv1.ValidatingWebhook{
			hook("sunset.valence.isochore.github.io", PathSunset, failurePolicy, 5, sunsetConds),
			hook("bypass.valence.isochore.github.io", PathBypass, admissionregistrationv1.Ignore, 2, bypassConds),
		},
	}
}

// apiService renders an APIService of the aggregation layer with caBundle.
func apiService(name, group, service string, port int64, caBundle []byte) *unstructured.Unstructured {
	u := &unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{
		"group": group, "version": "v1alpha1", "groupPriorityMinimum": int64(1000), "versionPriority": int64(15),
		"service": map[string]any{"name": service, "namespace": Namespace, "port": port},
	}}}
	if len(caBundle) > 0 {
		_ = unstructured.SetNestedField(u.Object, base64.StdEncoding.EncodeToString(caBundle), "spec", "caBundle")
	}
	u.SetAPIVersion("apiregistration.k8s.io/v1")
	u.SetKind("APIService")
	u.SetName(name)
	return u
}

// ParseFailurePolicy accepts the values of Helm value webhooks.sunset.failurePolicy.
func ParseFailurePolicy(s string) (admissionregistrationv1.FailurePolicyType, error) {
	switch fp := admissionregistrationv1.FailurePolicyType(s); fp {
	case admissionregistrationv1.Ignore, admissionregistrationv1.Fail:
		return fp, nil
	}
	return "", fmt.Errorf("sunset failure policy %q: want Ignore or Fail", s)
}
