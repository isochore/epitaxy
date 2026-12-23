// SPDX-License-Identifier: Apache-2.0

package rollout

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gwapiv1 "sigs.k8s.io/gateway-api/apis/v1"

	v1alpha1 "github.com/isoyuki/valence/api/v1alpha1"
	"github.com/isoyuki/valence/internal/xds"
)

const (
	canarySuffix = "-valence-canary"

	labelGatewayName      = "gateway.envoyproxy.io/owning-gateway-name"
	labelGatewayNamespace = "gateway.envoyproxy.io/owning-gateway-namespace"
)

// target is the resolved workload of a policy.
type target struct {
	key      string // workload identity, for condition Conflict
	selector *metav1.LabelSelector
	pods     []corev1.Pod

	deployment *appsv1.Deployment // ReplicaCanary and UpstreamBackendWeighted

	gateway   *gwapiv1.Gateway // DownstreamListenerWeighted
	listener  *gwapiv1.Listener
	listeners []xds.Listener
	// proxyProtocol names the ClientTrafficPolicy that turns on the PROXY protocol for the listener.
	proxyProtocol string

	summaryNamespace, summaryName string // WorkloadCryptoSummary and LiveCBOM
}

type unresolved struct{ reason, msg string }

func (u *unresolved) Error() string { return u.msg }

func notResolved(reason, format string, a ...any) error {
	return &unresolved{reason, fmt.Sprintf(format, a...)}
}

// workloadKey resolves the workload identity of a policy without its pods.
func (r *Reconciler) workloadKey(ctx context.Context, p *v1alpha1.CryptoMigrationPolicy) (string, error) {
	if p.Spec.RolloutStrategy.ExecutionMode == Downstream {
		ref, err := gatewayRef(p)
		if err != nil {
			return "", err
		}
		return "Gateway/" + p.Namespace + "/" + string(ref.Name) + "/" + string(*ref.SectionName), nil
	}
	d, err := r.targetDeployment(ctx, p)
	if err != nil {
		return "", err
	}
	return "Deployment/" + d.Namespace + "/" + d.Name, nil
}

func gatewayRef(p *v1alpha1.CryptoMigrationPolicy) (*gwapiv1.LocalPolicyTargetReferenceWithSectionName, error) {
	for i, ref := range p.Spec.TargetRefs {
		if ref.Group == gwapiv1.GroupName && ref.Kind == "Gateway" {
			if ref.SectionName == nil {
				return nil, notResolved("SectionNameRequired", "the Gateway targetRef %s needs sectionName", ref.Name)
			}
			return &p.Spec.TargetRefs[i], nil
		}
	}
	return nil, notResolved("GatewayRequired", "%s needs a Gateway targetRef", Downstream)
}

func (r *Reconciler) targetDeployment(ctx context.Context, p *v1alpha1.CryptoMigrationPolicy) (*appsv1.Deployment, error) {
	if p.Spec.WorkloadSelector == nil {
		return nil, notResolved("WorkloadSelectorRequired", "%s needs workloadSelector", p.Spec.RolloutStrategy.ExecutionMode)
	}
	sel, err := metav1.LabelSelectorAsSelector(p.Spec.WorkloadSelector)
	if err != nil || sel.Empty() {
		return nil, notResolved("InvalidWorkloadSelector", "workloadSelector must select something: %v", err)
	}
	var list appsv1.DeploymentList
	if err := r.Client.List(ctx, &list, client.InNamespace(p.Namespace)); err != nil {
		return nil, fmt.Errorf("list deployments: %w", err)
	}
	var found []*appsv1.Deployment
	for i := range list.Items {
		d := &list.Items[i]
		if !strings.HasSuffix(d.Name, canarySuffix) && sel.Matches(labels.Set(d.Spec.Template.Labels)) {
			found = append(found, d)
		}
	}
	switch len(found) {
	case 0:
		return nil, notResolved("WorkloadNotFound", "no Deployment in %s matches workloadSelector", p.Namespace)
	case 1:
		return found[0], nil
	}
	return nil, notResolved("MultipleWorkloads", "%d Deployments match workloadSelector", len(found))
}

func (r *Reconciler) resolve(ctx context.Context, p *v1alpha1.CryptoMigrationPolicy) (*target, error) {
	if slices.Contains(r.Protected, p.Namespace) {
		return nil, notResolved("ProtectedNamespace", "namespace %s is protected", p.Namespace)
	}
	switch p.Spec.RolloutStrategy.ExecutionMode {
	case Downstream:
		return r.resolveGateway(ctx, p)
	case Upstream, Replica:
		return r.resolveDeployment(ctx, p)
	}
	return nil, notResolved("UnsupportedExecutionMode", "execution mode %q", p.Spec.RolloutStrategy.ExecutionMode)
}

func (r *Reconciler) resolveDeployment(ctx context.Context, p *v1alpha1.CryptoMigrationPolicy) (*target, error) {
	d, err := r.targetDeployment(ctx, p)
	if err != nil {
		return nil, err
	}
	t := &target{
		key: "Deployment/" + d.Namespace + "/" + d.Name, selector: p.Spec.WorkloadSelector, deployment: d,
		summaryNamespace: d.Namespace, summaryName: "deployment-" + d.Name,
	}
	t.pods, err = r.pods(ctx, p.Namespace, p.Spec.WorkloadSelector)
	return t, err
}

func (r *Reconciler) pods(ctx context.Context, namespace string, ls *metav1.LabelSelector) ([]corev1.Pod, error) {
	sel, err := metav1.LabelSelectorAsSelector(ls)
	if err != nil {
		return nil, fmt.Errorf("pod selector: %w", err)
	}
	var list corev1.PodList
	if err := r.Client.List(ctx, &list, client.InNamespace(namespace), client.MatchingLabelsSelector{Selector: sel}); err != nil {
		return nil, fmt.Errorf("list pods: %w", err)
	}
	return slices.DeleteFunc(list.Items, func(p corev1.Pod) bool { return p.DeletionTimestamp != nil }), nil
}

func (r *Reconciler) resolveGateway(ctx context.Context, p *v1alpha1.CryptoMigrationPolicy) (*target, error) {
	ref, err := gatewayRef(p)
	if err != nil {
		return nil, err
	}
	var gw gwapiv1.Gateway
	if err := r.Client.Get(ctx, client.ObjectKey{Namespace: p.Namespace, Name: string(ref.Name)}, &gw); err != nil {
		if client.IgnoreNotFound(err) == nil {
			return nil, notResolved("GatewayNotFound", "Gateway %s not found", ref.Name)
		}
		return nil, fmt.Errorf("get Gateway: %w", err)
	}
	t := &target{key: "Gateway/" + gw.Namespace + "/" + gw.Name + "/" + string(*ref.SectionName), gateway: &gw}
	for i, l := range gw.Spec.Listeners {
		if l.Name == *ref.SectionName {
			t.listener = &gw.Spec.Listeners[i]
		}
	}
	if t.listener == nil {
		return nil, notResolved("ListenerNotFound", "Gateway %s has no listener %s", gw.Name, *ref.SectionName)
	}
	if t.listener.Protocol != gwapiv1.HTTPSProtocolType || t.listener.TLS == nil ||
		(t.listener.TLS.Mode != nil && *t.listener.TLS.Mode != gwapiv1.TLSModeTerminate) {
		return nil, notResolved("UnsupportedListener", "listener %s must be HTTPS with TLS termination", t.listener.Name)
	}
	quic, proxyProtocol, err := r.clientTraffic(ctx, &gw, t.listener)
	if err != nil {
		return nil, err
	}
	t.proxyProtocol = proxyProtocol
	t.listeners = GeneratedListeners(&gw, t.listener, quic)
	t.selector = &metav1.LabelSelector{MatchLabels: map[string]string{labelGatewayName: gw.Name, labelGatewayNamespace: gw.Namespace}}
	t.pods, err = r.pods(ctx, "", t.selector)
	if err != nil {
		return nil, err
	}
	for _, pod := range t.pods {
		for _, o := range pod.OwnerReferences {
			if o.Kind == "ReplicaSet" && o.Controller != nil && *o.Controller {
				t.summaryNamespace = pod.Namespace
				t.summaryName = "deployment-" + strings.TrimSuffix(o.Name, "-"+pod.Labels[appsv1.DefaultDeploymentUniqueLabelKey])
			}
		}
	}
	return t, nil
}

// GeneratedListeners lists the filter chains that Envoy Gateway v1.10 generates
// on the port of the target listener: one chain per programmed HTTPS listener
// of the port, in Gateway order, named <namespace>/<gateway>/<listener>. The
// xDS Listener takes the name of the first listener on the port, and the QUIC
// Listener adds "-quic".
func GeneratedListeners(gw *gwapiv1.Gateway, target *gwapiv1.Listener, quic bool) []xds.Listener {
	var chains []xds.Chain
	first := ""
	for _, l := range gw.Spec.Listeners {
		if l.Port != target.Port || !listenerProgrammed(gw, l.Name) {
			continue
		}
		name := gw.Namespace + "/" + gw.Name + "/" + string(l.Name)
		if first == "" {
			first = name
		}
		if l.Protocol != gwapiv1.HTTPSProtocolType {
			continue
		}
		h := ""
		if l.Hostname != nil && *l.Hostname != "*" {
			h = string(*l.Hostname)
		}
		chains = append(chains, xds.Chain{Name: name, Hostname: h, Target: l.Name == target.Name})
	}
	out := []xds.Listener{{Name: first, Chains: chains}}
	if quic {
		out = append(out, xds.Listener{Name: first + "-quic", QUIC: true, Chains: chains})
	}
	return out
}

func listenerProgrammed(gw *gwapiv1.Gateway, name gwapiv1.SectionName) bool {
	for _, ls := range gw.Status.Listeners {
		if ls.Name == name {
			return meta.IsStatusConditionTrue(ls.Conditions, string(gwapiv1.ListenerConditionProgrammed))
		}
	}
	return false
}

// clientTrafficPolicies returns the ClientTrafficPolicies in effect for a
// listener. As in Envoy Gateway, a policy with the sectionName of the listener
// replaces the policies of the whole Gateway.
func clientTrafficPolicies(all []unstructured.Unstructured, gw *gwapiv1.Gateway, listener gwapiv1.SectionName) []unstructured.Unstructured {
	var section, whole []unstructured.Unstructured
	for _, ctp := range all {
		var spec struct {
			TargetRef       *gwapiv1.LocalPolicyTargetReferenceWithSectionName  `json:"targetRef"`
			TargetRefs      []gwapiv1.LocalPolicyTargetReferenceWithSectionName `json:"targetRefs"`
			TargetSelectors []struct {
				Kind                 string `json:"kind"`
				metav1.LabelSelector `json:",inline"`
				Namespaces           struct {
					From string `json:"from"`
				} `json:"namespaces"`
			} `json:"targetSelectors"`
		}
		b, _ := json.Marshal(ctp.Object["spec"])
		if json.Unmarshal(b, &spec) != nil {
			continue // the CRD schema of Envoy Gateway excludes this
		}
		sameNamespace := ctp.GetNamespace() == gw.Namespace
		if spec.TargetRef != nil {
			spec.TargetRefs = append(spec.TargetRefs, *spec.TargetRef)
		}
		for _, ref := range spec.TargetRefs {
			if !sameNamespace || ref.Kind != "Gateway" || string(ref.Name) != gw.Name {
				continue
			}
			if ref.SectionName == nil {
				whole = append(whole, ctp)
			} else if *ref.SectionName == listener {
				section = append(section, ctp)
			}
		}
		for _, ts := range spec.TargetSelectors {
			// A policy of another namespace also needs a ReferenceGrant. Without one, this errs towards a match.
			sel, err := metav1.LabelSelectorAsSelector(&ts.LabelSelector)
			if err == nil && ts.Kind == "Gateway" && (sameNamespace || ts.Namespaces.From == "All" || ts.Namespaces.From == "Selector") &&
				sel.Matches(labels.Set(gw.Labels)) {
				whole = append(whole, ctp)
			}
		}
	}
	if len(section) > 0 {
		return section
	}
	return whole
}

// clientTraffic reads the ClientTrafficPolicies: whether the target listener
// serves HTTP/3, and the policy that makes its port accept the PROXY protocol.
// All listeners of a port share one Envoy listener, and Envoy Gateway adds the
// PROXY protocol filter to it when any of them asks for it.
func (r *Reconciler) clientTraffic(ctx context.Context, gw *gwapiv1.Gateway, target *gwapiv1.Listener) (http3 bool, proxyProtocol string, err error) {
	list := &unstructured.UnstructuredList{}
	list.SetAPIVersion("gateway.envoyproxy.io/v1alpha1")
	list.SetKind("ClientTrafficPolicyList")
	if err := r.Client.List(ctx, list); err != nil {
		return false, "", fmt.Errorf("list ClientTrafficPolicies: %w", err)
	}
	for _, ctp := range clientTrafficPolicies(list.Items, gw, target.Name) {
		_, ok, _ := unstructured.NestedMap(ctp.Object, "spec", "http3")
		http3 = http3 || ok
	}
	for _, l := range gw.Spec.Listeners {
		if l.Port != target.Port {
			continue
		}
		for _, ctp := range clientTrafficPolicies(list.Items, gw, l.Name) {
			_, settings, _ := unstructured.NestedMap(ctp.Object, "spec", "proxyProtocol")
			enabled, _, _ := unstructured.NestedBool(ctp.Object, "spec", "enableProxyProtocol")
			if settings || enabled {
				proxyProtocol = ctp.GetNamespace() + "/" + ctp.GetName()
			}
		}
	}
	return http3, proxyProtocol, nil
}
