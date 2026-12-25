// SPDX-License-Identifier: Apache-2.0

package testenv

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"maps"
	"strconv"
	"sync/atomic"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	gwapiv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/isochore/epitaxy/internal/agentsync"
)

const deploymentLabel = "testenv.epitaxy.isochore.github.io/deployment"

// Controllers plays the controllers that envtest lacks: the Deployment,
// ReplicaSet and EndpointSlice controllers, Envoy Gateway status, and a cert-manager CA issuer
// for each entry of Issuers.
type Controllers struct {
	C       client.Client
	Nodes   []string
	Issuers map[string]*CA
	// HoldEnvoyPatch keeps EnvoyPatchPolicy objects from reporting Programmed.
	HoldEnvoyPatch atomic.Bool
	// Inject plays the pod webhook on each new pod. The default sets the annotation that the webhook
	// writes on every pod that it configured.
	Inject func(*corev1.Pod)
	// Observe, when set, sees each Deployment after its pods changed and before they become available,
	// and each EndpointSlice before its endpoints change.
	Observe func(ctx context.Context, o client.Object)
}

// Settle runs one pass of every stand-in controller in the namespaces.
func (k *Controllers) Settle(ctx context.Context, namespaces ...string) error {
	for _, ns := range namespaces {
		for _, f := range []func(context.Context, string) error{k.deployments, k.gateways, k.patches, k.routes, k.certificates, k.endpoints} {
			if err := f(ctx, ns); err != nil {
				return err
			}
		}
	}
	return nil
}

func (k *Controllers) deployments(ctx context.Context, ns string) error {
	var list appsv1.DeploymentList
	if err := k.C.List(ctx, &list, client.InNamespace(ns)); err != nil {
		return err
	}
	for i := range list.Items {
		d := &list.Items[i]
		b, _ := json.Marshal(d.Spec.Template)
		sum := sha256.Sum256(b)
		hash := hex.EncodeToString(sum[:])[:8]
		var pods corev1.PodList
		if err := k.C.List(ctx, &pods, client.InNamespace(ns), client.MatchingLabels{deploymentLabel: d.Name}); err != nil {
			return err
		}
		want := int(ptr.Deref(d.Spec.Replicas, 1))
		have := map[string]bool{}
		for _, p := range pods.Items {
			idx, _ := strconv.Atoi(p.Labels["testenv.epitaxy.isochore.github.io/index"])
			if p.Labels[appsv1.DefaultDeploymentUniqueLabelKey] != hash || idx >= want {
				if err := k.C.Delete(ctx, &p, client.GracePeriodSeconds(0)); client.IgnoreNotFound(err) != nil {
					return err
				}
				continue
			}
			have[p.Name] = true
		}
		for n := range want {
			name := fmt.Sprintf("%s-%s-%d", d.Name, hash, n)
			if have[name] {
				continue
			}
			pod := &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{
					Name: name, Namespace: ns, Labels: map[string]string{}, Annotations: map[string]string{},
					OwnerReferences: []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: d.Name + "-" + hash, UID: d.UID, Controller: ptr.To(true)}},
				},
				Spec: *d.Spec.Template.Spec.DeepCopy(),
			}
			maps.Copy(pod.Labels, d.Spec.Template.Labels)
			maps.Copy(pod.Annotations, d.Spec.Template.Annotations)
			if k.Inject != nil {
				k.Inject(pod)
			} else {
				pod.Annotations["epitaxy.isochore.github.io/injected"] = "1"
			}
			pod.Labels[deploymentLabel], pod.Labels[appsv1.DefaultDeploymentUniqueLabelKey] = d.Name, hash
			pod.Labels["testenv.epitaxy.isochore.github.io/index"] = strconv.Itoa(n)
			pod.Spec.NodeName = k.Nodes[n%len(k.Nodes)]
			if err := k.C.Create(ctx, pod); client.IgnoreAlreadyExists(err) != nil {
				return err
			}
		}
		if k.Observe != nil {
			k.Observe(ctx, d)
		}
		n := int32(want)
		d.Status = appsv1.DeploymentStatus{ObservedGeneration: d.Generation, Replicas: n, UpdatedReplicas: n, ReadyReplicas: n, AvailableReplicas: n}
		if err := k.C.Status().Update(ctx, d); client.IgnoreNotFound(err) != nil {
			return err
		}
	}
	return nil
}

// endpoints writes one EndpointSlice for each Service with a selector, with the labels of the Service.
func (k *Controllers) endpoints(ctx context.Context, ns string) error {
	var list corev1.ServiceList
	if err := k.C.List(ctx, &list, client.InNamespace(ns)); err != nil {
		return err
	}
	for _, svc := range list.Items {
		if len(svc.Spec.Selector) == 0 {
			continue
		}
		var pods corev1.PodList
		if err := k.C.List(ctx, &pods, client.InNamespace(ns), client.MatchingLabels(svc.Spec.Selector)); err != nil {
			return err
		}
		slice := &discoveryv1.EndpointSlice{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: svc.Name}}
		if _, err := controllerutil.CreateOrUpdate(ctx, k.C, slice, func() error {
			if k.Observe != nil {
				k.Observe(ctx, slice)
			}
			slice.Labels = map[string]string{discoveryv1.LabelServiceName: svc.Name}
			maps.Copy(slice.Labels, svc.Labels)
			slice.AddressType, slice.Endpoints = discoveryv1.AddressTypeIPv4, nil
			for i := range pods.Items {
				slice.Endpoints = append(slice.Endpoints, discoveryv1.Endpoint{
					Addresses: []string{fmt.Sprintf("10.0.0.%d", i+1)}, Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true)},
				})
			}
			return nil
		}); err != nil {
			return err
		}
	}
	return nil
}

func condition(t string, gen int64) metav1.Condition {
	return metav1.Condition{Type: t, Status: metav1.ConditionTrue, Reason: t, ObservedGeneration: gen, LastTransitionTime: metav1.Now()}
}

func (k *Controllers) gateways(ctx context.Context, ns string) error {
	var list gwapiv1.GatewayList
	if err := k.C.List(ctx, &list, client.InNamespace(ns)); err != nil {
		return err
	}
	for i := range list.Items {
		gw := &list.Items[i]
		gw.Status.Listeners = nil
		for _, l := range gw.Spec.Listeners {
			gw.Status.Listeners = append(gw.Status.Listeners, gwapiv1.ListenerStatus{
				Name: l.Name, SupportedKinds: []gwapiv1.RouteGroupKind{{Kind: "HTTPRoute"}},
				Conditions: []metav1.Condition{condition("Accepted", gw.Generation), condition("Programmed", gw.Generation), condition("ResolvedRefs", gw.Generation)},
			})
		}
		meta.SetStatusCondition(&gw.Status.Conditions, condition("Accepted", gw.Generation))
		meta.SetStatusCondition(&gw.Status.Conditions, condition("Programmed", gw.Generation))
		if err := k.C.Status().Update(ctx, gw); err != nil {
			return err
		}
	}
	return nil
}

func (k *Controllers) patches(ctx context.Context, ns string) error {
	list := &unstructured.UnstructuredList{}
	list.SetAPIVersion("gateway.envoyproxy.io/v1alpha1")
	list.SetKind("EnvoyPatchPolicyList")
	if err := k.C.List(ctx, list, client.InNamespace(ns)); err != nil {
		return err
	}
	for i := range list.Items {
		epp := &list.Items[i]
		gw, _, _ := unstructured.NestedString(epp.Object, "spec", "targetRef", "name")
		conds := []any{map[string]any{"type": "Accepted", "status": "True", "reason": "Accepted", "message": "", "observedGeneration": epp.GetGeneration(), "lastTransitionTime": time.Now().UTC().Format(time.RFC3339)}}
		if !k.HoldEnvoyPatch.Load() {
			conds = append(conds, map[string]any{"type": "Programmed", "status": "True", "reason": "Programmed", "message": "", "observedGeneration": epp.GetGeneration(), "lastTransitionTime": time.Now().UTC().Format(time.RFC3339)})
		}
		anc := []any{map[string]any{
			"ancestorRef":    map[string]any{"group": "gateway.networking.k8s.io", "kind": "Gateway", "name": gw},
			"controllerName": "gateway.envoyproxy.io/gatewayclass-controller",
			"conditions":     conds,
		}}
		if err := unstructured.SetNestedSlice(epp.Object, anc, "status", "ancestors"); err != nil {
			return err
		}
		if err := k.C.Status().Update(ctx, epp); err != nil {
			return err
		}
	}
	return nil
}

func (k *Controllers) routes(ctx context.Context, ns string) error {
	var list gwapiv1.HTTPRouteList
	if err := k.C.List(ctx, &list, client.InNamespace(ns)); err != nil {
		return err
	}
	for i := range list.Items {
		rt := &list.Items[i]
		rt.Status.Parents = nil
		for _, ref := range rt.Spec.ParentRefs {
			rt.Status.Parents = append(rt.Status.Parents, gwapiv1.RouteParentStatus{
				ParentRef: ref, ControllerName: "gateway.envoyproxy.io/gatewayclass-controller",
				Conditions: []metav1.Condition{condition("Accepted", rt.Generation)},
			})
		}
		if err := k.C.Status().Update(ctx, rt); err != nil {
			return err
		}
	}
	return nil
}

// certificates signs pending CertificateRequests with the CA of their issuer name.
func (k *Controllers) certificates(ctx context.Context, ns string) error {
	list := &unstructured.UnstructuredList{}
	list.SetGroupVersionKind(agentsync.CertificateRequestGVK.GroupVersion().WithKind("CertificateRequestList"))
	if err := k.C.List(ctx, list, client.InNamespace(ns)); err != nil {
		return err
	}
	for i := range list.Items {
		cr := &list.Items[i]
		if done, _, _, _ := agentsync.CertificateRequestResult(cr); done {
			continue
		}
		issuer, _, _ := unstructured.NestedString(cr.Object, "spec", "issuerRef", "name")
		ca := k.Issuers[issuer]
		if ca == nil {
			continue
		}
		req, _, _ := unstructured.NestedString(cr.Object, "spec", "request")
		b, err := base64.StdEncoding.DecodeString(req)
		if err != nil {
			return err
		}
		block, _ := pem.Decode(b)
		csr, err := x509.ParseCertificateRequest(block.Bytes)
		if err != nil {
			return err
		}
		ready := map[string]any{"type": "Ready", "status": "True", "reason": "Issued", "message": "issued", "lastTransitionTime": time.Now().UTC().Format(time.RFC3339)}
		status := map[string]any{"conditions": []any{ready}}
		if crt, err := ca.Sign(&x509.Certificate{URIs: csr.URIs, DNSNames: csr.DNSNames}, csr.PublicKey); err != nil {
			ready["status"], ready["reason"], ready["message"] = "False", "Failed", err.Error()
		} else {
			root := ca.PEM
			if ca.Root != nil {
				crt, root = append(crt, ca.PEM...), ca.Root
			}
			status["certificate"], status["ca"] = base64.StdEncoding.EncodeToString(crt), base64.StdEncoding.EncodeToString(root)
		}
		if err := unstructured.SetNestedMap(cr.Object, status, "status"); err != nil {
			return err
		}
		if err := k.C.Status().Update(ctx, cr); err != nil {
			return err
		}
	}
	return nil
}
