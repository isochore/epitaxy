// SPDX-License-Identifier: Apache-2.0

package agentsync

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/watch"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gwapiv1 "sigs.k8s.io/gateway-api/apis/v1"

	v1alpha1 "github.com/isochore/epitaxy/api/v1alpha1"
	"github.com/isochore/epitaxy/internal/composite"
	agilityv1 "github.com/isochore/epitaxy/proto/epitaxy/agility/v1"
)

const (
	maxCSRBytes   = 32 << 10
	maxRequestID  = 128
	certDuration  = "24h"
	issueTimeout  = 5 * time.Minute
	podUIDIndex   = "metadata.uid"
	annotationPod = "epitaxy.isochore.github.io/pod-uid"
	annotationSlt = "epitaxy.isochore.github.io/slot"
	annotationPol = "epitaxy.isochore.github.io/policy"
)

// CertificateRequestGVK is the cert-manager CertificateRequest kind.
var CertificateRequestGVK = schema.GroupVersionKind{Group: "cert-manager.io", Version: "v1", Kind: "CertificateRequest"}

var oidSubjectAltName = asn1.ObjectIdentifier{2, 5, 29, 17}

// IndexPodsByUID adds the cache index that Broker uses to find a pod by UID.
func IndexPodsByUID(ctx context.Context, i client.FieldIndexer) error {
	return i.IndexField(ctx, &corev1.Pod{}, podUIDIndex, func(o client.Object) []string { return []string{string(o.GetUID())} })
}

// SystemNamespace holds the internal CA issuer and the telemetry client CertificateRequests.
const SystemNamespace = "epitaxy-system"

// Broker validates IssueRequest messages and brokers them to cert-manager.
type Broker struct {
	Client        client.Client
	Watcher       client.WithWatch
	TrustDomain   string
	ClusterDomain string
	Protected     []string
	// EnvoyGatewayNamespace is where the controller of Envoy Gateway runs the proxies of all Gateways.
	EnvoyGatewayNamespace string
	// InternalCA is the cert-manager issuer of the Epitaxy internal CA in epitaxy-system.
	InternalCA *v1alpha1.ExternalIssuerReference
}

// Collect deletes the brokered CertificateRequests in namespace that have no
// owner reference and whose pod no longer exists.
func (b *Broker) Collect(ctx context.Context, namespace string) error {
	list := &unstructured.UnstructuredList{}
	list.SetGroupVersionKind(CertificateRequestGVK.GroupVersion().WithKind("CertificateRequestList"))
	if err := b.Watcher.List(ctx, list, client.InNamespace(namespace)); err != nil {
		return fmt.Errorf("list CertificateRequests: %w", err)
	}
	for i := range list.Items {
		cr := &list.Items[i]
		uid := cr.GetAnnotations()[annotationPod]
		if uid == "" || len(cr.GetOwnerReferences()) > 0 {
			continue
		}
		var pods corev1.PodList
		if err := b.Client.List(ctx, &pods, client.MatchingFields{podUIDIndex: uid}); err != nil {
			return fmt.Errorf("find pod %s: %w", uid, err)
		}
		if len(pods.Items) > 0 {
			continue
		}
		if err := b.Client.Delete(ctx, cr); client.IgnoreNotFound(err) != nil {
			return fmt.Errorf("delete CertificateRequest %s: %w", cr.GetName(), err)
		}
	}
	return nil
}

// PQCRequests returns, by pod UID, the newest issued CertificateRequest of
// CREDENTIAL_SLOT_PQC of the pods of a policy with native pods.
func (b *Broker) PQCRequests(ctx context.Context, p *v1alpha1.CryptoMigrationPolicy) (map[string]*unstructured.Unstructured, error) {
	list := &unstructured.UnstructuredList{}
	list.SetGroupVersionKind(CertificateRequestGVK.GroupVersion().WithKind("CertificateRequestList"))
	if err := b.Watcher.List(ctx, list, client.InNamespace(p.Namespace)); err != nil {
		return nil, fmt.Errorf("list CertificateRequests: %w", err)
	}
	out := map[string]*unstructured.Unstructured{}
	for i := range list.Items {
		cr := &list.Items[i]
		a := cr.GetAnnotations()
		uid := a[annotationPod]
		if uid == "" || a[annotationSlt] != annotationSlot(agilityv1.CredentialSlot_CREDENTIAL_SLOT_PQC) || a[annotationPol] != p.Namespace+"/"+p.Name {
			continue
		}
		if done, _, _, err := CertificateRequestResult(cr); !done || err != nil {
			continue
		}
		if old := out[uid]; old == nil || old.GetCreationTimestamp().Time.Before(cr.GetCreationTimestamp().Time) {
			out[uid] = cr
		}
	}
	return out, nil
}

// Issue validates req from the agent on node and returns the chain, or a response with Error set.
func (b *Broker) Issue(ctx context.Context, node string, req *agilityv1.IssueRequest) *agilityv1.IssueResponse {
	resp := &agilityv1.IssueResponse{RequestId: req.GetRequestId(), PodUid: req.GetPodUid(), Slot: req.GetSlot()}
	if err := b.issue(ctx, node, req, resp); err != nil {
		resp.CertificateChainPem, resp.TrustBundlePem, resp.NotAfter = "", "", nil
		resp.Error = err.Error()
	}
	return resp
}

func (b *Broker) issue(ctx context.Context, node string, req *agilityv1.IssueRequest, resp *agilityv1.IssueResponse) error {
	if len(req.GetRequestId()) == 0 || len(req.GetRequestId()) > maxRequestID {
		return fmt.Errorf("request_id must have 1 to %d bytes", maxRequestID)
	}
	if len(req.GetCsrPem()) > maxCSRBytes {
		return fmt.Errorf("csr_pem exceeds %d bytes", maxCSRBytes)
	}
	telemetry := req.GetSlot() == agilityv1.CredentialSlot_CREDENTIAL_SLOT_TELEMETRY_CLIENT
	if req.GetSlot() != agilityv1.CredentialSlot_CREDENTIAL_SLOT_CLASSICAL && req.GetSlot() != agilityv1.CredentialSlot_CREDENTIAL_SLOT_PQC && !telemetry {
		return errors.New("slot must be CLASSICAL, PQC or TELEMETRY_CLIENT")
	}
	pod, err := b.pod(ctx, req.GetPodUid())
	if err != nil {
		return err
	}
	if pod.Spec.NodeName != node {
		return fmt.Errorf("pod %s is not on node %s", req.GetPodUid(), node)
	}
	policy, err := b.policyOf(ctx, pod)
	if err != nil {
		return err
	}
	// The Envoy pods of a Gateway run in the Envoy Gateway namespace, which is protected by default.
	if slices.Contains(b.Protected, pod.Namespace) && policy.Spec.RolloutStrategy.ExecutionMode != "DownstreamListenerWeighted" {
		return fmt.Errorf("pod %s is in protected namespace %s", req.GetPodUid(), pod.Namespace)
	}
	if policy.Namespace != req.GetPolicyNamespace() || policy.Name != req.GetPolicyName() {
		return fmt.Errorf("pod %s is selected by policy %s/%s, not %s/%s", req.GetPodUid(), policy.Namespace, policy.Name, req.GetPolicyNamespace(), req.GetPolicyName())
	}
	mode := policy.Spec.CredentialBindings.DeliveryMode
	// A proxy that keeps its own certificate needs only the one for its access log.
	logOnly := mode == "ExistingCertificate" && telemetry && policy.Spec.RolloutStrategy.ExecutionMode == "DownstreamListenerWeighted"
	if mode != "EnvoySds" && mode != "EpitaxyCsiEphemeral" && !logOnly {
		return fmt.Errorf("policy delivery mode %s does not broker certificates", mode)
	}
	want, err := b.Identities(ctx, policy, pod)
	if err != nil {
		return err
	}
	// The CertificateRequest lives where its issuer can sign: the pod namespace,
	// the policy namespace for Envoy pods of a Gateway, and epitaxy-system for
	// the telemetry client certificate of the internal CA.
	namespace, issuer := pod.Namespace, (*v1alpha1.ExternalIssuerReference)(nil)
	switch {
	case telemetry:
		if (mode != "EnvoySds" && !logOnly) || b.InternalCA == nil {
			return errors.New("only Envoy pods get a telemetry client certificate, from the internal CA issuer")
		}
		want.DNS, namespace, issuer = nil, SystemNamespace, b.InternalCA
	default:
		if issuer, err = issuerFor(policy, req.GetSlot()); err != nil {
			return err
		}
		if policy.Spec.RolloutStrategy.ExecutionMode == "DownstreamListenerWeighted" {
			namespace = policy.Namespace
		}
	}
	csr, err := ValidateCSR([]byte(req.GetCsrPem()), want, keyCheck(policy, req.GetSlot()))
	if err != nil {
		return err
	}
	cr := certificateRequest(namespace, pod, policy, req, issuer, csr)
	if err := b.Client.Create(ctx, cr); err != nil && !apierrors.IsAlreadyExists(err) {
		return fmt.Errorf("create CertificateRequest: %w", err)
	}
	chain, ca, err := b.wait(ctx, cr.GetNamespace(), cr.GetName(), req.GetPodUid(), annotationSlot(req.GetSlot()))
	if err != nil {
		return err
	}
	leaf, err := checkLeaf(chain, csr.RawSubjectPublicKeyInfo, want)
	if err != nil {
		return err
	}
	resp.CertificateChainPem, resp.TrustBundlePem, resp.NotAfter = string(chain), string(ca), timestamppb.New(leaf.NotAfter)
	return nil
}

func (b *Broker) pod(ctx context.Context, uid string) (*corev1.Pod, error) {
	if len(uid) > 64 || uid == "" {
		return nil, errors.New("invalid pod_uid")
	}
	var pods corev1.PodList
	if err := b.Client.List(ctx, &pods, client.MatchingFields{podUIDIndex: uid}); err != nil {
		return nil, fmt.Errorf("find pod %s: %w", uid, err)
	}
	if len(pods.Items) != 1 || pods.Items[0].DeletionTimestamp != nil {
		return nil, fmt.Errorf("pod %s does not exist", uid)
	}
	return &pods.Items[0], nil
}

// policyOf returns the policy that selects pod. Exactly one policy must select it.
func (b *Broker) policyOf(ctx context.Context, pod *corev1.Pod) (*v1alpha1.CryptoMigrationPolicy, error) {
	var list v1alpha1.CryptoMigrationPolicyList
	if err := b.Client.List(ctx, &list); err != nil {
		return nil, fmt.Errorf("list policies: %w", err)
	}
	var found []*v1alpha1.CryptoMigrationPolicy
	for i := range list.Items {
		if Selects(&list.Items[i], pod, b.EnvoyGatewayNamespace) {
			found = append(found, &list.Items[i])
		}
	}
	if len(found) != 1 {
		return nil, fmt.Errorf("pod %s/%s is selected by %d policies, want exactly one", pod.Namespace, pod.Name, len(found))
	}
	return found[0], nil
}

// Selects reports whether the status.targetPodSelector of policy p selects pod.
func Selects(p *v1alpha1.CryptoMigrationPolicy, pod *corev1.Pod, envoyGatewayNamespace string) bool {
	return p.DeletionTimestamp == nil && p.Status.TargetPodSelector != nil && Matches(p, p.Status.TargetPodSelector, pod, envoyGatewayNamespace)
}

// Matches is the rule for every pod that policy p selects with ls. Labels do not prove who made a
// pod, so the pod must run in the policy namespace. For DownstreamListenerWeighted it can also run
// in envoyGatewayNamespace, where Envoy Gateway makes the proxies of all Gateways.
func Matches(p *v1alpha1.CryptoMigrationPolicy, ls *metav1.LabelSelector, pod *corev1.Pod, envoyGatewayNamespace string) bool {
	inGateway := p.Spec.RolloutStrategy.ExecutionMode == "DownstreamListenerWeighted" && pod.Namespace == envoyGatewayNamespace
	if IsMirror(pod) || (pod.Namespace != p.Namespace && !inGateway) {
		return false
	}
	sel, err := metav1.LabelSelectorAsSelector(ls)
	return err == nil && !sel.Empty() && sel.Matches(labels.Set(pod.Labels))
}

// IsMirror reports whether pod is the API object of a static pod. A kubelet can create one in every
// namespace with every label, and can create no other pod. Nobody can remove the annotation later.
func IsMirror(pod *corev1.Pod) bool {
	_, ok := pod.Annotations[corev1.MirrorPodAnnotationKey]
	return ok
}

// Identities returns the URI and DNS names that a certificate of pod must carry.
func (b *Broker) Identities(ctx context.Context, p *v1alpha1.CryptoMigrationPolicy, pod *corev1.Pod) (Identity, error) {
	sa := pod.Spec.ServiceAccountName
	if sa == "" {
		sa = "default"
	}
	id := Identity{URI: fmt.Sprintf("spiffe://%s/ns/%s/sa/%s", b.TrustDomain, pod.Namespace, sa)}
	if p.Spec.RolloutStrategy.ExecutionMode == "DownstreamListenerWeighted" {
		hosts, err := listenerHostnames(ctx, b.Client, p)
		if err != nil {
			return Identity{}, err
		}
		id.DNS = hosts
	} else {
		var svcs corev1.ServiceList
		if err := b.Client.List(ctx, &svcs, client.InNamespace(pod.Namespace)); err != nil {
			return Identity{}, fmt.Errorf("list services: %w", err)
		}
		for _, s := range svcs.Items {
			// During a weighted rollout the operator narrows the Service to the baseline pods. The
			// gateway still verifies the name of that Service on the canary pods.
			sel := maps.Clone(s.Spec.Selector)
			if sel["epitaxy.isochore.github.io/cohort"] == "baseline" {
				delete(sel, "epitaxy.isochore.github.io/cohort")
			}
			if len(sel) > 0 && labels.SelectorFromSet(sel).Matches(labels.Set(pod.Labels)) {
				id.DNS = append(id.DNS, s.Name+"."+s.Namespace+".svc", s.Name+"."+s.Namespace+".svc."+b.ClusterDomain)
			}
		}
	}
	slices.Sort(id.DNS)
	id.DNS = slices.Compact(id.DNS)
	return id, nil
}

func listenerHostnames(ctx context.Context, c client.Reader, p *v1alpha1.CryptoMigrationPolicy) ([]string, error) {
	var out []string
	for _, ref := range p.Spec.TargetRefs {
		if ref.Kind != "Gateway" {
			continue
		}
		var gw gwapiv1.Gateway
		if err := c.Get(ctx, client.ObjectKey{Namespace: p.Namespace, Name: string(ref.Name)}, &gw); err != nil {
			return nil, fmt.Errorf("get Gateway %s: %w", ref.Name, err)
		}
		for _, l := range gw.Spec.Listeners {
			if (ref.SectionName == nil || *ref.SectionName == l.Name) && l.Hostname != nil && *l.Hostname != "*" {
				out = append(out, string(*l.Hostname))
			}
		}
	}
	return out, nil
}

// Identity is the exact set of names a workload certificate carries.
type Identity struct {
	URI string
	DNS []string // sorted
}

// KeyCheck validates the public key of a CSR for a slot.
type KeyCheck func(crypto.PublicKey) error

func keyCheck(p *v1alpha1.CryptoMigrationPolicy, slot agilityv1.CredentialSlot) KeyCheck {
	if slot != agilityv1.CredentialSlot_CREDENTIAL_SLOT_PQC {
		return func(k crypto.PublicKey) error {
			if e, ok := k.(*ecdsa.PublicKey); ok && e.Curve == elliptic.P256() {
				return nil
			}
			return errors.New("the classical slot needs an ECDSA P-256 key")
		}
	}
	alg := p.Spec.TargetProfile.TargetSignatureAlgorithm
	return func(k crypto.PublicKey) error {
		if p.Spec.TargetProfile.CertificateStrategy == "ClassicalCertWithHybridKEM" {
			return errors.New("the policy has no PQC slot")
		}
		if c, ok := k.(*composite.PublicKey); ok && c.Alg.Name == alg {
			return nil
		}
		params, ok := MLDSAParameters(alg)
		if _, err := composite.ByName(alg); !ok && err != nil {
			return fmt.Errorf("the operator cannot validate %s keys", alg)
		}
		if m, isMLDSA := k.(*mldsa.PublicKey); ok && isMLDSA && m.Parameters() == params {
			return nil
		}
		return fmt.Errorf("the PQC slot needs an %s key", alg)
	}
}

// MLDSAParameters maps an RFC 9881 algorithm name to its parameter set.
func MLDSAParameters(name string) (mldsa.Parameters, bool) {
	switch name {
	case "ML-DSA-44":
		return mldsa.MLDSA44(), true
	case "ML-DSA-65":
		return mldsa.MLDSA65(), true
	case "ML-DSA-87":
		return mldsa.MLDSA87(), true
	}
	return mldsa.Parameters{}, false
}

// ValidateCSR parses exactly one PEM CERTIFICATE REQUEST, checks its signature
// and key, and requires exactly the identities in want: no subject, no other
// names and no extension other than subjectAltName.
func ValidateCSR(pemBytes []byte, want Identity, checkKey KeyCheck) (*x509.CertificateRequest, error) {
	block, rest := pem.Decode(pemBytes)
	if block == nil || block.Type != "CERTIFICATE REQUEST" || len(bytes.TrimSpace(rest)) != 0 || len(block.Headers) != 0 {
		return nil, errors.New("csr_pem must hold exactly one CERTIFICATE REQUEST block")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse CSR: %w", err)
	}
	// crypto/x509 has no Composite ML-DSA: it leaves the key nil and cannot check the signature.
	key := csr.PublicKey
	if pk, perr := composite.ParsePKIX(csr.RawSubjectPublicKeyInfo); perr == nil {
		key, err = pk, composite.VerifySigned(pk, csr.Raw)
	} else {
		err = csr.CheckSignature()
	}
	if err != nil {
		return nil, fmt.Errorf("CSR signature: %w", err)
	}
	if err := checkKey(key); err != nil {
		return nil, err
	}
	if len(csr.Subject.Names) != 0 {
		return nil, errors.New("CSR subject must be empty")
	}
	for _, e := range csr.Extensions {
		if !e.Id.Equal(oidSubjectAltName) {
			return nil, fmt.Errorf("CSR carries extension %s", e.Id)
		}
	}
	if len(csr.EmailAddresses) != 0 || len(csr.IPAddresses) != 0 {
		return nil, errors.New("CSR carries email or IP names")
	}
	if err := matchNames(csr.URIs, csr.DNSNames, want); err != nil {
		return nil, fmt.Errorf("CSR %w", err)
	}
	return csr, nil
}

func matchNames(uris []*url.URL, dns []string, want Identity) error {
	if len(uris) != 1 || uris[0].String() != want.URI {
		return fmt.Errorf("URI names %v, want exactly %s", uris, want.URI)
	}
	got := slices.Sorted(slices.Values(dns))
	if !slices.Equal(got, want.DNS) {
		return fmt.Errorf("DNS names %v, want exactly %v", got, want.DNS)
	}
	return nil
}

func issuerFor(p *v1alpha1.CryptoMigrationPolicy, slot agilityv1.CredentialSlot) (*v1alpha1.ExternalIssuerReference, error) {
	ref := p.Spec.CredentialBindings.ClassicalFallbackIssuerRef
	if slot == agilityv1.CredentialSlot_CREDENTIAL_SLOT_PQC {
		ref = p.Spec.CredentialBindings.PqcIssuerRef
	}
	if ref == nil {
		return nil, fmt.Errorf("policy %s/%s has no issuer for slot %s", p.Namespace, p.Name, slot)
	}
	return ref, nil
}

func annotationSlot(s agilityv1.CredentialSlot) string {
	switch s {
	case agilityv1.CredentialSlot_CREDENTIAL_SLOT_PQC:
		return "pqc"
	case agilityv1.CredentialSlot_CREDENTIAL_SLOT_TELEMETRY_CLIENT:
		return "telemetry-client"
	}
	return "classical"
}

// IssuerRefObject is the cert-manager issuerRef of an Epitaxy issuer reference.
func IssuerRefObject(ref *v1alpha1.ExternalIssuerReference) map[string]any {
	kind, group := ref.Kind, ref.Group
	if kind == "" {
		kind = "Issuer"
	}
	if group == "" {
		group = "cert-manager.io"
	}
	return map[string]any{"name": ref.Name, "kind": kind, "group": group}
}

func certificateRequest(namespace string, pod *corev1.Pod, p *v1alpha1.CryptoMigrationPolicy, req *agilityv1.IssueRequest, issuer *v1alpha1.ExternalIssuerReference, csr *x509.CertificateRequest) *unstructured.Unstructured {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "%s\x00%s\x00", pod.UID, annotationSlot(req.GetSlot()))
	h.Write(csr.Raw)
	name := "epitaxy-" + hex.EncodeToString(h.Sum(nil))[:24]
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr.Raw})
	u := &unstructured.Unstructured{Object: map[string]any{
		"spec": map[string]any{
			"request":   base64.StdEncoding.EncodeToString(csrPEM),
			"issuerRef": IssuerRefObject(issuer),
			"duration":  certDuration,
			"isCA":      false,
			"usages":    []any{"digital signature", "server auth", "client auth"},
		},
	}}
	u.SetGroupVersionKind(CertificateRequestGVK)
	u.SetNamespace(namespace)
	u.SetName(name)
	u.SetAnnotations(map[string]string{annotationPod: string(pod.UID), annotationSlt: annotationSlot(req.GetSlot()), annotationPol: p.Namespace + "/" + p.Name})
	// An owner reference cannot cross namespaces; Collect removes the others when the pod is gone.
	if namespace == pod.Namespace {
		u.SetOwnerReferences([]metav1.OwnerReference{{APIVersion: "v1", Kind: "Pod", Name: pod.Name, UID: pod.UID}})
	}
	return u
}

// wait watches the CertificateRequest until it is Ready, failed or denied.
func (b *Broker) wait(ctx context.Context, namespace, name, podUID, slot string) (chain, ca []byte, err error) {
	ctx, cancel := context.WithTimeout(ctx, issueTimeout)
	defer cancel()
	for {
		cr := &unstructured.Unstructured{}
		cr.SetGroupVersionKind(CertificateRequestGVK)
		if err := b.Watcher.Get(ctx, client.ObjectKey{Namespace: namespace, Name: name}, cr); err != nil {
			return nil, nil, fmt.Errorf("get CertificateRequest %s: %w", name, err)
		}
		if a := cr.GetAnnotations(); a[annotationPod] != podUID || a[annotationSlt] != slot {
			return nil, nil, fmt.Errorf("CertificateRequest %s belongs to another request", name)
		}
		if done, chain, ca, err := CertificateRequestResult(cr); done {
			return chain, ca, err
		}
		list := &unstructured.UnstructuredList{}
		list.SetGroupVersionKind(CertificateRequestGVK.GroupVersion().WithKind("CertificateRequestList"))
		w, err := b.Watcher.Watch(ctx, list, client.InNamespace(namespace), client.MatchingFields{"metadata.name": name},
			&client.ListOptions{Raw: &metav1.ListOptions{ResourceVersion: cr.GetResourceVersion()}})
		if err != nil {
			return nil, nil, fmt.Errorf("watch CertificateRequest %s: %w", name, err)
		}
		for ev := range w.ResultChan() {
			if ev.Type == watch.Error {
				break
			}
			if u, ok := ev.Object.(*unstructured.Unstructured); ok {
				if done, chain, ca, err := CertificateRequestResult(u); done {
					w.Stop()
					return chain, ca, err
				}
			}
		}
		w.Stop()
		if ctx.Err() != nil {
			return nil, nil, fmt.Errorf("CertificateRequest %s not ready: %w", name, ctx.Err())
		}
	}
}

// CertificateRequestResult reads a CertificateRequest status. done is false while it is pending.
func CertificateRequestResult(cr *unstructured.Unstructured) (done bool, chain, ca []byte, err error) {
	conds, _, _ := unstructured.NestedSlice(cr.Object, "status", "conditions")
	var cs []metav1.Condition
	for _, c := range conds {
		m, _ := c.(map[string]any)
		t, _ := m["type"].(string)
		s, _ := m["status"].(string)
		r, _ := m["reason"].(string)
		msg, _ := m["message"].(string)
		cs = append(cs, metav1.Condition{Type: t, Status: metav1.ConditionStatus(s), Reason: r, Message: msg})
	}
	for _, t := range []string{"Denied", "InvalidRequest"} {
		if c := meta.FindStatusCondition(cs, t); c != nil && c.Status == metav1.ConditionTrue {
			return true, nil, nil, fmt.Errorf("CertificateRequest %s: %s: %s", cr.GetName(), t, c.Message)
		}
	}
	ready := meta.FindStatusCondition(cs, "Ready")
	switch {
	case ready == nil:
		return false, nil, nil, nil
	case ready.Status == metav1.ConditionFalse && (ready.Reason == "Failed" || ready.Reason == "Denied"):
		return true, nil, nil, fmt.Errorf("CertificateRequest %s: %s: %s", cr.GetName(), ready.Reason, ready.Message)
	case ready.Status != metav1.ConditionTrue:
		return false, nil, nil, nil
	}
	cert, _, _ := unstructured.NestedString(cr.Object, "status", "certificate")
	caB64, _, _ := unstructured.NestedString(cr.Object, "status", "ca")
	chain, err = base64.StdEncoding.DecodeString(cert)
	if err != nil || len(chain) == 0 {
		return true, nil, nil, fmt.Errorf("CertificateRequest %s is Ready without a certificate", cr.GetName())
	}
	ca, err = base64.StdEncoding.DecodeString(caB64)
	if err != nil {
		return true, nil, nil, fmt.Errorf("CertificateRequest %s: decode status.ca: %w", cr.GetName(), err)
	}
	return true, chain, ca, nil
}

// checkLeaf verifies that the issued leaf has the requested key and exactly the expected names.
func checkLeaf(chain, spki []byte, want Identity) (*x509.Certificate, error) {
	block, _ := pem.Decode(chain)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("issued chain has no certificate")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse issued certificate: %w", err)
	}
	if !bytes.Equal(leaf.RawSubjectPublicKeyInfo, spki) {
		return nil, errors.New("issued certificate has another key")
	}
	if err := matchNames(leaf.URIs, leaf.DNSNames, want); err != nil {
		return nil, fmt.Errorf("issued certificate %w", err)
	}
	return leaf, nil
}
