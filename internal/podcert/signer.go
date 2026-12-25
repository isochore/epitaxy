// SPDX-License-Identifier: Apache-2.0

// Package podcert is the PodCertificateRequest signer epitaxy.isochore.github.io/workload of
// delivery mode ControlPlanePodCertificateRequest. The
// kubelet generates the pod key; the operator checks the request against the
// pod, its node, its service account and the policy, and signs with an
// intermediate CA that cert-manager issues into epitaxy-system.
package podcert

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	certificatesv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	certificatesv1ac "k8s.io/client-go/applyconfigurations/certificates/v1"
	metav1ac "k8s.io/client-go/applyconfigurations/meta/v1"
	"k8s.io/utils/clock"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	v1alpha1 "github.com/isochore/epitaxy/api/v1alpha1"
	"github.com/isochore/epitaxy/internal/admission"
	"github.com/isochore/epitaxy/internal/agentsync"
	"github.com/isochore/epitaxy/internal/featuregate"
	"github.com/isochore/epitaxy/internal/rollout"
)

// +kubebuilder:rbac:groups=certificates.k8s.io,resources=podcertificaterequests,verbs=get;list;watch
// +kubebuilder:rbac:groups=certificates.k8s.io,resources=podcertificaterequests/status,verbs=update
// +kubebuilder:rbac:groups=certificates.k8s.io,resources=signers,resourceNames=epitaxy.isochore.github.io/workload,verbs=sign;attest
// +kubebuilder:rbac:groups=cert-manager.io,namespace=epitaxy-system,resources=certificates,verbs=get;create

const (
	SignerName       = rollout.SignerName
	namespace        = "epitaxy-system"
	maxLifetime      = 86400 * time.Second
	minLifetime      = 3600 * time.Second
	intermediateLife = "720h"
	fieldOwner       = client.FieldOwner("epitaxy-operator")

	annotationRoot          = "epitaxy.isochore.github.io/current-root"
	annotationOldRoots      = "epitaxy.isochore.github.io/previous-roots"
	annotationOldRootsUntil = "epitaxy.isochore.github.io/previous-roots-until"
)

// Denied reasons. UnsupportedKeyType and InvalidUnverifiedUserAnnotations are the reasons of the Kubernetes API.
const (
	ReasonUnsupportedKeyType = certificatesv1.PodCertificateRequestConditionUnsupportedKeyType
	ReasonUserAnnotations    = certificatesv1.PodCertificateRequestConditionInvalidUserConfig
	ReasonPodMismatch        = "PodMismatch"
	ReasonNotSelected        = "NotSelected"
	ReasonIssuerMissing      = "IssuerMissing"
	ReasonIssuerScope        = "IssuerNotClusterScoped"
)

var certificateGVK = schema.GroupVersionKind{Group: "cert-manager.io", Version: "v1", Kind: "Certificate"}

// Signer reconciles PodCertificateRequests for signer epitaxy.isochore.github.io/workload.
type Signer struct {
	Client client.Client
	// APIReader reads pods, the intermediate Certificates and their Secrets without a cache.
	APIReader client.Reader
	// Broker gives the identities of a pod, the same names as the brokered modes.
	Broker    *agentsync.Broker
	Protected []string
	Gates     featuregate.Gates
	Clock     clock.Clock
	Log       logr.Logger
}

func (s *Signer) SetupWithManager(mgr ctrl.Manager) error {
	ours := predicate.NewPredicateFuncs(func(o client.Object) bool {
		pcr, ok := o.(*certificatesv1.PodCertificateRequest)
		return ok && pcr.Spec.SignerName == SignerName
	})
	return ctrl.NewControllerManagedBy(mgr).Named("podcertificaterequest").
		For(&certificatesv1.PodCertificateRequest{}, builder.WithPredicates(ours)).
		Complete(s)
}

func (s *Signer) Reconcile(ctx context.Context, req reconcile.Request) (reconcile.Result, error) {
	var pcr certificatesv1.PodCertificateRequest
	if err := s.Client.Get(ctx, req.NamespacedName, &pcr); err != nil {
		return reconcile.Result{}, client.IgnoreNotFound(err)
	}
	for _, t := range []string{certificatesv1.PodCertificateRequestConditionTypeIssued, certificatesv1.PodCertificateRequestConditionTypeDenied, certificatesv1.PodCertificateRequestConditionTypeFailed} {
		if meta.FindStatusCondition(pcr.Status.Conditions, t) != nil {
			return reconcile.Result{}, nil
		}
	}
	d, err := s.decide(ctx, &pcr)
	if err != nil {
		return reconcile.Result{}, err
	}
	if d.wait {
		return reconcile.Result{RequeueAfter: 5 * time.Second}, nil
	}
	ctype := certificatesv1.PodCertificateRequestConditionTypeIssued
	switch {
	case d.denied != "":
		ctype = certificatesv1.PodCertificateRequestConditionTypeDenied
	case d.failed != "":
		ctype = certificatesv1.PodCertificateRequestConditionTypeFailed
	}
	reason := d.denied + d.failed
	if reason == "" {
		reason = "Issued"
		pcr.Status.CertificateChain = d.chain
		pcr.Status.NotBefore, pcr.Status.NotAfter, pcr.Status.BeginRefreshAt = &metav1.Time{Time: d.notBefore}, &metav1.Time{Time: d.notAfter}, &metav1.Time{Time: d.refresh}
	}
	meta.SetStatusCondition(&pcr.Status.Conditions, metav1.Condition{Type: ctype, Status: metav1.ConditionTrue, Reason: reason, Message: d.msg, ObservedGeneration: pcr.Generation})
	if err := s.Client.Status().Update(ctx, &pcr); err != nil {
		return reconcile.Result{}, fmt.Errorf("update PodCertificateRequest status: %w", err)
	}
	s.Log.Info("PodCertificateRequest "+ctype, "request", req.NamespacedName, "reason", reason, "message", d.msg)
	return reconcile.Result{}, nil
}

type decision struct {
	wait                         bool
	denied, failed, msg          string
	chain                        string
	notBefore, notAfter, refresh time.Time
}

func deny(reason, format string, a ...any) (decision, error) {
	return decision{denied: reason, msg: fmt.Sprintf(format, a...)}, nil
}

func (s *Signer) decide(ctx context.Context, pcr *certificatesv1.PodCertificateRequest) (decision, error) {
	spec := &pcr.Spec
	if len(spec.UnverifiedUserAnnotations) > 0 {
		return deny(ReasonUserAnnotations, "signer %s supports no user annotations", SignerName)
	}
	if slices.Contains(s.Protected, pcr.Namespace) {
		return deny(ReasonNotSelected, "namespace %s is protected", pcr.Namespace)
	}
	pod, err := s.pod(ctx, pcr.Namespace, spec.PodName)
	if err != nil {
		return decision{}, err
	}
	sa := "default"
	if pod != nil && pod.Spec.ServiceAccountName != "" {
		sa = pod.Spec.ServiceAccountName
	}
	switch {
	case pod == nil || pod.UID != spec.PodUID || pod.DeletionTimestamp != nil:
		return deny(ReasonPodMismatch, "pod %s/%s with UID %s does not exist", pcr.Namespace, spec.PodName, spec.PodUID)
	case pod.Spec.NodeName != string(spec.NodeName):
		return deny(ReasonPodMismatch, "pod %s runs on node %q, not on %s", pod.Name, pod.Spec.NodeName, spec.NodeName)
	case sa != spec.ServiceAccountName:
		return deny(ReasonPodMismatch, "pod %s runs as service account %s, not %s", pod.Name, sa, spec.ServiceAccountName)
	}
	// Live, as for the pod: a denial is final for the kubelet.
	p, err := admission.SelectingPolicy(ctx, s.APIReader, pod)
	if err != nil {
		return decision{}, err
	}
	switch {
	case p == nil:
		return deny(ReasonNotSelected, "no single CryptoMigrationPolicy selects pod %s", pod.Name)
	case p.Spec.CredentialBindings.DeliveryMode != rollout.PCR || p.Spec.CredentialBindings.PodCertificateSignerName != SignerName:
		return deny(ReasonNotSelected, "policy %s/%s does not deliver credentials through signer %s", p.Namespace, p.Name, SignerName)
	}
	csr, err := x509.ParseCertificateRequest(spec.StubPKCS10Request)
	if err != nil {
		return deny(ReasonUnsupportedKeyType, "parse stubPKCS10Request: %v", err)
	}
	slot, ok := s.slot(p, csr.PublicKey)
	if !ok {
		return deny(ReasonUnsupportedKeyType, "signer %s signs ECDSAP256 keys%s", SignerName, s.mldsaHint(p))
	}
	id, err := s.Broker.Identities(ctx, p, pod)
	if err != nil {
		return decision{}, err
	}
	ca, err := s.intermediate(ctx, p, slot)
	if err != nil || ca == nil {
		var bad *issuerError
		if errors.As(err, &bad) {
			return decision{failed: bad.reason, msg: bad.msg}, nil
		}
		return decision{wait: ca == nil && err == nil}, err
	}
	return s.sign(pcr, csr.PublicKey, id, ca)
}

// pod reads the pod from the API server. The kubelet requests the certificate
// right after it starts the pod, when the cache can still hold the pod before
// its binding, and a denial on stale data would be final.
func (s *Signer) pod(ctx context.Context, ns, name string) (*corev1.Pod, error) {
	var pod corev1.Pod
	err := s.APIReader.Get(ctx, client.ObjectKey{Namespace: ns, Name: name}, &pod)
	if apierrors.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get pod %s/%s: %w", ns, name, err)
	}
	return &pod, nil
}

// slot returns the intermediate slot for a pod key: classical for ECDSA P-256,
// pqc for the ML-DSA parameters of the policy behind gate PodCertificateMLDSA.
func (s *Signer) slot(p *v1alpha1.CryptoMigrationPolicy, pub crypto.PublicKey) (string, bool) {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		return "classical", k.Curve == elliptic.P256()
	case *mldsa.PublicKey:
		params, ok := agentsync.MLDSAParameters(p.Spec.TargetProfile.TargetSignatureAlgorithm)
		return "pqc", ok && k.Parameters() == params && s.Gates.Enabled(featuregate.PodCertificateMLDSA) &&
			p.Spec.TargetProfile.CertificateStrategy != "ClassicalCertWithHybridKEM"
	}
	return "", false
}

func (s *Signer) mldsaHint(p *v1alpha1.CryptoMigrationPolicy) string {
	alg := p.Spec.TargetProfile.TargetSignatureAlgorithm
	if _, ok := agentsync.MLDSAParameters(alg); ok && s.Gates.Enabled(featuregate.PodCertificateMLDSA) {
		return " and " + strings.ReplaceAll(alg, "-", "") + " keys"
	}
	return ""
}

type issuerError struct{ reason, msg string }

func (e *issuerError) Error() string { return e.msg }

type signingCA struct {
	name  string
	key   crypto.Signer
	cert  *x509.Certificate
	chain []byte // the intermediate and the certificates above it, without the root
}

// IntermediateName is the cert-manager Certificate of a slot issuer and key algorithm.
func IntermediateName(slot string, issuer *v1alpha1.ExternalIssuerReference, alg string) string {
	ref := agentsync.IssuerRefObject(issuer)
	sum := sha256.Sum256(fmt.Appendf(nil, "%s\x00%s\x00%s\x00%s", ref["group"], ref["kind"], ref["name"], alg))
	return "epitaxy-pcr-" + slot + "-" + hex.EncodeToString(sum[:])[:10]
}

// intermediate returns the CA of the slot, creating its Certificate, or nil while cert-manager issues it.
func (s *Signer) intermediate(ctx context.Context, p *v1alpha1.CryptoMigrationPolicy, slot string) (*signingCA, error) {
	issuer, keyAlg := p.Spec.CredentialBindings.ClassicalFallbackIssuerRef, map[string]any{"algorithm": "ECDSA", "size": int64(256)}
	alg := "ECDSA-P256"
	if slot == "pqc" {
		issuer, alg = p.Spec.CredentialBindings.PqcIssuerRef, p.Spec.TargetProfile.TargetSignatureAlgorithm
		size := int64(0)
		_, _ = fmt.Sscanf(alg, "ML-DSA-%d", &size)
		keyAlg = map[string]any{"algorithm": "MLDSA", "size": size}
	}
	if issuer == nil {
		return nil, &issuerError{ReasonIssuerMissing, fmt.Sprintf("policy %s/%s has no issuer for slot %s", p.Namespace, p.Name, slot)}
	}
	// The intermediate lives in epitaxy-system, so a namespaced reference would
	// resolve there: a policy author could name the Epitaxy internal CA.
	if !strings.HasSuffix(issuer.Kind, "ClusterIssuer") {
		return nil, &issuerError{ReasonIssuerScope, fmt.Sprintf("slot %s of policy %s/%s needs a cluster-scoped issuer (kind ClusterIssuer), not kind %q", slot, p.Namespace, p.Name, issuer.Kind)}
	}
	name := IntermediateName(slot, issuer, alg)
	cert := &unstructured.Unstructured{}
	cert.SetGroupVersionKind(certificateGVK)
	err := s.APIReader.Get(ctx, client.ObjectKey{Namespace: namespace, Name: name}, cert)
	if apierrors.IsNotFound(err) {
		keyAlg["encoding"], keyAlg["rotationPolicy"] = "PKCS8", "Always"
		cert.Object["spec"] = map[string]any{
			"isCA": true, "commonName": name, "secretName": name, "duration": intermediateLife,
			"privateKey": keyAlg, "issuerRef": agentsync.IssuerRefObject(issuer),
			"usages": []any{"cert sign", "crl sign", "digital signature"},
		}
		cert.SetNamespace(namespace)
		cert.SetName(name)
		if err := s.Client.Create(ctx, cert); err != nil && !apierrors.IsAlreadyExists(err) {
			return nil, fmt.Errorf("create intermediate Certificate %s: %w", name, err)
		}
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get intermediate Certificate %s: %w", name, err)
	}
	var sec corev1.Secret
	if err := s.APIReader.Get(ctx, client.ObjectKey{Namespace: namespace, Name: name}, &sec); err != nil {
		return nil, client.IgnoreNotFound(err)
	}
	ca, err := parseCA(name, sec.Data)
	if err != nil || ca == nil {
		return nil, err
	}
	root := sec.Data["ca.crt"]
	if len(root) == 0 {
		root = sec.Data["tls.crt"]
	}
	if err := s.publish(ctx, p.Namespace, name, slot, root); err != nil {
		return nil, err
	}
	return ca, nil
}

// publish writes root into the signer-linked ClusterTrustBundle of the
// intermediate for the policy namespace ns: the pods of a tenant must not trust the
// issuer that another tenant selects. After a root change, the old root stays until every
// leaf under it is expired, because running pods still present those leaves.
func (s *Signer) publish(ctx context.Context, ns, name, slot string, root []byte) error {
	name = "epitaxy.isochore.github.io:workload:" + ns + "." + name
	var owner corev1.Namespace
	if err := s.APIReader.Get(ctx, client.ObjectKey{Name: ns}, &owner); err != nil {
		return fmt.Errorf("get Namespace %s: %w", ns, err)
	}
	var got certificatesv1.ClusterTrustBundle
	if err := s.APIReader.Get(ctx, client.ObjectKey{Name: name}, &got); client.IgnoreNotFound(err) != nil {
		return fmt.Errorf("get ClusterTrustBundle %s: %w", name, err)
	}
	now := s.Clock.Now()
	root = admission.Union(nil, root)
	current, old, until := []byte(got.Annotations[annotationRoot]), []byte(got.Annotations[annotationOldRoots]), got.Annotations[annotationOldRootsUntil]
	if t, err := time.Parse(time.RFC3339, until); err != nil || !now.Before(t) {
		old = nil
	}
	if len(current) > 0 && !bytes.Equal(current, root) {
		old, until = admission.Union(current, old), now.Add(maxLifetime).UTC().Format(time.RFC3339)
	}
	ann := map[string]string{annotationRoot: string(root)}
	if len(old) > 0 {
		ann[annotationOldRoots], ann[annotationOldRootsUntil] = string(old), until
	}
	ctb := certificatesv1ac.ClusterTrustBundle(name).WithLabels(map[string]string{"epitaxy.isochore.github.io/slot": slot, rollout.LabelPolicyNamespace: ns}).
		WithOwnerReferences(metav1ac.OwnerReference().WithAPIVersion("v1").WithKind("Namespace").WithName(ns).WithUID(owner.UID)).WithAnnotations(ann).
		WithSpec(certificatesv1ac.ClusterTrustBundleSpec().WithSignerName(SignerName).WithTrustBundle(string(admission.Union(root, old))))
	if err := s.Client.Apply(ctx, ctb, fieldOwner, client.ForceOwnership); err != nil {
		return fmt.Errorf("apply ClusterTrustBundle %s: %w", name, err)
	}
	return nil
}

func parseCA(name string, data map[string][]byte) (*signingCA, error) {
	b, _ := pem.Decode(data["tls.key"])
	if b == nil {
		return nil, nil
	}
	k, err := x509.ParsePKCS8PrivateKey(b.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse the key of %s: %w", name, err)
	}
	key, ok := k.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("the key of %s cannot sign", name)
	}
	cb, _ := pem.Decode(data["tls.crt"])
	if cb == nil {
		return nil, nil
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse the certificate of %s: %w", name, err)
	}
	if !cert.IsCA {
		return nil, fmt.Errorf("the certificate of %s is not a CA", name)
	}
	return &signingCA{name: name, key: key, cert: cert, chain: data["tls.crt"]}, nil
}

// sign issues the leaf. The lifetime is min(maxExpirationSeconds, 86400 s),
// at least 3600 s, within the intermediate, and refresh starts at two thirds.
func (s *Signer) sign(pcr *certificatesv1.PodCertificateRequest, pub crypto.PublicKey, id agentsync.Identity, ca *signingCA) (decision, error) {
	life := maxLifetime
	if m := pcr.Spec.MaxExpirationSeconds; m != nil && time.Duration(*m)*time.Second < life {
		life = time.Duration(*m) * time.Second
	}
	notBefore := s.Clock.Now().Truncate(time.Second)
	notAfter := notBefore.Add(life)
	if ca.cert.NotAfter.Before(notAfter) {
		notAfter = ca.cert.NotAfter.Truncate(time.Second)
	}
	if notAfter.Sub(notBefore) < minLifetime {
		return decision{failed: "IntermediateExpiring", msg: fmt.Sprintf("intermediate %s expires at %s", ca.name, ca.cert.NotAfter)}, nil
	}
	u, err := url.Parse(id.URI)
	if err != nil {
		return decision{}, fmt.Errorf("parse identity %s: %w", id.URI, err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return decision{}, err
	}
	tpl := &x509.Certificate{
		SerialNumber: serial, NotBefore: notBefore, NotAfter: notAfter, URIs: []*url.URL{u}, DNSNames: id.DNS,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca.cert, pub, ca.key)
	if err != nil {
		return decision{}, fmt.Errorf("sign with %s: %w", ca.name, err)
	}
	chain := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})) + string(ca.chain)
	return decision{
		chain: chain, notBefore: notBefore, notAfter: notAfter, refresh: notBefore.Add(notAfter.Sub(notBefore) * 2 / 3),
		msg: "signed by " + ca.name,
	}, nil
}
