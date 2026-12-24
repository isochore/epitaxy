// SPDX-License-Identifier: Apache-2.0

package admission

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"sync/atomic"
	"time"

	"github.com/go-logr/logr"
	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	corev1ac "k8s.io/client-go/applyconfigurations/core/v1"
	"k8s.io/client-go/tools/events"
	"k8s.io/utils/clock"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/controller-runtime/pkg/source"

	v1alpha1 "github.com/isochore/valence/api/v1alpha1"
	"github.com/isochore/valence/internal/agentsync"
)

// Secrets in valence-system that the rotation writes.
const (
	WebhookSecret   = "valence-operator-webhook-tls"
	APIServerSecret = "valence-apiserver-tls"
	StateSecret     = "valence-serving-state"

	// ConditionRotationBlocked is set on APIService v1alpha1.agility.valence.isochore.github.io.
	ConditionRotationBlocked = "ServingCertificateRotationBlocked"

	fieldOwner = client.FieldOwner("valence-operator")
)

// Keys of the state Secret.
const (
	kTrusted     = "trusted.crt"   // the CA bundle of the webhooks and the APIService
	kKeep        = "keep.crt"      // the bundle after the old CA retires
	kRetireAfter = "retire-after"  // when keep.crt replaces trusted.crt
	kBlocked     = "blocked-until" // no new rotation before this time
	kRequests    = "next-requests" // CertificateRequest names while they are issued
	kNextCA      = "next-ca.crt"   // the CA of the new certificates, during the canary
	kCanarySince = "canary-since"
	kCanaryUID   = "canary-uid"
	kActivated   = "activated" // when the servers got the certificates of the last rotation
)

type role struct{ name, secret, service string }

var roles = []role{{"webhook", WebhookSecret, ServiceName}, {"apiserver", APIServerSecret, APIServerName}}

func nextKey(r role) string { return "next-" + r.name + ".key" }
func nextCrt(r role) string { return "next-" + r.name + ".crt" }

// Serving rotates the serving certificates of the webhooks and of APIService
// v1alpha1.agility.valence.isochore.github.io through the canary APIService, and renders the webhook configurations and the APIService with the
// trusted CA bundle. It runs on the leader.
type Serving struct {
	Client client.Client
	// APIReader reads the Secrets without a cache, so the CA keys in valence-system never enter an informer.
	APIReader client.Reader
	Recorder  events.EventRecorder
	Clock     clock.Clock
	Log       logr.Logger

	Protected     []string
	SunsetPolicy  admissionregistrationv1.FailurePolicyType
	Issuer        *v1alpha1.ExternalIssuerReference // the Valence internal CA, a cert-manager CA issuer
	CASecret      string                            // the Secret of that issuer; a new CA in it starts a rotation
	ClusterDomain string
	Duration      time.Duration // lifetime of a serving certificate; renewal at two thirds
	Overlap       time.Duration // old and new CA stay together this long
	Timeout       time.Duration // the canary APIService must report Available=True within this time
	Retry         time.Duration // a blocked rotation starts again after this time
	// SourcePeriod is the poll period of the CertSource of every replica. The
	// configurations are created only two periods after the first certificates exist.
	SourcePeriod time.Duration
}

func (s *Serving) SetupWithManager(mgr ctrl.Manager) error {
	one := handler.EnqueueRequestsFromMapFunc(func(context.Context, client.Object) []reconcile.Request {
		return []reconcile.Request{{NamespacedName: client.ObjectKey{Name: "serving"}}}
	})
	named := func(names ...string) builder.Predicates {
		return builder.WithPredicates(predicate.NewPredicateFuncs(func(o client.Object) bool { return slices.Contains(names, o.GetName()) }))
	}
	apis := &unstructured.Unstructured{}
	apis.SetAPIVersion("apiregistration.k8s.io/v1")
	apis.SetKind("APIService")
	return ctrl.NewControllerManagedBy(mgr).Named("serving").
		WatchesRawSource(sourceOnce(one)).
		Watches(&admissionregistrationv1.MutatingWebhookConfiguration{}, one, named(MutatingName)).
		Watches(&admissionregistrationv1.ValidatingWebhookConfiguration{}, one, named(ValidatingName)).
		Watches(apis, one, named(APIServiceName, CanaryName)).
		Complete(s)
}

type secretData map[string][]byte

func (s *Serving) secret(ctx context.Context, name string) (secretData, error) {
	var sec corev1.Secret
	if err := s.APIReader.Get(ctx, client.ObjectKey{Namespace: Namespace, Name: name}, &sec); err != nil {
		if apierrors.IsNotFound(err) {
			return secretData{}, nil
		}
		return nil, fmt.Errorf("get Secret %s: %w", name, err)
	}
	return sec.Data, nil
}

func (s *Serving) writeSecret(ctx context.Context, name string, data secretData, typ corev1.SecretType) error {
	ac := corev1ac.Secret(name, Namespace).WithType(typ).WithData(data).WithLabels(map[string]string{"app.kubernetes.io/managed-by": "valence-operator"})
	if err := s.Client.Apply(ctx, ac, fieldOwner, client.ForceOwnership); err != nil {
		return fmt.Errorf("apply Secret %s: %w", name, err)
	}
	return nil
}

func (s *Serving) Reconcile(ctx context.Context, _ reconcile.Request) (reconcile.Result, error) {
	now := s.Clock.Now()
	st, err := s.secret(ctx, StateSecret)
	if err != nil {
		return reconcile.Result{}, err
	}
	active := map[string]secretData{}
	for _, r := range roles {
		if active[r.name], err = s.secret(ctx, r.secret); err != nil {
			return reconcile.Result{}, err
		}
	}
	next := maps.Clone(st)
	if next == nil {
		next = secretData{}
	}
	requeue := 30 * time.Second
	canary := len(st[kNextCA]) > 0
	switch {
	case canary:
		requeue = 5 * time.Second
		if err := s.canaryStep(ctx, now, st, next, active); err != nil {
			return reconcile.Result{}, err
		}
	case len(st[kRequests]) > 0:
		requeue = 5 * time.Second
		if err := s.issueStep(ctx, now, st, next); err != nil {
			return reconcile.Result{}, err
		}
	case len(st[kRetireAfter]) > 0 && !now.Before(parseTime(st[kRetireAfter])):
		next[kTrusted] = st[kKeep]
		delete(next, kKeep)
		delete(next, kRetireAfter)
		s.event(corev1.EventTypeNormal, "OldCARemoved", "the caBundle values hold only the CA of the serving certificates")
	case now.Before(parseTime(st[kBlocked])):
	default:
		why, err := s.rotationDue(ctx, now, active)
		if err != nil {
			return reconcile.Result{}, err
		}
		if why != "" {
			requeue = 5 * time.Second
			if err := s.startIssue(ctx, next); err != nil {
				return reconcile.Result{}, err
			}
			s.event(corev1.EventTypeNormal, "RotationStarted", why)
		}
	}
	if !equality.Semantic.DeepEqual(st, next) {
		if err := s.writeSecret(ctx, StateSecret, next, corev1.SecretTypeOpaque); err != nil {
			return reconcile.Result{}, err
		}
	}
	if len(next[kNextCA]) == 0 {
		if err := s.deleteCanary(ctx); err != nil {
			return reconcile.Result{}, err
		}
	}
	// The bundle always holds the CA of the certificates that the servers have,
	// so no write order or crash can leave a server with an untrusted certificate.
	bundle := next[kTrusted]
	for _, r := range roles {
		bundle = Union(bundle, active[r.name]["ca.crt"])
	}
	// A new configuration waits until every replica serves the certificate; an existing one already trusts it.
	create := len(active[roles[0].name]["tls.crt"]) > 0 && !now.Before(parseTime(next[kActivated]).Add(2*s.SourcePeriod))
	if err := s.render(ctx, bundle, create); err != nil {
		return reconcile.Result{}, err
	}
	return reconcile.Result{RequeueAfter: requeue}, nil
}

// rotationDue returns why a rotation must start, or "".
func (s *Serving) rotationDue(ctx context.Context, now time.Time, active map[string]secretData) (string, error) {
	ca, err := s.issuerCA(ctx)
	if err != nil {
		return "", err
	}
	for _, r := range roles {
		leaf := firstCert(active[r.name]["tls.crt"])
		switch {
		case leaf == nil:
			return "Secret " + r.secret + " has no certificate", nil
		case !now.Before(leaf.NotBefore.Add(leaf.NotAfter.Sub(leaf.NotBefore) * 2 / 3)):
			return "the certificate in Secret " + r.secret + " reached two thirds of its lifetime", nil
		case ca != nil && leaf.CheckSignatureFrom(ca) != nil:
			return "the internal CA issuer has a new CA", nil
		}
	}
	return "", nil
}

// issuerCA is the CA certificate of the internal CA issuer, or nil when its Secret is not readable.
func (s *Serving) issuerCA(ctx context.Context) (*x509.Certificate, error) {
	if s.CASecret == "" {
		return nil, nil
	}
	d, err := s.secret(ctx, s.CASecret)
	if err != nil {
		return nil, err
	}
	return firstCert(d["tls.crt"]), nil
}

// startIssue creates one key and one CertificateRequest per role. The key
// algorithm follows the CA key, so an ML-DSA CA gets ML-DSA leaves.
func (s *Serving) startIssue(ctx context.Context, next secretData) error {
	ca, err := s.issuerCA(ctx)
	if err != nil {
		return err
	}
	var names []byte
	for _, r := range roles {
		key, err := servingKey(ca)
		if err != nil {
			return err
		}
		dns := []string{r.service + "." + Namespace + ".svc", r.service + "." + Namespace + ".svc." + s.ClusterDomain}
		der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: dns}, key)
		if err != nil {
			return fmt.Errorf("create serving CSR: %w", err)
		}
		pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return fmt.Errorf("encode serving key: %w", err)
		}
		sum := sha256.Sum256(der)
		name := "valence-serving-" + r.name + "-" + hex.EncodeToString(sum[:])[:12]
		cr := &unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{
			"request":   base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})),
			"issuerRef": agentsync.IssuerRefObject(s.Issuer),
			"duration":  s.Duration.String(),
			"usages":    []any{"digital signature", "server auth"},
		}}}
		cr.SetGroupVersionKind(agentsync.CertificateRequestGVK)
		cr.SetNamespace(Namespace)
		cr.SetName(name)
		if err := s.Client.Create(ctx, cr); err != nil && !apierrors.IsAlreadyExists(err) {
			return fmt.Errorf("create CertificateRequest %s: %w", name, err)
		}
		next[nextKey(r)] = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
		names = append(append(names, name...), '\n')
	}
	next[kRequests] = names
	return nil
}

func servingKey(ca *x509.Certificate) (crypto.Signer, error) {
	if ca != nil {
		if k, ok := ca.PublicKey.(*mldsa.PublicKey); ok {
			return mldsa.GenerateKey(k.Parameters())
		}
	}
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}

// issueStep waits for the CertificateRequests and starts the canary with the new certificates.
func (s *Serving) issueStep(ctx context.Context, now time.Time, st, next secretData) error {
	names := bytes.Fields(st[kRequests])
	var ca []byte
	for i, r := range roles {
		if i >= len(names) {
			break
		}
		cr := &unstructured.Unstructured{}
		cr.SetGroupVersionKind(agentsync.CertificateRequestGVK)
		err := s.APIReader.Get(ctx, client.ObjectKey{Namespace: Namespace, Name: string(names[i])}, cr)
		if apierrors.IsNotFound(err) {
			return s.abortIssue(ctx, now, next, names, "CertificateRequest "+string(names[i])+" is gone")
		}
		if err != nil {
			return fmt.Errorf("get CertificateRequest %s: %w", names[i], err)
		}
		done, chain, crCA, err := agentsync.CertificateRequestResult(cr)
		switch {
		case !done && now.Sub(cr.GetCreationTimestamp().Time) < s.Timeout:
			return nil
		case !done:
			return s.abortIssue(ctx, now, next, names, fmt.Sprintf("CertificateRequest %s is not ready after %s", names[i], s.Timeout))
		case err != nil:
			return s.abortIssue(ctx, now, next, names, err.Error())
		}
		if ca != nil && !bytes.Equal(ca, crCA) {
			return s.abortIssue(ctx, now, next, names, "the CertificateRequests have different CAs")
		}
		ca, next[nextCrt(r)] = crCA, chain
	}
	if len(ca) == 0 {
		return s.abortIssue(ctx, now, next, names, "the internal CA issuer returned no CA")
	}
	next[kNextCA], next[kCanarySince] = ca, []byte(now.UTC().Format(time.RFC3339))
	delete(next, kRequests)
	return s.deleteRequests(ctx, names)
}

// abortIssue keeps the old certificates and starts the rotation again after one minute.
func (s *Serving) abortIssue(ctx context.Context, now time.Time, next secretData, names [][]byte, why string) error {
	for _, r := range roles {
		delete(next, nextKey(r))
		delete(next, nextCrt(r))
	}
	delete(next, kRequests)
	next[kBlocked] = []byte(now.Add(time.Minute).UTC().Format(time.RFC3339))
	s.event(corev1.EventTypeWarning, "IssuanceFailed", why)
	if err := s.deleteRequests(ctx, names); err != nil {
		return err
	}
	return s.setBlocked(ctx, metav1.ConditionTrue, "IssuanceFailed", why)
}

func (s *Serving) deleteRequests(ctx context.Context, names [][]byte) error {
	for _, n := range names {
		cr := &unstructured.Unstructured{}
		cr.SetGroupVersionKind(agentsync.CertificateRequestGVK)
		cr.SetNamespace(Namespace)
		cr.SetName(string(n))
		if err := s.Client.Delete(ctx, cr); client.IgnoreNotFound(err) != nil {
			return fmt.Errorf("delete CertificateRequest %s: %w", n, err)
		}
	}
	return nil
}

// canaryStep moves the servers to the new certificate once the kube-apiserver accepted it on the canary, or holds on timeout.
func (s *Serving) canaryStep(ctx context.Context, now time.Time, st, next secretData, active map[string]secretData) error {
	available, why, err := s.canaryAvailable(ctx, st, next)
	if err != nil {
		return err
	}
	if available {
		trusted := Union(st[kTrusted], st[kNextCA])
		bundle := trusted
		for _, r := range roles {
			bundle = Union(bundle, active[r.name]["ca.crt"])
		}
		// Old and new CA in every caBundle before any server changes its certificate.
		if err := s.render(ctx, bundle, false); err != nil {
			return err
		}
		for _, r := range roles {
			data := secretData{"tls.crt": st[nextCrt(r)], "tls.key": st[nextKey(r)], "ca.crt": st[kNextCA]}
			if err := s.writeSecret(ctx, r.secret, data, corev1.SecretTypeTLS); err != nil {
				return err
			}
			active[r.name] = data
		}
		next[kTrusted], next[kKeep] = trusted, st[kNextCA]
		next[kRetireAfter] = []byte(now.Add(s.Overlap).UTC().Format(time.RFC3339))
		next[kActivated] = []byte(now.UTC().Format(time.RFC3339Nano))
		s.clearCanary(next)
		s.event(corev1.EventTypeNormal, "Rotated", "the kube-apiserver accepted the new certificate; the old CA stays in the caBundle values until "+string(next[kRetireAfter]))
		return s.setBlocked(ctx, metav1.ConditionFalse, "Rotated", "the last rotation finished")
	}
	if now.Sub(parseTime(st[kCanarySince])) < s.Timeout {
		return nil
	}
	s.clearCanary(next)
	next[kBlocked] = []byte(now.Add(s.Retry).UTC().Format(time.RFC3339))
	msg := fmt.Sprintf("the canary APIService %s did not report Available=True within %s (%s); the servers keep the old certificate, and the rotation starts again after %s",
		CanaryName, s.Timeout, why, string(next[kBlocked]))
	s.event(corev1.EventTypeWarning, ConditionRotationBlocked, msg)
	return s.setBlocked(ctx, metav1.ConditionTrue, "CanaryUnavailable", msg)
}

func (s *Serving) clearCanary(next secretData) {
	for _, r := range roles {
		delete(next, nextKey(r))
		delete(next, nextCrt(r))
	}
	delete(next, kNextCA)
	delete(next, kCanarySince)
	delete(next, kCanaryUID)
}

// canaryAvailable creates the canary APIService with only the new CA and
// reports whether it is Available, with the reason of the kube-apiserver when
// it is not. Only the object that this rotation created counts, so an old
// status cannot pass the check.
func (s *Serving) canaryAvailable(ctx context.Context, st, next secretData) (bool, string, error) {
	got := &unstructured.Unstructured{}
	got.SetAPIVersion("apiregistration.k8s.io/v1")
	got.SetKind("APIService")
	err := s.APIReader.Get(ctx, client.ObjectKey{Name: CanaryName}, got)
	if err == nil && string(got.GetUID()) != string(st[kCanaryUID]) {
		if err := s.Client.Delete(ctx, got); client.IgnoreNotFound(err) != nil {
			return false, "", fmt.Errorf("delete stale canary APIService: %w", err)
		}
		err = apierrors.NewNotFound(metav1.SchemeGroupVersion.WithResource("apiservices").GroupResource(), CanaryName)
	}
	if apierrors.IsNotFound(err) {
		obj := apiService(CanaryName, CanaryGroup, ServiceName, CanaryPort, st[kNextCA])
		owner, err := s.owner(ctx)
		if err != nil {
			return false, "", err
		}
		obj.SetOwnerReferences(owner)
		if err := s.Client.Create(ctx, obj); err != nil {
			return false, "", fmt.Errorf("create canary APIService: %w", err)
		}
		next[kCanaryUID] = []byte(obj.GetUID())
		return false, "created", nil
	}
	if err != nil {
		return false, "", fmt.Errorf("get canary APIService: %w", err)
	}
	conds, _, _ := unstructured.NestedSlice(got.Object, "status", "conditions")
	for _, c := range conds {
		if m, _ := c.(map[string]any); m["type"] == "Available" {
			return m["status"] == "True", fmt.Sprintf("%v: %v", m["reason"], m["message"]), nil
		}
	}
	return false, "no condition Available", nil
}

// deleteCanary removes the canary APIService outside a rotation: an
// unavailable APIService breaks discovery and blocks namespace deletion.
func (s *Serving) deleteCanary(ctx context.Context) error {
	obj := apiService(CanaryName, CanaryGroup, ServiceName, CanaryPort, nil)
	if err := s.Client.Get(ctx, client.ObjectKeyFromObject(obj), obj); apierrors.IsNotFound(err) {
		return nil
	}
	if err := s.Client.Delete(ctx, obj); client.IgnoreNotFound(err) != nil {
		return fmt.Errorf("delete canary APIService: %w", err)
	}
	return nil
}

// setBlocked sets condition ServingCertificateRotationBlocked on the LiveCBOM APIService.
func (s *Serving) setBlocked(ctx context.Context, status metav1.ConditionStatus, reason, msg string) error {
	u := &unstructured.Unstructured{}
	u.SetAPIVersion("apiregistration.k8s.io/v1")
	u.SetKind("APIService")
	if err := s.APIReader.Get(ctx, client.ObjectKey{Name: APIServiceName}, u); err != nil {
		// Before the first rotation there is no APIService; the event carries the message.
		return client.IgnoreNotFound(err)
	}
	conds, _, _ := unstructured.NestedSlice(u.Object, "status", "conditions")
	c := map[string]any{
		"type": ConditionRotationBlocked, "status": string(status), "reason": reason, "message": msg,
		"lastTransitionTime": s.Clock.Now().UTC().Format(time.RFC3339),
	}
	i := slices.IndexFunc(conds, func(x any) bool { m, _ := x.(map[string]any); return m["type"] == ConditionRotationBlocked })
	switch {
	case i < 0 && status == metav1.ConditionFalse:
		return nil
	case i < 0:
		conds = append(conds, c)
	default:
		if old, _ := conds[i].(map[string]any); old["status"] == string(status) {
			c["lastTransitionTime"] = old["lastTransitionTime"]
		}
		conds[i] = c
	}
	if err := unstructured.SetNestedSlice(u.Object, conds, "status", "conditions"); err != nil {
		return err
	}
	if err := s.Client.Status().Update(ctx, u); err != nil {
		return fmt.Errorf("set condition %s: %w", ConditionRotationBlocked, err)
	}
	return nil
}

// render writes both webhook configurations and the LiveCBOM APIService with
// bundle, and repairs any drift. Without a bundle nothing exists yet, and the
// cluster runs as if Valence had no webhooks. create false only updates objects that exist.
func (s *Serving) render(ctx context.Context, bundle []byte, create bool) error {
	if len(bundle) == 0 {
		return nil
	}
	owner, err := s.owner(ctx)
	if err != nil {
		return err
	}
	mwc := MutatingConfig(bundle, s.Protected)
	var gotM admissionregistrationv1.MutatingWebhookConfiguration
	if err := s.ensure(ctx, create, owner, mwc, &gotM, func() bool { return equality.Semantic.DeepEqual(gotM.Webhooks, mwc.Webhooks) }, func() { gotM.Webhooks = mwc.Webhooks }); err != nil {
		return err
	}
	vwc := ValidatingConfig(bundle, s.Protected, s.SunsetPolicy)
	var gotV admissionregistrationv1.ValidatingWebhookConfiguration
	if err := s.ensure(ctx, create, owner, vwc, &gotV, func() bool { return equality.Semantic.DeepEqual(gotV.Webhooks, vwc.Webhooks) }, func() { gotV.Webhooks = vwc.Webhooks }); err != nil {
		return err
	}
	api := apiService(APIServiceName, "agility.valence.isochore.github.io", APIServerName, 443, bundle)
	gotA := &unstructured.Unstructured{}
	gotA.SetGroupVersionKind(api.GroupVersionKind())
	want, _, _ := unstructured.NestedMap(api.Object, "spec")
	return s.ensure(ctx, create, owner, api, gotA, func() bool {
		have, _, _ := unstructured.NestedMap(gotA.Object, "spec")
		return equality.Semantic.DeepEqual(have, want)
	}, func() { _ = unstructured.SetNestedMap(gotA.Object, want, "spec") })
}

// owner makes the ClusterRole of the operator the owner of the webhook configurations and the
// APIServices. An uninstall deletes the ClusterRole, and the garbage collector then deletes
// these objects, also one that a stopping operator creates again. A configuration without the
// operator behind it would reject or delay requests of the whole cluster.
func (s *Serving) owner(ctx context.Context) ([]metav1.OwnerReference, error) {
	role := &metav1.PartialObjectMetadata{TypeMeta: metav1.TypeMeta{APIVersion: "rbac.authorization.k8s.io/v1", Kind: "ClusterRole"}}
	if err := s.APIReader.Get(ctx, client.ObjectKey{Name: ServiceName}, role); err != nil {
		return nil, fmt.Errorf("get ClusterRole %s, the owner of the webhook configurations: %w", ServiceName, err)
	}
	return []metav1.OwnerReference{{APIVersion: role.APIVersion, Kind: role.Kind, Name: role.Name, UID: role.UID}}, nil
}

// ensure creates desired with owner, or updates the object in got when it has
// another owner or same reports a difference.
func (s *Serving) ensure(ctx context.Context, create bool, owner []metav1.OwnerReference, desired, got client.Object, same func() bool, copySpec func()) error {
	desired.SetOwnerReferences(owner)
	err := s.Client.Get(ctx, client.ObjectKeyFromObject(desired), got)
	switch {
	case apierrors.IsNotFound(err) && !create:
		return nil
	case apierrors.IsNotFound(err):
		if err := s.Client.Create(ctx, desired); err != nil {
			return fmt.Errorf("create %s: %w", desired.GetName(), err)
		}
		return nil
	case err != nil:
		return fmt.Errorf("get %s: %w", desired.GetName(), err)
	case same() && equality.Semantic.DeepEqual(got.GetOwnerReferences(), owner):
		return nil
	}
	copySpec()
	got.SetOwnerReferences(owner)
	if err := s.Client.Update(ctx, got); err != nil {
		return fmt.Errorf("repair %s: %w", desired.GetName(), err)
	}
	s.Log.Info("repaired drift", "object", desired.GetName())
	return nil
}

func (s *Serving) event(typ, reason, note string) {
	s.Log.Info(note, "reason", reason)
	if s.Recorder != nil {
		ref := &corev1.Secret{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"}, ObjectMeta: metav1.ObjectMeta{Namespace: Namespace, Name: StateSecret}}
		s.Recorder.Eventf(ref, nil, typ, reason, "RotateServingCertificate", "%s", note)
	}
}

func parseTime(b []byte) time.Time {
	t, _ := time.Parse(time.RFC3339Nano, string(b))
	return t
}

func firstCert(chain []byte) *x509.Certificate {
	b, _ := pem.Decode(chain)
	if b == nil || b.Type != "CERTIFICATE" {
		return nil
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return nil
	}
	return c
}

// Union appends the certificates of add that bundle does not hold yet.
func Union(bundle, add []byte) []byte {
	out := slices.Clone(bundle)
	for rest := add; ; {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			return out
		}
		enc := pem.EncodeToMemory(&pem.Block{Type: b.Type, Bytes: b.Bytes})
		if !bytes.Contains(out, enc) {
			out = append(out, enc...)
		}
	}
}

// CertSource serves the webhook certificate and the canary certificate from
// the Secrets that the leader writes. Every replica runs one, so a replica
// switches certificates within one poll period of the leader's write.
type CertSource struct {
	APIReader client.Reader
	Period    time.Duration
	Log       logr.Logger

	webhook, canary atomicCert
	loaded          atomic.Bool
}

// Ready is the readiness check of the webhook server: the replica read the
// Secrets once. It does not ask for a certificate, because the first
// certificate needs a ready replica behind the canary APIService.
func (c *CertSource) Ready(*http.Request) error {
	if !c.loaded.Load() {
		return errNoCertificate
	}
	return nil
}

func (c *CertSource) NeedLeaderElection() bool { return false }

func (c *CertSource) Start(ctx context.Context) error {
	t := time.NewTicker(c.Period)
	defer t.Stop()
	for {
		c.loaded.Store(c.load(ctx) || c.loaded.Load())
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

// load reports whether it read both Secrets, also when they do not exist yet.
func (c *CertSource) load(ctx context.Context) bool {
	ok := true
	for _, x := range []struct {
		secret, crt, key string
		into             *atomicCert
	}{{WebhookSecret, "tls.crt", "tls.key", &c.webhook}, {StateSecret, nextCrt(roles[0]), nextKey(roles[0]), &c.canary}} {
		var sec corev1.Secret
		err := c.APIReader.Get(ctx, client.ObjectKey{Namespace: Namespace, Name: x.secret}, &sec)
		if err != nil && !apierrors.IsNotFound(err) {
			// Keep the last certificate: a failed read must not stop the server.
			c.Log.Error(err, "read serving certificate", "secret", x.secret)
			ok = false
			continue
		}
		if len(sec.Data[x.crt]) == 0 {
			if x.into == &c.canary {
				x.into.store(nil)
			}
			continue
		}
		pair, err := tls.X509KeyPair(sec.Data[x.crt], sec.Data[x.key])
		if err != nil {
			c.Log.Error(err, "parse serving certificate", "secret", x.secret)
			continue
		}
		x.into.store(&pair)
	}
	return ok
}

// GetWebhookCertificate is the tls.Config.GetCertificate of the webhook server.
func (c *CertSource) GetWebhookCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return c.webhook.get()
}

// GetCanaryCertificate is the tls.Config.GetCertificate of the canary endpoint.
func (c *CertSource) GetCanaryCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return c.canary.get()
}

var errNoCertificate = errors.New("no serving certificate yet")

type atomicCert struct {
	p atomic.Pointer[tls.Certificate]
}

func (a *atomicCert) store(c *tls.Certificate) { a.p.Store(c) }

func (a *atomicCert) get() (*tls.Certificate, error) {
	if c := a.p.Load(); c != nil {
		return c, nil
	}
	return nil, errNoCertificate
}

// sourceOnce starts the first reconcile; the requeue keeps the loop running.
func sourceOnce(h handler.EventHandler) source.Source {
	ch := make(chan event.GenericEvent, 1)
	ch <- event.GenericEvent{Object: &corev1.Secret{}}
	return source.Channel(ch, h)
}
