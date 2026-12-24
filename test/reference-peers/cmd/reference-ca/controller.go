// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	"sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/isochore/valence/internal/tai"
	"github.com/isochore/valence/test/reference-peers/mtc"
	"github.com/isochore/valence/test/reference-peers/pki"
)

const (
	group = "reference-ca.valence.isochore.github.io"
	kind  = "ReferenceClusterIssuer"
	// annIndex records the issuance log index of a Merkle Tree certificate request.
	annIndex = group + "/log-index"
	// annCredentials holds the PEM credential list (landmark-relative, then standalone)
	// once a landmark contains the entry.
	annCredentials = group + "/credentials"
)

var (
	issuerGVK  = schema.GroupVersionKind{Group: group, Version: "v1alpha1", Kind: kind}
	requestGVK = schema.GroupVersionKind{Group: "cert-manager.io", Version: "v1", Kind: "CertificateRequest"}
)

// issuerSpec is the spec of a ReferenceClusterIssuer (config/reference-ca.yaml).
type issuerSpec struct {
	Mode                   string          `json:"mode"`
	Algorithm              string          `json:"algorithm,omitempty"`
	TrustAnchorID          string          `json:"trustAnchorID"`
	IntermediateGeneration int             `json:"intermediateGeneration,omitempty"`
	LandmarkInterval       metav1.Duration `json:"landmarkInterval,omitzero"`
}

// authority is the in-memory CA of one issuer. A restart of the controller creates new
// CAs, which is acceptable for test infrastructure.
type authority struct {
	hierarchy    *pki.Hierarchy
	mtc          *mtc.CA
	lastLandmark time.Time
}

type reconciler struct {
	client.Client
	mu          sync.Mutex
	authorities map[types.UID]*authority
}

func newObject(gvk schema.GroupVersionKind) *unstructured.Unstructured {
	u := &unstructured.Unstructured{}
	u.SetGroupVersionKind(gvk)
	return u
}

func runController() error {
	ctrl.SetLogger(zap.New(zap.JSONEncoder()))
	mgr, err := ctrl.NewManager(ctrl.GetConfigOrDie(), ctrl.Options{
		Metrics:                server.Options{BindAddress: "0"},
		HealthProbeBindAddress: ":8081",
	})
	if err != nil {
		return err
	}
	r := &reconciler{Client: mgr.GetClient(), authorities: map[types.UID]*authority{}}
	if err := ctrl.NewControllerManagedBy(mgr).Named("issuer").For(newObject(issuerGVK)).Complete(reconcile.Func(r.reconcileIssuer)); err != nil {
		return err
	}
	ours := predicate.NewPredicateFuncs(func(o client.Object) bool {
		u := o.(*unstructured.Unstructured)
		g, _, _ := unstructured.NestedString(u.Object, "spec", "issuerRef", "group")
		k, _, _ := unstructured.NestedString(u.Object, "spec", "issuerRef", "kind")
		return g == group && k == kind
	})
	// One request at a time keeps the issuance log order simple.
	if err := ctrl.NewControllerManagedBy(mgr).Named("certificaterequest").For(newObject(requestGVK), builder.WithPredicates(ours)).
		WithOptions(controller.Options{MaxConcurrentReconciles: 1}).Complete(reconcile.Func(r.reconcileRequest)); err != nil {
		return err
	}
	if err := mgr.AddHealthzCheck("ping", healthz.Ping); err != nil {
		return err
	}
	return mgr.Start(ctrl.SetupSignalHandler())
}

func parseSpec(u *unstructured.Unstructured) (issuerSpec, error) {
	var s issuerSpec
	raw, _, _ := unstructured.NestedMap(u.Object, "spec")
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(raw, &s); err != nil {
		return s, err
	}
	if s.IntermediateGeneration == 0 {
		s.IntermediateGeneration = 1
	}
	if s.LandmarkInterval.Duration == 0 {
		s.LandmarkInterval.Duration = time.Minute
	}
	return s, nil
}

func (r *reconciler) authority(u *unstructured.Unstructured, s issuerSpec, now time.Time) (*authority, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if a := r.authorities[u.GetUID()]; a != nil {
		return a, nil
	}
	id, err := tai.Parse(s.TrustAnchorID)
	if err != nil {
		return nil, err
	}
	a := &authority{}
	switch s.Mode {
	case "X509":
		a.hierarchy, err = pki.NewHierarchy(s.Algorithm, id, 365*24*time.Hour, 30*24*time.Hour, now)
	case "MerkleTree":
		a.mtc, err = mtc.NewCA(id, 7*24*time.Hour, now)
	default:
		err = fmt.Errorf("unknown mode %q", s.Mode)
	}
	if err != nil {
		return nil, err
	}
	r.authorities[u.GetUID()] = a
	return a, nil
}

func pemBlocks(typ string, ders ...[]byte) string {
	var out []byte
	for _, d := range ders {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: d})...)
	}
	return string(out)
}

func readyCondition(status, reason, message string) map[string]any {
	return map[string]any{
		"type": "Ready", "status": status, "reason": reason, "message": message,
		"lastTransitionTime": time.Now().UTC().Format(time.RFC3339),
	}
}

func (r *reconciler) reconcileIssuer(ctx context.Context, req reconcile.Request) (reconcile.Result, error) {
	u := newObject(issuerGVK)
	if err := r.Get(ctx, req.NamespacedName, u); err != nil {
		return reconcile.Result{}, client.IgnoreNotFound(err)
	}
	now := time.Now()
	s, err := parseSpec(u)
	var a *authority
	if err == nil {
		a, err = r.authority(u, s, now)
	}
	if err != nil {
		return reconcile.Result{}, r.setIssuerStatus(ctx, u, map[string]any{"conditions": []any{readyCondition("False", "InvalidSpec", err.Error())}})
	}
	var bundle [][]byte
	var after time.Duration
	status := map[string]any{}
	if a.hierarchy != nil {
		for a.hierarchy.Generation() < s.IntermediateGeneration {
			if err := a.hierarchy.RotateIntermediate(now); err != nil {
				return reconcile.Result{}, err
			}
		}
		bundle = a.hierarchy.TrustAnchors(now)
		status["currentIntermediate"] = a.hierarchy.Current().ID.String()
	} else {
		if now.Sub(a.lastLandmark) >= s.LandmarkInterval.Duration {
			l, _, err := a.mtc.AllocateLandmark(now)
			if err != nil {
				return reconcile.Result{}, err
			}
			a.lastLandmark = now
			status["landmark"] = int64(l.Number)
			if err := r.annotateLandmarkRelative(ctx, u.GetName(), a.mtc); err != nil {
				return reconcile.Result{}, err
			}
		} else if old, ok, _ := unstructured.NestedInt64(u.Object, "status", "landmark"); ok {
			status["landmark"] = old
		}
		landmarks, err := a.mtc.LandmarkCertificates(now)
		if err != nil {
			return reconcile.Result{}, err
		}
		carrier, err := a.mtc.Carrier()
		if err != nil {
			return reconcile.Result{}, err
		}
		bundle = append([][]byte{carrier}, landmarks...)
		after = s.LandmarkInterval.Duration - now.Sub(a.lastLandmark)
	}
	status["trustBundle"] = pemBlocks("CERTIFICATE", bundle...)
	old, _, _ := unstructured.NestedFieldCopy(u.Object, "status", "trustBundle")
	oldLandmark, _, _ := unstructured.NestedFieldCopy(u.Object, "status", "landmark")
	if old != status["trustBundle"] || oldLandmark != status["landmark"] {
		status["conditions"] = []any{readyCondition("True", "Ready", "the CA is ready")}
		status["observedGeneration"] = u.GetGeneration()
		if err := r.setIssuerStatus(ctx, u, status); err != nil {
			return reconcile.Result{}, err
		}
	}
	return reconcile.Result{RequeueAfter: after}, nil
}

func (r *reconciler) setIssuerStatus(ctx context.Context, u *unstructured.Unstructured, status map[string]any) error {
	u.Object["status"] = status
	return r.Status().Update(ctx, u)
}

// annotateLandmarkRelative gives every request of the issuer whose entry a landmark now
// contains its PEM credential list.
func (r *reconciler) annotateLandmarkRelative(ctx context.Context, issuer string, ca *mtc.CA) error {
	list := &unstructured.UnstructuredList{}
	list.SetGroupVersionKind(requestGVK.GroupVersion().WithKind("CertificateRequestList"))
	if err := r.List(ctx, list); err != nil {
		return err
	}
	for i := range list.Items {
		cr := &list.Items[i]
		name, _, _ := unstructured.NestedString(cr.Object, "spec", "issuerRef", "name")
		ann := cr.GetAnnotations()
		idx, err := strconv.ParseUint(ann[annIndex], 10, 64)
		if name != issuer || err != nil || ann[annCredentials] != "" {
			continue
		}
		standalone, err := certificateDER(cr)
		if err != nil {
			continue
		}
		creds, err := ca.Credentials(idx, standalone)
		if err != nil {
			return err
		}
		if _, _, err := ca.LandmarkRelative(idx); errors.Is(err, mtc.ErrNoLandmark) {
			continue
		}
		patch := client.MergeFrom(cr.DeepCopy())
		ann[annCredentials] = string(creds)
		cr.SetAnnotations(ann)
		if err := r.Patch(ctx, cr, patch); err != nil {
			return err
		}
	}
	return nil
}

func certificateDER(cr *unstructured.Unstructured) ([]byte, error) {
	s, _, _ := unstructured.NestedString(cr.Object, "status", "certificate")
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, errors.New("no certificate")
	}
	return blk.Bytes, nil
}

func conditions(cr *unstructured.Unstructured) map[string]map[string]any {
	out := map[string]map[string]any{}
	list, _, _ := unstructured.NestedSlice(cr.Object, "status", "conditions")
	for _, c := range list {
		if m, ok := c.(map[string]any); ok {
			out[fmt.Sprint(m["type"])] = m
		}
	}
	return out
}

func (r *reconciler) reconcileRequest(ctx context.Context, req reconcile.Request) (reconcile.Result, error) {
	cr := newObject(requestGVK)
	if err := r.Get(ctx, req.NamespacedName, cr); err != nil {
		return reconcile.Result{}, client.IgnoreNotFound(err)
	}
	conds := conditions(cr)
	if ready := conds["Ready"]; ready != nil && (ready["status"] == "True" || ready["reason"] == "Failed" || ready["reason"] == "Denied") {
		return reconcile.Result{}, nil
	}
	if d := conds["Denied"]; d != nil && d["status"] == "True" {
		return reconcile.Result{}, r.finish(ctx, cr, readyCondition("False", "Denied", "the request was denied"), "", "")
	}
	if a := conds["Approved"]; a == nil || a["status"] != "True" {
		return reconcile.Result{}, nil
	}
	name, _, _ := unstructured.NestedString(cr.Object, "spec", "issuerRef", "name")
	issuer := newObject(issuerGVK)
	if err := r.Get(ctx, types.NamespacedName{Name: name}, issuer); err != nil {
		return reconcile.Result{RequeueAfter: 2 * time.Second}, client.IgnoreNotFound(err)
	}
	r.mu.Lock()
	a := r.authorities[issuer.GetUID()]
	r.mu.Unlock()
	if a == nil {
		return reconcile.Result{RequeueAfter: 2 * time.Second}, nil
	}
	cert, ca, err := r.issue(ctx, cr, a)
	if err != nil {
		return reconcile.Result{}, r.finish(ctx, cr, readyCondition("False", "Failed", err.Error()), "", "")
	}
	return reconcile.Result{}, r.finish(ctx, cr, readyCondition("True", "Issued", "the certificate is issued"), cert, ca)
}

func (r *reconciler) issue(ctx context.Context, cr *unstructured.Unstructured, a *authority) (cert, ca string, err error) {
	s, _, _ := unstructured.NestedString(cr.Object, "spec", "request")
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return "", "", err
	}
	blk, _ := pem.Decode(b)
	if blk == nil || blk.Type != "CERTIFICATE REQUEST" {
		return "", "", errors.New("spec.request holds no CERTIFICATE REQUEST")
	}
	usages, _, _ := unstructured.NestedStringSlice(cr.Object, "spec", "usages")
	duration := 24 * time.Hour
	if d, ok, _ := unstructured.NestedString(cr.Object, "spec", "duration"); ok {
		if duration, err = time.ParseDuration(d); err != nil {
			return "", "", err
		}
	}
	now := time.Now()
	if a.hierarchy != nil {
		leaf, issuer, err := a.hierarchy.Issue(blk.Bytes, usages, duration, now)
		if err != nil {
			return "", "", err
		}
		return pemBlocks("CERTIFICATE", leaf, issuer.Cert), pemBlocks("CERTIFICATE", a.hierarchy.Root().Cert), nil
	}
	csr, err := pki.ParseRequest(blk.Bytes)
	if err != nil {
		return "", "", err
	}
	exts, err := pki.LeafExtensions(csr, usages)
	if err != nil {
		return "", "", err
	}
	duration = min(duration, a.mtc.MaxLifetime)
	certs, err := a.mtc.Issue(now, mtc.Input{Subject: csr.RawSubject, SPKI: csr.RawSubjectPublicKeyInfo, NotBefore: now, NotAfter: now.Add(duration), Extensions: exts})
	if err != nil {
		return "", "", err
	}
	c, err := x509.ParseCertificate(certs[0])
	if err != nil {
		return "", "", err
	}
	patch := client.MergeFrom(cr.DeepCopy())
	ann := cr.GetAnnotations()
	if ann == nil {
		ann = map[string]string{}
	}
	ann[annIndex] = strconv.FormatUint(c.SerialNumber.Uint64()&(1<<48-1), 10)
	cr.SetAnnotations(ann)
	if err := r.Patch(ctx, cr, patch); err != nil {
		return "", "", err
	}
	carrier, err := a.mtc.Carrier()
	if err != nil {
		return "", "", err
	}
	return pemBlocks("CERTIFICATE", certs[0]), pemBlocks("CERTIFICATE", carrier), nil
}

// finish sets the terminal status of a request (the cert-manager CertificateRequest contract).
func (r *reconciler) finish(ctx context.Context, cr *unstructured.Unstructured, ready map[string]any, cert, ca string) error {
	list, _, _ := unstructured.NestedSlice(cr.Object, "status", "conditions")
	list = append(list, ready)
	if err := unstructured.SetNestedSlice(cr.Object, list, "status", "conditions"); err != nil {
		return err
	}
	fields := map[string]string{"failureTime": time.Now().UTC().Format(time.RFC3339)}
	if cert != "" {
		fields = map[string]string{"certificate": base64.StdEncoding.EncodeToString([]byte(cert)), "ca": base64.StdEncoding.EncodeToString([]byte(ca))}
	}
	for k, v := range fields {
		if err := unstructured.SetNestedField(cr.Object, v, "status", k); err != nil {
			return err
		}
	}
	return r.Status().Update(ctx, cr)
}
