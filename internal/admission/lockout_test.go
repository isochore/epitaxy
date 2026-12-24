// SPDX-License-Identifier: Apache-2.0

package admission_test

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1alpha1 "github.com/isochore/valence/api/v1alpha1"
	"github.com/isochore/valence/internal/admission"
	"github.com/isochore/valence/internal/testenv"
)

var allClasses = []string{"RSA", "ECDSA", "EdDSA", "ECDH", "FFDH", "ObsoleteDraftKEM", "MLKEM", "MLDSA", "SLHDSA", "CompositeMLDSA"}

func deployment(ns, name string) *appsv1.Deployment {
	return &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name},
		Spec: appsv1.DeploymentSpec{
			Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": name}},
			Template: corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": name}}, Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "c", Image: "c"}}}},
		},
	}
}

func ctp(ns, name string) *unstructured.Unstructured {
	u := &unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{
		"targetRefs": []any{map[string]any{"group": "gateway.networking.k8s.io", "kind": "Gateway", "name": "gw"}},
		"tls":        map[string]any{"ecdhCurves": []any{"X25519"}},
	}}}
	u.SetAPIVersion("gateway.envoyproxy.io/v1alpha1")
	u.SetKind("ClientTrafficPolicy")
	u.SetNamespace(ns)
	u.SetName(name)
	return u
}

func create(t *testing.T, o client.Object) error {
	t.Helper()
	err := admin.Create(context.Background(), o)
	if err == nil {
		t.Cleanup(func() { _ = admin.Delete(context.Background(), o) })
	}
	return err
}

// TestLockout proves that no sunset rule and no operator outage can block the protected namespaces or pod creation.
func TestLockout(t *testing.T) {
	ctx := context.Background()
	t.Run("expired sunset rules against every protected namespace", func(t *testing.T) {
		op, _ := startOperator(t, opts{sunset: admissionregistrationv1.Fail})
		waitBootstrap(t)
		past := time.Now().Add(-24 * time.Hour)
		rule(t, "expired-everything", "Deny", true, &past, v1alpha1.SunsetMatch{AlgorithmClasses: allClasses, GroupCodepoints: []int32{0x001D}})
		waitRules(t, op, 1)
		eventually(t, 10*time.Second, func() error {
			if err := create(t, certificate("lockout-probe", "ECDSA", nil)); !apierrors.IsForbidden(err) {
				return fmt.Errorf("the rule does not deny in %s yet: %w", appNS, err)
			}
			return nil
		})
		for _, ns := range protected {
			for _, o := range []client.Object{
				func() client.Object { c := certificate("rsa", "RSA", nil); c.SetNamespace(ns); return c }(),
				ctp(ns, "x25519"), deployment(ns, "lockout"),
				&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "lockout"}, Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "c", Image: "c"}}}},
			} {
				if err := create(t, o); err != nil {
					t.Errorf("%s %s/%s: %v", o.GetObjectKind().GroupVersionKind().Kind, ns, o.GetName(), err)
				}
			}
		}
	})

	for _, fp := range []admissionregistrationv1.FailurePolicyType{admissionregistrationv1.Ignore, admissionregistrationv1.Fail} {
		t.Run("operator scaled to zero with failurePolicy "+string(fp), func(t *testing.T) {
			_, stop := startOperator(t, opts{sunset: fp})
			stop()
			// No replica: no endpoints behind Service valence-operator.
			if err := setEndpoints(ctx, admission.ServiceName, nil); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := setEndpoints(ctx, admission.ServiceName, map[string]int{"webhook": webhookPort, "canary": canaryPort}); err != nil {
					t.Error(err)
				}
			})
			suffix := strings.ToLower(string(fp))
			for _, ns := range []string{"kube-system", appNS} {
				pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "down-" + suffix}, Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "c", Image: "c"}}}}
				if err := create(t, pod); err != nil {
					t.Errorf("pod in %s with the operator down: %v", ns, err)
				}
			}
			// The operator Deployment itself and every protected namespace stay writable, so the operator can come back.
			for _, ns := range []string{"kube-system", admission.Namespace} {
				if err := create(t, deployment(ns, "down-"+suffix)); err != nil {
					t.Errorf("Deployment in %s with the operator down: %v", ns, err)
				}
			}
			err := create(t, deployment(appNS, "down-"+suffix))
			switch fp {
			case admissionregistrationv1.Ignore:
				if err != nil {
					t.Errorf("Deployment in %s with failurePolicy Ignore: %v", appNS, err)
				}
			case admissionregistrationv1.Fail:
				// The documented cost of Fail: workload writes outside the protected namespaces wait for the operator.
				if err == nil || !strings.Contains(err.Error(), "sunset.valence.isochore.github.io") {
					t.Errorf("Deployment in %s with failurePolicy Fail: want a webhook failure, got %v", appNS, err)
				}
			}
		})
	}
}

// bundleCAs lists the CAs in Secret valence-serving-ca and in the caBundle of the sunset webhook.
func bundleCAs(t *testing.T) (secret, webhook string) {
	t.Helper()
	var sec corev1.Secret
	if err := admin.Get(context.Background(), client.ObjectKey{Namespace: admission.Namespace, Name: admission.BundleSecret}, &sec); err != nil {
		t.Fatal(err)
	}
	var v admissionregistrationv1.ValidatingWebhookConfiguration
	if err := admin.Get(context.Background(), client.ObjectKey{Name: admission.ValidatingName}, &v); err != nil {
		t.Fatal(err)
	}
	return commonNames(t, sec.Data["ca.crt"]), commonNames(t, v.Webhooks[0].ClientConfig.CABundle)
}

func commonNames(t *testing.T, bundle []byte) string {
	t.Helper()
	var names []string
	for rest := bundle; ; {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			return strings.Join(names, ",")
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, c.Subject.CommonName)
	}
}

func servingCA(t *testing.T) string {
	t.Helper()
	var sec corev1.Secret
	if err := admin.Get(context.Background(), client.ObjectKey{Namespace: admission.Namespace, Name: admission.WebhookSecret}, &sec); client.IgnoreNotFound(err) != nil {
		t.Fatal(err)
	}
	return commonNames(t, sec.Data["ca.crt"])
}

// probe checks without pause that the kube-apiserver reaches the webhooks and
// the aggregated API, and records every failure.
type probe struct {
	stop     atomic.Bool
	wg       sync.WaitGroup
	mu       sync.Mutex
	failures []string
	checks   int
}

func startProbe(t *testing.T) *probe {
	p := &probe{}
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		for i := 0; !p.stop.Load(); i++ {
			// A Deny rule matches RSA: a denial by the rule proves a TLS connection to the webhook.
			err := admin.Create(context.Background(), certificate(fmt.Sprintf("probe-%d", i), "RSA", nil))
			p.mu.Lock()
			p.checks++
			if err == nil || !strings.Contains(err.Error(), "rotation-probe") {
				p.failures = append(p.failures, fmt.Sprintf("webhook: %v", err))
			}
			if err := apiServiceAvailable(admission.APIServiceName); err != nil {
				p.failures = append(p.failures, err.Error())
			}
			p.mu.Unlock()
			time.Sleep(300 * time.Millisecond)
		}
	}()
	t.Cleanup(p.end)
	return p
}

func (p *probe) end() {
	p.stop.Store(true)
	p.wg.Wait()
}

func (p *probe) report(t *testing.T) {
	t.Helper()
	p.mu.Lock()
	defer p.mu.Unlock()
	t.Logf("%d checks of the webhook and the APIService", p.checks)
	if len(p.failures) > 0 {
		t.Fatalf("%d failures, first: %s", len(p.failures), p.failures[0])
	}
}

// TestRotation runs a full rotation to a new CA and a rotation to an ML-DSA CA.
// kube-apiserver 1.37 is built with Go 1.26, which has no ML-DSA in
// crypto/x509, so there the rotation must hold. Kubernetes 1.38 accepts it.
func TestRotation(t *testing.T) {
	ctx := context.Background()
	startOperator(t, opts{sunset: admissionregistrationv1.Fail})
	waitBootstrap(t)
	rule(t, "rotation-probe", "Deny", true, nil, v1alpha1.SunsetMatch{AlgorithmClasses: []string{"RSA"}})
	eventually(t, 10*time.Second, func() error {
		if err := create(t, certificate("rotation-ready", "RSA", nil)); err == nil || !strings.Contains(err.Error(), "rotation-probe") {
			return fmt.Errorf("the rule does not deny yet: %w", err)
		}
		return nil
	})
	first := servingCA(t)

	t.Run("new CA", func(t *testing.T) {
		ca, err := testenv.NewCA("internal-ca-2", false)
		if err != nil {
			t.Fatal(err)
		}
		p := startProbe(t)
		issuers.set(issuerCA, ca)
		eventually(t, 90*time.Second, func() error {
			if got := servingCA(t); got != "internal-ca-2" {
				return fmt.Errorf("the servers use %s", got)
			}
			return nil
		})
		if secret, webhook := bundleCAs(t); secret != first+",internal-ca-2" || webhook != first+",internal-ca-2" {
			t.Errorf("the Secret holds %s and the caBundle %s right after the switch, want the old and the new CA", secret, webhook)
		}
		eventually(t, 60*time.Second, func() error {
			if got, _ := bundleCAs(t); got != "internal-ca-2" {
				return fmt.Errorf("the Secret holds %s, want only the new CA after the overlap", got)
			}
			return nil
		})
		p.end()
		p.report(t)
		if err := admin.Get(ctx, client.ObjectKey{Name: admission.CanaryName}, apiServiceObj()); !apierrors.IsNotFound(err) {
			t.Errorf("the canary APIService still exists: %v", err)
		}
	})

	if kube138 {
		t.Run("ML-DSA CA on Kubernetes 1.38", func(t *testing.T) {
			ca, err := testenv.NewCA("internal-ca-mldsa", true)
			if err != nil {
				t.Fatal(err)
			}
			p := startProbe(t)
			issuers.set(issuerCA, ca)
			eventually(t, 90*time.Second, func() error {
				if got, _ := bundleCAs(t); servingCA(t) != "internal-ca-mldsa" || got != "internal-ca-mldsa" {
					return fmt.Errorf("the servers use %s, and the Secret holds %s", servingCA(t), got)
				}
				return nil
			})
			p.end()
			p.report(t)
		})
		return
	}
	t.Run("CA that the kube-apiserver cannot accept", func(t *testing.T) {
		ca, err := testenv.NewCA("internal-ca-mldsa", true)
		if err != nil {
			t.Fatal(err)
		}
		p := startProbe(t)
		issuers.set(issuerCA, ca)
		waitBlocked(t, "CanaryUnavailable")
		p.end()
		p.report(t)
		if got := servingCA(t); got != "internal-ca-2" {
			t.Errorf("the servers moved to %s, want the old certificate", got)
		}
		waitBundle(t, "internal-ca-2")
		eventually(t, 10*time.Second, func() error {
			if err := admin.Get(ctx, client.ObjectKey{Name: admission.CanaryName}, apiServiceObj()); !apierrors.IsNotFound(err) {
				return fmt.Errorf("the canary APIService still exists: %w", err)
			}
			return nil
		})
		var st corev1.Secret
		if err := admin.Get(ctx, client.ObjectKey{Namespace: admission.Namespace, Name: admission.StateSecret}, &st); err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(st.Data["blocked-until"], []byte("T")) {
			t.Errorf("no retry time in the state: %v", st.Data)
		}
	})
}

// TestRotationWithoutInjection stops the cainjector during a rotation: a server with a certificate that
// the kube-apiserver does not trust yet would break every webhook call.
func TestRotationWithoutInjection(t *testing.T) {
	ctx := context.Background()
	// A blocked rotation of an earlier test would hold this one.
	if err := admin.Delete(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: admission.Namespace, Name: admission.StateSecret}}); client.IgnoreNotFound(err) != nil {
		t.Fatal(err)
	}
	issue := func(name string) {
		ca, err := testenv.NewCA(name, false)
		if err != nil {
			t.Fatal(err)
		}
		issuers.set(issuerCA, ca)
		// The operator selects the key algorithm from this Secret.
		eventually(t, 30*time.Second, func() error {
			var sec corev1.Secret
			if err := admin.Get(ctx, client.ObjectKey{Namespace: admission.Namespace, Name: issuerCA}, &sec); err != nil {
				return err
			}
			if got := commonNames(t, sec.Data["tls.crt"]); got != name {
				return fmt.Errorf("the Secret of the CA holds %s", got)
			}
			return nil
		})
	}
	issue("internal-ca-3")
	startOperator(t, opts{})
	eventually(t, 90*time.Second, func() error {
		if got := servingCA(t); got != "internal-ca-3" {
			return fmt.Errorf("the servers use %s", got)
		}
		return nil
	})
	injectorDown.Store(true)
	t.Cleanup(func() { injectorDown.Store(false) })
	issue("internal-ca-not-injected")
	waitBlocked(t, "CABundleNotInjected")
	if got := servingCA(t); got != "internal-ca-3" {
		t.Errorf("the servers moved to %s, which the kube-apiserver does not trust", got)
	}
	waitBundle(t, "internal-ca-3")
}

// waitBundle waits until Secret valence-serving-ca holds only the CA. The operator writes it after the condition.
func waitBundle(t *testing.T, ca string) {
	t.Helper()
	eventually(t, 30*time.Second, func() error {
		if got, _ := bundleCAs(t); got != ca {
			return fmt.Errorf("the Secret holds %s, want only %s", got, ca)
		}
		return nil
	})
}

func waitBlocked(t *testing.T, reason string) {
	t.Helper()
	eventually(t, 90*time.Second, func() error {
		u := apiServiceObj()
		if err := admin.Get(context.Background(), client.ObjectKey{Name: admission.APIServiceName}, u); err != nil {
			return err
		}
		conds, _, _ := unstructured.NestedSlice(u.Object, "status", "conditions")
		for _, c := range conds {
			if m := c.(map[string]any); m["type"] == admission.ConditionRotationBlocked && m["status"] == "True" && m["reason"] == reason {
				t.Logf("%s: %s", m["reason"], m["message"])
				return nil
			}
		}
		return fmt.Errorf("no condition %s=True with reason %s: %v", admission.ConditionRotationBlocked, reason, conds)
	})
}

func apiServiceObj() *unstructured.Unstructured {
	u := &unstructured.Unstructured{}
	u.SetAPIVersion("apiregistration.k8s.io/v1")
	u.SetKind("APIService")
	return u
}
