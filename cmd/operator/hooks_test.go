// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"slices"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	v1alpha1 "github.com/isochore/valence/api/v1alpha1"
	"github.com/isochore/valence/internal/operator"
	"github.com/isochore/valence/internal/testenv"
)

func fakeClient(t *testing.T, objs ...client.Object) client.Client {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := operator.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	return fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build()
}

func TestCreateSigningKey(t *testing.T) {
	ctx := context.Background()
	key := func(name string) client.ObjectKey { return client.ObjectKey{Namespace: "valence-system", Name: name} }
	read := func(c client.Client) (string, string) {
		var s corev1.Secret
		var cm corev1.ConfigMap
		if err := c.Get(ctx, key(signingSecret), &s); err != nil {
			t.Fatal(err)
		}
		if err := c.Get(ctx, key(signingConfigMap), &cm); err != nil {
			t.Fatal(err)
		}
		return string(s.Data["key.pem"]), cm.Data["cosign.pub"]
	}

	c := fakeClient(t)
	if err := createSigningKey(ctx, c); err != nil {
		t.Fatal(err)
	}
	priv, pub := read(c)
	if want, err := publicKeyPEM([]byte(priv)); err != nil || string(want) != pub {
		t.Fatalf("the published key does not belong to the signing key: %v", err)
	}
	if err := createSigningKey(ctx, c); err != nil {
		t.Fatal(err)
	}
	if again, _ := read(c); again != priv {
		t.Fatal("the second run replaced the signing key")
	}

	// A SEC1 key of the user, as openssl ecparam writes it.
	own, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalECPrivateKey(own)
	ownPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	c = fakeClient(t, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "valence-system", Name: signingSecret}, Data: map[string][]byte{"key.pem": ownPEM}})
	if err := createSigningKey(ctx, c); err != nil {
		t.Fatal(err)
	}
	if priv, pub := read(c); priv != string(ownPEM) || !strings.Contains(pub, "PUBLIC KEY") {
		t.Fatal("the key of the user was not kept or not published")
	}
}

func TestCreateEngineCertificate(t *testing.T) {
	ctx := context.Background()
	run := func(c client.Client) (corev1.Secret, corev1.ConfigMap) {
		t.Helper()
		if err := createEngineCertificate(ctx, c); err != nil {
			t.Fatal(err)
		}
		var s corev1.Secret
		var cm corev1.ConfigMap
		if err := c.Get(ctx, client.ObjectKey{Namespace: "valence-system", Name: "valence-cbom-engine-tls"}, &s); err != nil {
			t.Fatal(err)
		}
		if err := c.Get(ctx, client.ObjectKey{Namespace: "valence-system", Name: "valence-cbom-engine-ca"}, &cm); err != nil {
			t.Fatal(err)
		}
		if !engineCertificateValid(s.Data, time.Now().Add(engineLifetime-time.Hour)) || engineCertificateValid(s.Data, time.Now().Add(engineLifetime+time.Hour)) {
			t.Fatal("the certificate is not valid for its lifetime")
		}
		if len(cm.Data) != 1 || cm.Data["ca.crt"] != string(s.Data["ca.crt"]) || len(s.Data) != 3 {
			t.Fatal("the ConfigMap must have the CA of the Secret and nothing else")
		}
		return s, cm
	}
	c := fakeClient(t)
	first, _ := run(c)
	if again, _ := run(c); again.ResourceVersion != first.ResourceVersion {
		t.Fatal("the second run replaced a valid certificate")
	}

	data := func(now time.Time) map[string][]byte {
		d, err := newEngineCertificate(now)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	other := data(time.Now())
	mixed := data(time.Now())
	mixed["ca.crt"] = other["ca.crt"]
	for name, old := range map[string]map[string][]byte{
		"half of the lifetime is over":     data(time.Now().Add(-engineLifetime/2 - time.Minute)),
		"the CA is of another certificate": mixed,
		"empty":                            nil,
	} {
		t.Run(name, func(t *testing.T) {
			s, _ := run(fakeClient(t,
				&corev1.Secret{ObjectMeta: metav1.ObjectMeta{
					Namespace: "valence-system", Name: "valence-cbom-engine-tls",
					Annotations: map[string]string{"cert-manager.io/issuer-name": "valence-internal-ca"},
				}, Type: corev1.SecretTypeTLS, Data: old},
				&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "valence-system", Name: "valence-cbom-engine-ca"}, Data: map[string]string{"ca.crt": "old"}}))
			if string(s.Data["tls.crt"]) == string(old["tls.crt"]) {
				t.Fatal("the certificate was kept")
			}
			if a := s.Annotations; len(a) != 1 || a["cert-manager.io/issuer-name"] != "valence-cbom-engine-ca" {
				t.Fatalf("annotations %v, want only the issuer, so that cert-manager replaces the certificate", a)
			}
		})
	}
}

func TestCheckUninstall(t *testing.T) {
	pod := func(name string, vols ...corev1.Volume) *corev1.Pod {
		return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: name}, Spec: corev1.PodSpec{Volumes: vols}}
	}
	csi := func(driver string) corev1.Volume {
		return corev1.Volume{Name: "v", VolumeSource: corev1.VolumeSource{CSI: &corev1.CSIVolumeSource{Driver: driver}}}
	}
	for name, tc := range map[string]struct {
		objs []client.Object
		want string
	}{
		"unused":            {[]client.Object{pod("plain"), pod("other", csi("csi.example.com"))}, ""},
		"policy":            {[]client.Object{&v1alpha1.CryptoMigrationPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "web"}}}, "CryptoMigrationPolicy shop/web"},
		"pod with a volume": {[]client.Object{pod("web", csi("csi.valence.isochore.github.io"))}, "Pod shop/web"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("KEEP_COMMAND", "helm rollback valence 3")
			err := checkUninstall(context.Background(), fakeClient(t, tc.objs...))
			if (err == nil) != (tc.want == "") || (err != nil && (!strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "helm rollback valence 3"))) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
}

func TestWaitCleanup(t *testing.T) {
	cleanupTimeout = 50 * time.Millisecond
	ds := func(desired, ready int32) *appsv1.DaemonSet {
		return &appsv1.DaemonSet{
			ObjectMeta: metav1.ObjectMeta{Namespace: "valence-system", Name: "valence-probe-cleanup", Generation: 1},
			Status:     appsv1.DaemonSetStatus{ObservedGeneration: 1, DesiredNumberScheduled: desired, NumberReady: ready},
		}
	}
	pod := func(app, node string, ready corev1.ConditionStatus) *corev1.Pod {
		return &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: "valence-system", Name: app + "-" + node, Labels: map[string]string{"app.kubernetes.io/name": app}},
			Spec:       corev1.PodSpec{NodeName: node}, Status: corev1.PodStatus{Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: ready}}},
		}
	}
	pending := pod("valence-probe-cleanup", "", corev1.ConditionFalse)
	pending.Spec.Affinity = &corev1.Affinity{NodeAffinity: &corev1.NodeAffinity{RequiredDuringSchedulingIgnoredDuringExecution: &corev1.NodeSelector{
		NodeSelectorTerms: []corev1.NodeSelectorTerm{{MatchFields: []corev1.NodeSelectorRequirement{{Key: "metadata.name", Operator: corev1.NodeSelectorOpIn, Values: []string{"full"}}}}},
	}}}
	unseen := ds(0, 0)
	unseen.Status.ObservedGeneration = 0
	clean := pod("valence-probe-cleanup", "a", corev1.ConditionTrue)
	for name, tc := range map[string]struct {
		objs []client.Object
		want string
	}{
		"every node is clean":     {[]client.Object{ds(1, 1), clean, pod("valence-operator", "a", corev1.ConditionFalse)}, ""},
		"no node has a probe":     {[]client.Object{ds(0, 0)}, ""},
		"a node is down":          {[]client.Object{ds(2, 1), clean, pod("valence-probe-cleanup", "b", corev1.ConditionFalse)}, "these nodes: b\n"},
		"a node is full":          {[]client.Object{ds(2, 1), clean, pending}, "these nodes: full\n"},
		"a probe still runs":      {[]client.Object{ds(1, 1), clean, pod("valence-probe", "a", corev1.ConditionTrue)}, "these nodes: a\n"},
		"no controller answers":   {[]client.Object{unseen}, "can still be attached"},
		"the DaemonSet is absent": {nil, "not found"},
	} {
		t.Run(name, func(t *testing.T) {
			c := fakeClient(t, tc.objs...)
			err := waitCleanup(context.Background(), c)
			if (err == nil) != (tc.want == "") || (err != nil && !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
			var all appsv1.DaemonSetList
			if e := c.List(context.Background(), &all); e != nil || (len(all.Items) == 0) != (err == nil || len(tc.objs) == 0) {
				t.Errorf("%d DaemonSets stay after %v, %v", len(all.Items), err, e)
			}
		})
	}
}

func TestProtectedNamespaces(t *testing.T) {
	got, err := addNamespaces(defaultProtected, "", " linkerd", "gateways")
	if want := append(slices.Clone(defaultProtected), "linkerd", "gateways"); err != nil || !slices.Equal(got, want) {
		t.Errorf("got %v %v, want %v", got, err, want)
	}
	if _, err := addNamespaces(nil, "a,b"); err == nil {
		t.Error("a list as one namespace is accepted")
	}
	if got, err := addNamespaces(nil, strings.Split("", ",")...); err != nil || len(got) != 0 {
		t.Errorf("an empty flag gives %v %v, want no namespace", got, err)
	}

	// The webhooks of the chart must exclude the same namespaces.
	objs, err := testenv.RenderWebhooks("--set=protectedNamespaces={linkerd}", "--set=envoyGatewayNamespace=gateways")
	if err != nil {
		t.Fatal(err)
	}
	webhooks := 0
	for _, o := range objs {
		list, _, _ := unstructured.NestedSlice(o.Object, "webhooks")
		for _, w := range list {
			webhooks++
			exprs, _, _ := unstructured.NestedSlice(w.(map[string]any), "namespaceSelector", "matchExpressions")
			conds, _, _ := unstructured.NestedSlice(w.(map[string]any), "matchConditions")
			if values, _, _ := unstructured.NestedStringSlice(exprs[0].(map[string]any), "values"); !slices.Equal(values, got) {
				t.Errorf("%s: the selector excludes %v, want %v", o.GetName(), values, got)
			}
			if want := "!(request.namespace in ['" + strings.Join(got, "', '") + "'])"; conds[0].(map[string]any)["expression"] != want {
				t.Errorf("%s: match condition %v, want %s", o.GetName(), conds[0], want)
			}
		}
	}
	if webhooks != 3 {
		t.Errorf("the chart has %d webhooks, want 3", webhooks)
	}
}
