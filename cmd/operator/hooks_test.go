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

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	v1alpha1 "github.com/isoyuki/valence/api/v1alpha1"
	"github.com/isoyuki/valence/internal/operator"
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
		"pod with a volume": {[]client.Object{pod("web", csi("csi.valence.yukiku.me"))}, "Pod shop/web"},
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

func TestProtectedNamespaces(t *testing.T) {
	got, err := protectedNamespaces([]string{"", " linkerd", "gateways"})
	if want := append(slices.Clone(defaultProtected), "linkerd", "gateways"); err != nil || !slices.Equal(got, want) {
		t.Errorf("got %v %v, want %v", got, err, want)
	}
	if _, err := protectedNamespaces([]string{"a,b"}); err == nil {
		t.Error("a list as one namespace is accepted")
	}
}
