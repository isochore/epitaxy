// SPDX-License-Identifier: Apache-2.0

package admission_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	certificatesv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1alpha1 "github.com/isochore/valence/api/v1alpha1"
	"github.com/isochore/valence/internal/admission"
	"github.com/isochore/valence/internal/podcert"
	"github.com/isochore/valence/internal/rollout"
	"github.com/isochore/valence/internal/testenv"
)

// intermediates plays cert-manager for the isCA Certificates of the signer in valence-system.
func intermediates(ctx context.Context) error {
	list := &unstructured.UnstructuredList{}
	list.SetAPIVersion("cert-manager.io/v1")
	list.SetKind("CertificateList")
	if err := admin.List(ctx, list, client.InNamespace(admission.Namespace)); err != nil {
		return err
	}
	for _, crt := range list.Items {
		secret, _, _ := unstructured.NestedString(crt.Object, "spec", "secretName")
		issuer, _, _ := unstructured.NestedString(crt.Object, "spec", "issuerRef", "name")
		alg, _, _ := unstructured.NestedString(crt.Object, "spec", "privateKey", "algorithm")
		size, _, _ := unstructured.NestedInt64(crt.Object, "spec", "privateKey", "size")
		if admin.Get(ctx, client.ObjectKey{Namespace: admission.Namespace, Name: secret}, &corev1.Secret{}) == nil {
			continue
		}
		// Read after the Secret is gone: a test changes the CA first and then deletes the Secret.
		ca := issuers.snapshot()[issuer]
		if ca == nil {
			continue
		}
		var key crypto.Signer
		var err error
		switch alg {
		case "MLDSA":
			params := map[int64]mldsa.Parameters{44: mldsa.MLDSA44(), 65: mldsa.MLDSA65(), 87: mldsa.MLDSA87()}[size]
			key, err = mldsa.GenerateKey(params)
		default:
			key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		}
		if err != nil {
			return err
		}
		tpl := &x509.Certificate{
			SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: crt.GetName()},
			NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(720 * time.Hour),
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		}
		der, err := x509.CreateCertificate(rand.Reader, tpl, ca.Cert, key.Public(), ca.Key)
		if err != nil {
			return err
		}
		pk, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return err
		}
		sec := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: admission.Namespace, Name: secret}, Type: corev1.SecretTypeTLS, Data: map[string][]byte{
			"tls.crt": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
			"tls.key": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk}),
			"ca.crt":  ca.PEM,
		}}
		if err := admin.Create(ctx, sec); err != nil {
			return err
		}
	}
	return nil
}

func stubCSR(t *testing.T, key crypto.Signer) []byte {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func testSigner(t *testing.T, op client.Client) {
	ctx := context.Background()
	caP, err := testenv.NewCA("pcr-root", false)
	if err != nil {
		t.Fatal(err)
	}
	issuers.set(pcrIssuer, caP)
	mkPolicy(t, op, policyOpts{name: "signed", step: 1, delivery: rollout.PCR})
	node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "node-a"}}
	if err := admin.Create(ctx, node); err != nil {
		t.Fatal(err)
	}
	sa := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Namespace: appNS, Name: "pcr-sa"}}
	if err := admin.Create(ctx, sa); err != nil {
		t.Fatal(err)
	}
	svc := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: appNS, Name: "signed"}, Spec: corev1.ServiceSpec{
		Selector: map[string]string{"app": "signed"}, Ports: []corev1.ServicePort{{Port: 443}},
	}}
	if err := admin.Create(ctx, svc); err != nil {
		t.Fatal(err)
	}
	pod := func(name string, labels map[string]string) *corev1.Pod {
		p := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: appNS, Name: name, Labels: labels}, Spec: corev1.PodSpec{
			NodeName: "node-a", ServiceAccountName: "pcr-sa", Containers: []corev1.Container{{Name: "app", Image: "app"}},
		}}
		if err := admin.Create(ctx, p); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = admin.Delete(ctx, p, client.GracePeriodSeconds(0)) })
		return p
	}
	selected := pod("signed-0", map[string]string{"app": "signed"})
	other := pod("other-0", map[string]string{"app": "other"})
	// The cache of the operator must hold both pods.
	eventually(t, 10*time.Second, func() error {
		return op.Get(ctx, client.ObjectKeyFromObject(other), &corev1.Pod{})
	})

	n := 0
	request := func(t *testing.T, p *corev1.Pod, key crypto.Signer, mutate func(*certificatesv1.PodCertificateRequest)) *certificatesv1.PodCertificateRequest {
		t.Helper()
		n++
		pcr := &certificatesv1.PodCertificateRequest{
			ObjectMeta: metav1.ObjectMeta{Namespace: appNS, Name: fmt.Sprintf("pcr-%d", n)},
			Spec: certificatesv1.PodCertificateRequestSpec{
				SignerName: podcert.SignerName, PodName: p.Name, PodUID: p.UID, ServiceAccountName: sa.Name, ServiceAccountUID: sa.UID,
				NodeName: types.NodeName(node.Name), NodeUID: node.UID, MaxExpirationSeconds: ptr.To[int32](3600), StubPKCS10Request: stubCSR(t, key),
			},
		}
		if mutate != nil {
			mutate(pcr)
		}
		if err := admin.Create(ctx, pcr); err != nil {
			t.Fatalf("create PodCertificateRequest: %v", err)
		}
		t.Cleanup(func() { _ = admin.Delete(ctx, pcr) })
		eventually(t, 30*time.Second, func() error {
			if err := admin.Get(ctx, client.ObjectKeyFromObject(pcr), pcr); err != nil {
				return err
			}
			if len(pcr.Status.Conditions) == 0 {
				return fmt.Errorf("PodCertificateRequest %s has no condition", pcr.Name)
			}
			return nil
		})
		return pcr
	}
	ecKey := func() crypto.Signer { k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader); return k }

	t.Run("Issued", func(t *testing.T) {
		key := ecKey()
		pcr := request(t, selected, key, nil)
		c := meta.FindStatusCondition(pcr.Status.Conditions, "Issued")
		if c == nil || c.Status != metav1.ConditionTrue {
			t.Fatalf("conditions %+v, want Issued", pcr.Status.Conditions)
		}
		var chain []*x509.Certificate
		for rest := []byte(pcr.Status.CertificateChain); ; {
			var b *pem.Block
			if b, rest = pem.Decode(rest); b == nil {
				break
			}
			crt, err := x509.ParseCertificate(b.Bytes)
			if err != nil {
				t.Fatal(err)
			}
			chain = append(chain, crt)
		}
		if len(chain) != 2 {
			t.Fatalf("chain has %d certificates, want the leaf and the intermediate", len(chain))
		}
		leaf := chain[0]
		if !leaf.PublicKey.(*ecdsa.PublicKey).Equal(key.Public()) {
			t.Fatal("the leaf has another key")
		}
		if len(leaf.URIs) != 1 || leaf.URIs[0].String() != "spiffe://cluster.local/ns/apps/sa/pcr-sa" {
			t.Errorf("URI names %v", leaf.URIs)
		}
		if strings.Join(leaf.DNSNames, ",") != "signed.apps.svc,signed.apps.svc.cluster.local" {
			t.Errorf("DNS names %v", leaf.DNSNames)
		}
		life := pcr.Status.NotAfter.Sub(pcr.Status.NotBefore.Time)
		refresh := pcr.Status.BeginRefreshAt.Sub(pcr.Status.NotBefore.Time)
		if life != time.Hour || refresh != 40*time.Minute || !leaf.NotAfter.Equal(pcr.Status.NotAfter.Time) {
			t.Errorf("lifetime %s and refresh after %s, want 1h and 40m", life, refresh)
		}
		// The chain verifies against the signer-linked ClusterTrustBundle.
		name := podcert.IntermediateName("classical", &v1alpha1.ExternalIssuerReference{Name: pcrIssuer, Kind: "ClusterIssuer"}, "ECDSA-P256")
		var ctb certificatesv1.ClusterTrustBundle
		if err := admin.Get(ctx, client.ObjectKey{Name: "valence.isochore.github.io:workload:" + appNS + "." + name}, &ctb); err != nil {
			t.Fatal(err)
		}
		roots, inter := x509.NewCertPool(), x509.NewCertPool()
		if ctb.Spec.SignerName != podcert.SignerName || !roots.AppendCertsFromPEM([]byte(ctb.Spec.TrustBundle)) {
			t.Fatalf("ClusterTrustBundle %+v", ctb.Spec)
		}
		if o := ctb.OwnerReferences; ctb.Labels["valence.isochore.github.io/policy-namespace"] != appNS || len(o) != 1 || o[0].Kind != "Namespace" || o[0].Name != appNS {
			t.Fatalf("labels %v, owners %+v, want namespace %s", ctb.Labels, o, appNS)
		}
		inter.AddCert(chain[1])
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
			t.Fatalf("verify against the ClusterTrustBundle: %v", err)
		}
	})
	for _, tc := range []struct {
		name   string
		pod    *corev1.Pod
		key    func() crypto.Signer
		mutate func(*certificatesv1.PodCertificateRequest)
		reason string
	}{
		{"pod that no policy selects", other, ecKey, nil, podcert.ReasonNotSelected},
		{"RSA key", selected, func() crypto.Signer { k, _ := rsa.GenerateKey(rand.Reader, 3072); return k }, nil, podcert.ReasonUnsupportedKeyType},
		{"P-384 key", selected, func() crypto.Signer { k, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader); return k }, nil, podcert.ReasonUnsupportedKeyType},
		{"another pod UID", selected, ecKey, func(p *certificatesv1.PodCertificateRequest) { p.Spec.PodUID = other.UID }, podcert.ReasonPodMismatch},
		{"another node", selected, ecKey, func(p *certificatesv1.PodCertificateRequest) { p.Spec.NodeName = "node-b" }, podcert.ReasonPodMismatch},
		{"another service account", selected, ecKey, func(p *certificatesv1.PodCertificateRequest) { p.Spec.ServiceAccountName = "default" }, podcert.ReasonPodMismatch},
		{"user annotations", selected, ecKey, func(p *certificatesv1.PodCertificateRequest) {
			p.Spec.UnverifiedUserAnnotations = map[string]string{"example.com/x": "y"}
		}, podcert.ReasonUserAnnotations},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pcr := request(t, tc.pod, tc.key(), tc.mutate)
			c := meta.FindStatusCondition(pcr.Status.Conditions, "Denied")
			if c == nil || c.Reason != tc.reason || pcr.Status.CertificateChain != "" {
				t.Fatalf("conditions %+v, want Denied %s", pcr.Status.Conditions, tc.reason)
			}
		})
	}
	t.Run("root change keeps the old root", func(t *testing.T) {
		name := podcert.IntermediateName("classical", &v1alpha1.ExternalIssuerReference{Name: pcrIssuer, Kind: "ClusterIssuer"}, "ECDSA-P256")
		root2, err := testenv.NewCA("pcr-root-2", false)
		if err != nil {
			t.Fatal(err)
		}
		issuers.set(pcrIssuer, root2)
		if err := admin.Delete(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: admission.Namespace, Name: name}}); err != nil {
			t.Fatal(err)
		}
		if pcr := request(t, selected, ecKey(), nil); meta.FindStatusCondition(pcr.Status.Conditions, "Issued") == nil {
			t.Fatalf("conditions %+v, want Issued", pcr.Status.Conditions)
		}
		var ctb certificatesv1.ClusterTrustBundle
		if err := admin.Get(ctx, client.ObjectKey{Name: "valence.isochore.github.io:workload:" + appNS + "." + name}, &ctb); err != nil {
			t.Fatal(err)
		}
		for _, ca := range []*testenv.CA{caP, root2} {
			if !strings.Contains(ctb.Spec.TrustBundle, string(ca.PEM)) {
				t.Errorf("the bundle lacks %s; running pods still have leaves under the old root", ca.Cert.Subject.CommonName)
			}
		}
	})
	t.Run("namespaced issuer", func(t *testing.T) {
		// A namespaced reference would resolve in valence-system, here to the Valence internal CA.
		var p v1alpha1.CryptoMigrationPolicy
		if err := admin.Get(ctx, client.ObjectKey{Namespace: appNS, Name: "signed"}, &p); err != nil {
			t.Fatal(err)
		}
		p.Spec.CredentialBindings.ClassicalFallbackIssuerRef = &v1alpha1.ExternalIssuerReference{Name: issuerCA, Kind: "Issuer"}
		if err := admin.Update(ctx, &p); err != nil {
			t.Fatal(err)
		}
		pcr := request(t, selected, ecKey(), nil)
		if c := meta.FindStatusCondition(pcr.Status.Conditions, "Failed"); c == nil || c.Reason != podcert.ReasonIssuerScope {
			t.Fatalf("conditions %+v, want Failed %s", pcr.Status.Conditions, podcert.ReasonIssuerScope)
		}
	})
	t.Run("ML-DSA key", func(t *testing.T) {
		key, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatal(err)
		}
		if !kube138 {
			// Kubernetes 1.37 rejects the key, which is why the webhook checks the version.
			pcr := &certificatesv1.PodCertificateRequest{
				ObjectMeta: metav1.ObjectMeta{Namespace: appNS, Name: "pcr-mldsa"},
				Spec: certificatesv1.PodCertificateRequestSpec{
					SignerName: podcert.SignerName, PodName: selected.Name, PodUID: selected.UID, ServiceAccountName: sa.Name, ServiceAccountUID: sa.UID,
					NodeName: types.NodeName(node.Name), NodeUID: node.UID, StubPKCS10Request: stubCSR(t, key),
				},
			}
			if err := admin.Create(ctx, pcr); err == nil {
				_ = admin.Delete(ctx, pcr)
				t.Fatal("the Kubernetes 1.37 API accepted an ML-DSA stubPKCS10Request")
			}
			return
		}
		pcr := request(t, selected, key, nil)
		if meta.FindStatusCondition(pcr.Status.Conditions, "Issued") == nil {
			t.Fatalf("conditions %+v, want Issued", pcr.Status.Conditions)
		}
		b, rest := pem.Decode([]byte(pcr.Status.CertificateChain))
		leaf, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		b, _ = pem.Decode(rest)
		inter, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		if k, ok := leaf.PublicKey.(*mldsa.PublicKey); !ok || !k.Equal(key.Public()) || inter.PublicKeyAlgorithm != x509.MLDSA {
			t.Fatalf("leaf key %T, intermediate key %s; want ML-DSA for both", leaf.PublicKey, inter.PublicKeyAlgorithm)
		}
		if err := leaf.CheckSignatureFrom(inter); err != nil {
			t.Fatal(err)
		}
		// Another parameter set than the policy names is not a supported key type.
		small, err := mldsa.GenerateKey(mldsa.MLDSA44())
		if err != nil {
			t.Fatal(err)
		}
		pcr = request(t, selected, small, nil)
		if c := meta.FindStatusCondition(pcr.Status.Conditions, "Denied"); c == nil || c.Reason != podcert.ReasonUnsupportedKeyType {
			t.Fatalf("conditions %+v, want Denied %s", pcr.Status.Conditions, podcert.ReasonUnsupportedKeyType)
		}
	})
}
