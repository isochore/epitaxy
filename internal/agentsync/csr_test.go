// SPDX-License-Identifier: Apache-2.0

package agentsync

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"net"
	"net/url"
	"strings"
	"testing"

	v1alpha1 "github.com/isochore/epitaxy/api/v1alpha1"
	"github.com/isochore/epitaxy/internal/composite"
	agilityv1 "github.com/isochore/epitaxy/proto/epitaxy/agility/v1"
)

var want = Identity{
	URI: "spiffe://cluster.local/ns/shop/sa/checkout",
	DNS: []string{"checkout.shop.svc", "checkout.shop.svc.cluster.local"},
}

func csrPEM(t *testing.T, key crypto.Signer, mutate func(*x509.CertificateRequest)) []byte {
	t.Helper()
	u, _ := url.Parse(want.URI)
	tpl := &x509.CertificateRequest{URIs: []*url.URL{u}, DNSNames: append([]string(nil), want.DNS...)}
	if mutate != nil {
		mutate(tpl)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, tpl, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}

func TestValidateCSR(t *testing.T) {
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	ml65, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	ml44, _ := mldsa.GenerateKey(mldsa.MLDSA44())

	pqcPolicy := &v1alpha1.CryptoMigrationPolicy{Spec: v1alpha1.CryptoMigrationPolicySpec{TargetProfile: v1alpha1.TargetCryptoProfileSpec{
		CertificateStrategy: "PureMLDSA", TargetSignatureAlgorithm: "ML-DSA-65",
	}}}
	classicalOnly := &v1alpha1.CryptoMigrationPolicy{Spec: v1alpha1.CryptoMigrationPolicySpec{TargetProfile: v1alpha1.TargetCryptoProfileSpec{
		CertificateStrategy: "ClassicalCertWithHybridKEM",
	}}}
	classical := keyCheck(pqcPolicy, agilityv1.CredentialSlot_CREDENTIAL_SLOT_CLASSICAL)
	pqc := keyCheck(pqcPolicy, agilityv1.CredentialSlot_CREDENTIAL_SLOT_PQC)

	good := csrPEM(t, p256, nil)
	tampered := []byte(strings.Replace(string(good), string(good[100:104]), "AAAA", 1))
	two := append(append([]byte{}, good...), good...)
	compositeCSR := func(alg string) []byte {
		t.Helper()
		a, err := composite.ByName(alg)
		if err != nil {
			t.Fatal(err)
		}
		k, err := composite.GenerateKey(a)
		if err != nil {
			t.Fatal(err)
		}
		u, _ := url.Parse(want.URI)
		der, err := composite.CreateRequest(k, &x509.CertificateRequest{URIs: []*url.URL{u}, DNSNames: want.DNS})
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	const p256SHA512 = "id-MLDSA65-ECDSA-P256-SHA512"
	comp := keyCheck(&v1alpha1.CryptoMigrationPolicy{Spec: v1alpha1.CryptoMigrationPolicySpec{TargetProfile: v1alpha1.TargetCryptoProfileSpec{
		CertificateStrategy: "CompositeMLDSA", TargetSignatureAlgorithm: p256SHA512,
	}}}, agilityv1.CredentialSlot_CREDENTIAL_SLOT_PQC)
	request := func(der []byte) []byte {
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
	}
	forged := compositeCSR(p256SHA512)
	forged[len(forged)-1] ^= 1 // the ECDSA component
	tests := []struct {
		name    string
		pem     []byte
		check   KeyCheck
		wantErr string
	}{
		{"classical P-256", good, classical, ""},
		{"PQC ML-DSA-65", csrPEM(t, ml65, nil), pqc, ""},
		{"composite", request(compositeCSR(p256SHA512)), comp, ""},
		{"composite with a bad traditional signature", request(forged), comp, "CSR signature"},
		{"another composite", request(compositeCSR("id-MLDSA65-Ed25519-SHA512")), comp, p256SHA512},
		{"ML-DSA-65 for a composite policy", csrPEM(t, ml65, nil), comp, p256SHA512},
		{"DNS order does not matter", csrPEM(t, p256, func(r *x509.CertificateRequest) { r.DNSNames = []string{want.DNS[1], want.DNS[0]} }), classical, ""},
		{"P-384 in the classical slot", csrPEM(t, p384, nil), classical, "ECDSA P-256"},
		{"RSA in the classical slot", csrPEM(t, rsaKey, nil), classical, "ECDSA P-256"},
		{"ML-DSA-44 for an ML-DSA-65 policy", csrPEM(t, ml44, nil), pqc, "ML-DSA-65"},
		{"ECDSA in the PQC slot", good, pqc, "ML-DSA-65"},
		{"PQC slot of a classical policy", csrPEM(t, ml65, nil), keyCheck(classicalOnly, agilityv1.CredentialSlot_CREDENTIAL_SLOT_PQC), "no PQC slot"},
		{"extra DNS name", csrPEM(t, p256, func(r *x509.CertificateRequest) { r.DNSNames = append(r.DNSNames, "admin.shop.svc") }), classical, "DNS names"},
		{"missing DNS name", csrPEM(t, p256, func(r *x509.CertificateRequest) { r.DNSNames = r.DNSNames[:1] }), classical, "DNS names"},
		{"upper-case DNS name", csrPEM(t, p256, func(r *x509.CertificateRequest) { r.DNSNames[0] = "Checkout.shop.svc" }), classical, "DNS names"},
		{"other service account", csrPEM(t, p256, func(r *x509.CertificateRequest) {
			r.URIs[0], _ = url.Parse("spiffe://cluster.local/ns/shop/sa/admin")
		}), classical, "URI names"},
		{"path traversal in the URI", csrPEM(t, p256, func(r *x509.CertificateRequest) {
			r.URIs[0], _ = url.Parse("spiffe://cluster.local/ns/shop/sa/checkout/../../kube-system/sa/admin")
		}), classical, "URI names"},
		{"second URI", csrPEM(t, p256, func(r *x509.CertificateRequest) {
			u, _ := url.Parse("spiffe://cluster.local/ns/kube-system/sa/admin")
			r.URIs = append(r.URIs, u)
		}), classical, "URI names"},
		{"IP name", csrPEM(t, p256, func(r *x509.CertificateRequest) { r.IPAddresses = []net.IP{net.IPv4(10, 0, 0, 1)} }), classical, "email or IP"},
		{"email name", csrPEM(t, p256, func(r *x509.CertificateRequest) { r.EmailAddresses = []string{"a@b"} }), classical, "email or IP"},
		{"subject common name", csrPEM(t, p256, func(r *x509.CertificateRequest) { r.Subject = pkix.Name{CommonName: "kubernetes"} }), classical, "subject"},
		{"basic constraints CA", csrPEM(t, p256, func(r *x509.CertificateRequest) {
			v, _ := asn1.Marshal(struct{ IsCA bool }{true})
			r.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 19}, Critical: true, Value: v}}
		}), classical, "extension 2.5.29.19"},
		{"bad signature", tampered, classical, ""},
		{"two PEM blocks", two, classical, "exactly one"},
		{"trailing data", append(append([]byte{}, good...), []byte("junk")...), classical, "exactly one"},
		{"certificate block", []byte(strings.ReplaceAll(string(good), "CERTIFICATE REQUEST", "CERTIFICATE")), classical, "exactly one"},
		{"PEM headers", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Headers: map[string]string{"Proc-Type": "4,ENCRYPTED"}, Bytes: []byte{0x30}}), classical, "exactly one"},
		{"empty", nil, classical, "exactly one"},
		{"not DER", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: []byte("hello")}), classical, "parse CSR"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ValidateCSR(tt.pem, want, tt.check)
			switch {
			case tt.name == "bad signature":
				if err == nil {
					t.Fatal("a tampered CSR was accepted")
				}
			case tt.wantErr == "" && err != nil:
				t.Fatalf("unexpected error: %v", err)
			case tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)):
				t.Fatalf("error %v, want %q", err, tt.wantErr)
			}
		})
	}
}
