// SPDX-License-Identifier: Apache-2.0

package testenv

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"

	authnv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/isochore/epitaxy/internal/tai"
)

// CA is a test certificate authority.
type CA struct {
	Cert *x509.Certificate
	Key  crypto.Signer
	PEM  []byte
	// Root is the PEM of the root that signed this intermediate, or nil for a root.
	Root []byte
}

// NewIntermediate creates an ML-DSA-65 intermediate below root. Both carry a trust anchor
// ID when id is not empty.
func (ca *CA) NewIntermediate(name, id string) (*CA, error) {
	return newCA(name, true, ca, id)
}

// NewAnchor creates a self-signed ML-DSA-65 CA with a trust anchor ID.
func NewAnchor(name, id string) (*CA, error) { return newCA(name, true, nil, id) }

// NewCA creates a self-signed CA with an ECDSA P-256 key, or an ML-DSA-65 key when pqc is true.
func NewCA(name string, pqc bool) (*CA, error) { return newCA(name, pqc, nil, "") }

func newCA(name string, pqc bool, parent *CA, id string) (*CA, error) {
	var key crypto.Signer
	var err error
	if pqc {
		key, err = mldsa.GenerateKey(mldsa.MLDSA65())
	} else {
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	if err != nil {
		return nil, err
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	if id != "" {
		v, err := tai.Parse(id)
		if err != nil {
			return nil, err
		}
		tpl.ExtraExtensions = []pkix.Extension{v.Extension()}
	}
	issuer, signer := tpl, key
	var root []byte
	if parent != nil {
		issuer, signer, root = parent.Cert, parent.Key, parent.PEM
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, issuer, key.Public(), signer)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &CA{Cert: cert, Key: key, PEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), Root: root}, nil
}

// LoadCA reads a CA from the PEM fields of a kubernetes.io/tls Secret.
func LoadCA(certPEM, keyPEM []byte) (*CA, error) {
	p, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	key, ok := p.PrivateKey.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("%T cannot sign", p.PrivateKey)
	}
	return &CA{Cert: p.Leaf, Key: key, PEM: certPEM}, nil
}

// Sign issues a leaf certificate for pub with the template names.
func (ca *CA) Sign(tpl *x509.Certificate, pub crypto.PublicKey) ([]byte, error) {
	tpl.SerialNumber = big.NewInt(time.Now().UnixNano())
	if tpl.NotBefore.IsZero() {
		tpl.NotBefore, tpl.NotAfter = time.Now().Add(-time.Minute), time.Now().Add(24*time.Hour)
	}
	tpl.KeyUsage = x509.KeyUsageDigitalSignature
	tpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca.Cert, pub, ca.Key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
}

// WriteServingDir writes tls.crt, tls.key and ca.crt for a server on 127.0.0.1,
// with the extra DNS names, into dir.
func (ca *CA) WriteServingDir(dir string, dns ...string) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	crt, err := ca.Sign(&x509.Certificate{IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, DNSNames: append([]string{"localhost"}, dns...)}, key.Public())
	if err != nil {
		return err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	for name, b := range map[string][]byte{
		"tls.crt": crt, "ca.crt": ca.PEM,
		"tls.key": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			return err
		}
	}
	return nil
}

// KeyPEM returns the PKCS #8 PEM of the CA key, for a cert-manager CA issuer Secret.
func (ca *CA) KeyPEM() ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(ca.Key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// ServiceAccount creates a service account if it does not exist.
func ServiceAccount(ctx context.Context, c client.Client, namespace, name string) error {
	sa := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name}}
	if err := c.Create(ctx, sa); client.IgnoreAlreadyExists(err) != nil {
		return err
	}
	return nil
}

// Token requests a token of a service account for audience. A non-nil pod binds the token to it.
func Token(ctx context.Context, c client.Client, namespace, sa, audience string, pod *corev1.Pod) (string, error) {
	tr := &authnv1.TokenRequest{Spec: authnv1.TokenRequestSpec{Audiences: []string{audience}, ExpirationSeconds: ptr.To[int64](3600)}}
	if pod != nil {
		tr.Spec.BoundObjectRef = &authnv1.BoundObjectReference{Kind: "Pod", APIVersion: "v1", Name: pod.Name, UID: pod.UID}
	}
	acct := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: sa}}
	if err := c.SubResource("token").Create(ctx, acct, tr); err != nil {
		return "", fmt.Errorf("token request for %s/%s: %w", namespace, sa, err)
	}
	return tr.Status.Token, nil
}
