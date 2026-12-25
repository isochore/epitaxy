// SPDX-License-Identifier: Apache-2.0

// Package fixtures writes the credentials and trust bundles that the reference peers
// load, for each of the three alpha certificate features. The interop matrix and the
// handshake tests use the same files.
package fixtures

import (
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/isochore/epitaxy/internal/tai"
	"github.com/isochore/epitaxy/test/reference-peers/mtc"
	"github.com/isochore/epitaxy/test/reference-peers/pki"
)

// ServerName is the DNS name in every server certificate.
const ServerName = "web.shop.svc"

// Trust anchor ID arcs of the fixtures. 32473 is the documentation PEN of RFC 5612.
var (
	CompositeArc = tai.MustParse("32473.10")
	TAIArc       = tai.MustParse("32473.11")
	MTCCAID      = tai.MustParse("32473.12")
)

func writePEM(path string, typ string, ders ...[]byte) error {
	var out []byte
	for _, d := range ders {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: d})...)
	}
	return os.WriteFile(path, out, 0o600)
}

func writeKey(path string, key crypto.Signer) error {
	der, err := pki.MarshalPrivateKey(key)
	if err != nil {
		return err
	}
	return writePEM(path, "PRIVATE KEY", der)
}

func leaf(h *pki.Hierarchy, alg string, now time.Time, dns ...string) (crypto.Signer, []byte, pki.Authority, error) {
	key, err := pki.GenerateKey(alg)
	if err != nil {
		return nil, nil, pki.Authority{}, err
	}
	csr, err := pki.CreateRequest(key, pki.SubjectAltName([]string{"spiffe://cluster.local/ns/shop/sa/web"}, dns))
	if err != nil {
		return nil, nil, pki.Authority{}, err
	}
	cert, issuer, err := h.Issue(csr, nil, 24*time.Hour, now)
	return key, cert, issuer, err
}

// Composite writes, under dir:
//
//	trust-bundle.pem   the composite root
//	server.pem         server leaf and intermediate, id-MLDSA65-ECDSA-P256-SHA512
//	server.key
//	client.pem         client leaf and intermediate, id-MLDSA44-Ed25519-SHA512
//	client.key
func Composite(dir string, now time.Time) error {
	h, err := pki.NewHierarchy("id-MLDSA65-ECDSA-P256-SHA512", CompositeArc, 365*24*time.Hour, 30*24*time.Hour, now)
	if err != nil {
		return err
	}
	for _, f := range []struct{ name, alg string }{{"server", "id-MLDSA65-ECDSA-P256-SHA512"}, {"client", "id-MLDSA44-Ed25519-SHA512"}} {
		key, cert, issuer, err := leaf(h, f.alg, now, ServerName)
		if err != nil {
			return fmt.Errorf("%s: %w", f.name, err)
		}
		if err := writeKey(filepath.Join(dir, f.name+".key"), key); err != nil {
			return err
		}
		if err := writePEM(filepath.Join(dir, f.name+".pem"), "CERTIFICATE", cert, issuer.Cert); err != nil {
			return err
		}
	}
	return writePEM(filepath.Join(dir, "trust-bundle.pem"), "CERTIFICATE", h.Root().Cert)
}

// TAI writes an ML-DSA-65 hierarchy whose CA subjects are trust anchor IDs, under dir:
//
//	trust-bundle.pem       root and current intermediate, as a relying party with elision
//	trust-bundle-root.pem  root only, as a relying party without the intermediate
//	credentials.pem        PEM credential list: [leaf] for the intermediate ID, [leaf, intermediate] for the root ID
//	fallback.pem           leaf and intermediate, without properties
//	server.key
func TAI(dir string, now time.Time) error {
	h, err := pki.NewHierarchy("ML-DSA-65", TAIArc, 365*24*time.Hour, 7*24*time.Hour, now)
	if err != nil {
		return err
	}
	return writeTAI(dir, h, now)
}

func writeTAI(dir string, h *pki.Hierarchy, now time.Time) error {
	key, cert, issuer, err := leaf(h, "ML-DSA-65", now, ServerName)
	if err != nil {
		return err
	}
	if err := writeKey(filepath.Join(dir, "server.key"), key); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "credentials.pem"), pki.Credentials(cert, issuer, h.Root().ID), 0o600); err != nil {
		return err
	}
	if err := writePEM(filepath.Join(dir, "fallback.pem"), "CERTIFICATE", cert, issuer.Cert); err != nil {
		return err
	}
	if err := writePEM(filepath.Join(dir, "trust-bundle-root.pem"), "CERTIFICATE", h.Root().Cert); err != nil {
		return err
	}
	return writePEM(filepath.Join(dir, "trust-bundle.pem"), "CERTIFICATE", h.TrustAnchors(now)...)
}

// MTC writes a Merkle Tree CA with one landmark, under dir:
//
//	trust-bundle.pem      MTC CA carrier certificate and the landmark certificates
//	trust-bundle-ca.pem   MTC CA carrier certificate only, as a relying party without landmarks
//	credentials.pem       PEM credential list: landmark-relative, then standalone
//	fallback.pem          the standalone certificate, without properties
//	landmark-relative.pem the landmark-relative certificate alone
//	server.key            ML-DSA-65
func MTC(dir string, now time.Time) error {
	ca, err := mtc.NewCA(MTCCAID, 7*24*time.Hour, now)
	if err != nil {
		return err
	}
	_, err = WriteMTC(dir, ca, now)
	return err
}

// WriteMTC issues a server certificate from ca, allocates a landmark that contains it
// and writes the MTC files. It returns the landmark number.
func WriteMTC(dir string, ca *mtc.CA, now time.Time) (uint64, error) {
	key, err := pki.GenerateKey("ML-DSA-65")
	if err != nil {
		return 0, err
	}
	spki, err := pki.MarshalPublicKey(key.Public())
	if err != nil {
		return 0, err
	}
	certs, err := ca.Issue(now, mtc.Input{
		Subject: []byte{0x30, 0}, SPKI: spki, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(24 * time.Hour),
		Extensions: []pkix.Extension{pki.SubjectAltName(nil, []string{ServerName}), pki.KeyUsage(x509.KeyUsageDigitalSignature), pki.ExtKeyUsage(asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 1})},
	})
	if err != nil {
		return 0, err
	}
	landmark, _, err := ca.AllocateLandmark(now)
	if err != nil {
		return 0, err
	}
	idx := landmark.TreeSize - 1
	creds, err := ca.Credentials(idx, certs[0])
	if err != nil {
		return 0, err
	}
	rel, _, err := ca.LandmarkRelative(idx)
	if err != nil {
		return 0, err
	}
	lms, err := ca.LandmarkCertificates(now)
	if err != nil {
		return 0, err
	}
	carrier, err := ca.Carrier()
	if err != nil {
		return 0, err
	}
	for name, write := range map[string]func() error{
		"server.key":            func() error { return writeKey(filepath.Join(dir, "server.key"), key) },
		"credentials.pem":       func() error { return os.WriteFile(filepath.Join(dir, "credentials.pem"), creds, 0o600) },
		"fallback.pem":          func() error { return writePEM(filepath.Join(dir, "fallback.pem"), "CERTIFICATE", certs[0]) },
		"landmark-relative.pem": func() error { return writePEM(filepath.Join(dir, "landmark-relative.pem"), "CERTIFICATE", rel) },
		"trust-bundle.pem": func() error {
			return writePEM(filepath.Join(dir, "trust-bundle.pem"), "CERTIFICATE", append([][]byte{carrier}, lms...)...)
		},
		"trust-bundle-ca.pem": func() error {
			return writePEM(filepath.Join(dir, "trust-bundle-ca.pem"), "CERTIFICATE", carrier)
		},
	} {
		if err := write(); err != nil {
			return 0, fmt.Errorf("%s: %w", name, err)
		}
	}
	return landmark.Number, nil
}

// All writes the three fixture sets into dir/composite, dir/tai and dir/mtc.
func All(dir string, now time.Time) error {
	for name, f := range map[string]func(string, time.Time) error{"composite": Composite, "tai": TAI, "mtc": MTC} {
		d := filepath.Join(dir, name)
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
		if err := f(d, now); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	return nil
}
