// SPDX-License-Identifier: Apache-2.0

package pki

import (
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"sync"
	"time"

	"github.com/isochore/valence/internal/tai"
)

// Authority is a CA certificate of a Hierarchy and its key. The certificate carries
// its trust anchor ID in tai.OIDTrustAnchorIDExtension, so that a relying party can
// read the ID from a ClusterTrustBundle.
type Authority struct {
	ID       tai.ID
	Name     []byte
	Cert     []byte
	NotAfter time.Time
	key      crypto.Signer
	keyID    []byte
}

// Hierarchy is a long-lived root and a sequence of short-lived intermediates. The
// root has trust anchor ID {arc 1} and intermediate k has {arc 2 k}. Relying parties
// that load the current intermediate as a trust anchor allow intermediate elision
// (draft-ietf-tls-trust-anchor-ids-08 section 9.5).
type Hierarchy struct {
	mu               sync.Mutex
	alg              string
	arc              tai.ID
	root             Authority
	intermediates    []Authority
	intermediateLife time.Duration
}

// NewHierarchy creates a root and the first intermediate with keys of algorithm alg
// (see GenerateKey).
func NewHierarchy(alg string, arc tai.ID, rootLife, intermediateLife time.Duration, now time.Time) (*Hierarchy, error) {
	key, err := GenerateKey(alg)
	if err != nil {
		return nil, err
	}
	h := &Hierarchy{alg: alg, arc: arc, intermediateLife: intermediateLife}
	if h.root, err = newAuthority(arc.Child(1), key, nil, now, now.Add(rootLife)); err != nil {
		return nil, err
	}
	return h, h.RotateIntermediate(now)
}

func newAuthority(id tai.ID, key crypto.Signer, parent *Authority, notBefore, notAfter time.Time) (Authority, error) {
	spki, err := MarshalPublicKey(key.Public())
	if err != nil {
		return Authority{}, err
	}
	name := tai.PlainName("Valence reference CA " + id.String())
	a := Authority{ID: id, Name: name, NotAfter: notAfter, key: key, keyID: KeyID(spki)}
	t := &Template{
		Serial: SerialNumber(), Issuer: name, Subject: name, NotBefore: notBefore, NotAfter: notAfter, SPKI: spki,
		Extensions: []pkix.Extension{
			BasicConstraints(true),
			KeyUsage(x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign | x509.KeyUsageCRLSign),
			SubjectKeyID(a.keyID),
			id.Extension(),
		},
	}
	signer := key
	if parent != nil {
		t.Issuer, signer = parent.Name, parent.key
		t.Extensions = append(t.Extensions, AuthorityKeyID(parent.keyID))
	}
	a.Cert, err = CreateCertificate(t, signer)
	return a, err
}

// RotateIntermediate creates intermediate k+1, which signs new leaves.
func (h *Hierarchy) RotateIntermediate(now time.Time) error {
	key, err := GenerateKey(h.alg)
	if err != nil {
		return err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	id := h.arc.Child(2, uint64(len(h.intermediates)+1))
	a, err := newAuthority(id, key, &h.root, now, minTime(now.Add(h.intermediateLife), h.root.NotAfter))
	if err != nil {
		return err
	}
	h.intermediates = append(h.intermediates, a)
	return nil
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func (h *Hierarchy) Root() Authority {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.root
}

// Generation is the number of intermediates so far.
func (h *Hierarchy) Generation() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.intermediates)
}

func (h *Hierarchy) Current() Authority {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.intermediates[len(h.intermediates)-1]
}

// TrustAnchors returns the root and every unexpired intermediate.
func (h *Hierarchy) TrustAnchors(now time.Time) [][]byte {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := [][]byte{h.root.Cert}
	for _, a := range h.intermediates {
		if now.Before(a.NotAfter) {
			out = append(out, a.Cert)
		}
	}
	return out
}

// Issue signs a leaf for a PKCS #10 request with the current intermediate. usages
// are cert-manager usage names (see LeafExtensions).
func (h *Hierarchy) Issue(csrDER []byte, usages []string, duration time.Duration, now time.Time) ([]byte, Authority, error) {
	issuer := h.Current()
	csr, err := ParseRequest(csrDER)
	if err != nil {
		return nil, issuer, err
	}
	exts, err := LeafExtensions(csr, usages)
	if err != nil {
		return nil, issuer, err
	}
	t := &Template{
		Serial: SerialNumber(), Issuer: issuer.Name, Subject: csr.RawSubject,
		NotBefore: now, NotAfter: minTime(now.Add(duration), issuer.NotAfter), SPKI: csr.RawSubjectPublicKeyInfo,
		Extensions: append([]pkix.Extension{BasicConstraints(false), AuthorityKeyID(issuer.keyID)}, exts...),
	}
	leaf, err := CreateCertificate(t, issuer.key)
	return leaf, issuer, err
}

// Credentials returns the PEM credential list (draft-ietf-tls-trust-anchor-ids-08
// section 7.5) of a leaf: the elided path [leaf] for the issuer's ID first, then
// the full path [leaf, issuer] for the root's ID.
func Credentials(leaf []byte, issuer Authority, root tai.ID) []byte {
	return append(tai.PEMWithProperties(tai.Properties(issuer.ID), [][]byte{leaf}),
		tai.PEMWithProperties(tai.Properties(root), [][]byte{leaf, issuer.Cert})...)
}
