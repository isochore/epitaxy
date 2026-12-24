// SPDX-License-Identifier: Apache-2.0

package mtc

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/isochore/valence/internal/tai"
	"github.com/isochore/valence/test/reference-peers/pki"
)

var t0 = time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)

func inputs(t *testing.T, n int) []Input {
	t.Helper()
	var out []Input
	for i := range n {
		key, err := pki.GenerateKey([]string{"ECDSA-P256", "ML-DSA-65"}[i%2])
		if err != nil {
			t.Fatal(err)
		}
		spki, _ := pki.MarshalPublicKey(key.Public())
		out = append(out, Input{
			Subject: emptyName, SPKI: spki, NotBefore: t0, NotAfter: t0.Add(24 * time.Hour),
			Extensions: []pkix.Extension{pki.SubjectAltName(nil, []string{"web.shop.svc"}), pki.KeyUsage(x509.KeyUsageDigitalSignature)},
		})
	}
	return out
}

var emptyName = []byte{0x30, 0}

func bundle(ca *CA, now time.Time, t *testing.T) *RelyingParty {
	t.Helper()
	lm, err := ca.LandmarkCertificates(now)
	if err != nil {
		t.Fatal(err)
	}
	carrier, err := ca.Carrier()
	if err != nil {
		t.Fatal(err)
	}
	rp, err := NewRelyingParty(append([][]byte{carrier}, lm...), now)
	if err != nil {
		t.Fatal(err)
	}
	if len(rp.Rejected) > 0 {
		t.Fatal(rp.Rejected)
	}
	return rp
}

func TestStandaloneAndLandmarkRelative(t *testing.T) {
	ca, err := NewCA(tai.MustParse("32473.20"), 7*24*time.Hour, t0)
	if err != nil {
		t.Fatal(err)
	}
	first, err := ca.Issue(t0, inputs(t, 5)...)
	if err != nil {
		t.Fatal(err)
	}
	second, err := ca.Issue(t0, inputs(t, 3)...)
	if err != nil {
		t.Fatal(err)
	}
	standalone := slices.Concat(first, second)
	now := t0.Add(time.Hour)
	caOnly := bundle(ca, now, t)
	for i, cert := range standalone {
		if lm, err := caOnly.Verify(cert, now); err != nil || lm {
			t.Errorf("standalone %d: landmark=%v, %v", i, lm, err)
		}
		p, _ := ParseProof(certSignature(t, cert))
		if i == 6 && len(p.Inclusion) == 0 {
			t.Error("a batch of three gave an empty inclusion proof")
		}
	}
	if _, _, err := ca.LandmarkRelative(0); !errors.Is(err, ErrNoLandmark) {
		t.Fatalf("landmark-relative before a landmark: %v", err)
	}
	if _, ok, _ := ca.AllocateLandmark(t0); !ok {
		t.Fatal("the first landmark was not allocated")
	}
	if _, ok, _ := ca.AllocateLandmark(t0); ok {
		t.Fatal("a landmark was allocated without new entries")
	}
	rp := bundle(ca, now, t)
	for i := range standalone {
		cert, l, err := ca.LandmarkRelative(uint64(i))
		if err != nil || l != 1 {
			t.Fatalf("landmark-relative %d: landmark %d, %v", i, l, err)
		}
		if p, _ := ParseProof(certSignature(t, cert)); len(p.Signatures) != 0 {
			t.Errorf("landmark-relative %d carries signatures", i)
		}
		if lm, err := rp.Verify(cert, now); err != nil || !lm {
			t.Errorf("landmark-relative %d: landmark=%v, %v", i, lm, err)
		}
		if _, err := caOnly.Verify(cert, now); err == nil {
			t.Errorf("landmark-relative %d verified without landmark subtrees", i)
		}
		// A standalone certificate whose subtree is a landmark subtree verifies through
		// the trusted subtree (section 7.2 step 11).
		if _, err := rp.Verify(standalone[i], now); err != nil {
			t.Errorf("standalone %d with landmarks: %v", i, err)
		}
	}
	if ids := rp.TrustAnchorIDs(); len(ids) != 1 || ids[0].String() != "32473.20.2.1.1" {
		t.Errorf("TrustAnchorIDs = %v", ids)
	}
	if ids := caOnly.TrustAnchorIDs(); len(ids) != 1 || ids[0].String() != "32473.20" {
		t.Errorf("TrustAnchorIDs without landmarks = %v", ids)
	}
	// After expiry, the landmark leaves the bundle and the relying party.
	expired := t0.Add(8 * 24 * time.Hour)
	if lm, _ := ca.LandmarkCertificates(expired); len(lm) != 0 {
		t.Errorf("%d landmark certificates after expiry", len(lm))
	}
}

func certSignature(t *testing.T, der []byte) []byte {
	t.Helper()
	var c struct {
		TBS       asn1.RawValue
		Algorithm asn1.RawValue
		Signature asn1.BitString
	}
	if _, err := asn1.Unmarshal(der, &c); err != nil {
		t.Fatal(err)
	}
	return c.Signature.Bytes
}

// Changed certificates, proofs and landmark certificates must fail.
func TestTampering(t *testing.T) {
	ca, _ := NewCA(tai.MustParse("32473.21"), 7*24*time.Hour, t0)
	certs, err := ca.Issue(t0, inputs(t, 4)...)
	if err != nil {
		t.Fatal(err)
	}
	now := t0.Add(time.Hour)
	caOnly := bundle(ca, now, t)
	if _, _, err := ca.AllocateLandmark(t0); err != nil {
		t.Fatal(err)
	}
	rp := bundle(ca, now, t)
	rel, _, _ := ca.LandmarkRelative(2)
	for name, tc := range map[string]struct {
		der []byte
		rp  *RelyingParty
	}{"standalone": {certs[2], caOnly}, "landmark-relative": {rel, rp}} {
		der, rp := tc.der, tc.rp
		// The last byte of the DNS name in the TBSCertificate.
		i := bytes.Index(der, []byte("web.shop.svc")) + 11
		bad := bytes.Clone(der)
		bad[i] ^= 1
		if _, err := rp.Verify(bad, now); err == nil {
			t.Errorf("%s: a changed TBSCertificate verified", name)
		}
		if _, err := rp.Verify(der, t0.Add(25*time.Hour)); err == nil {
			t.Errorf("%s: an expired certificate verified", name)
		}
		bad = bytes.Clone(der)
		bad[len(bad)-1] ^= 1
		if _, err := rp.Verify(bad, now); err == nil {
			t.Errorf("%s: a changed MTCProof verified", name)
		}
	}
	lm, _ := ca.LandmarkCertificates(now)
	c, _ := x509.ParseCertificate(lm[0])
	ext := extension(c, OIDLandmarkSubtrees).Value
	start := bytes.Index(lm[0], ext)
	// Inside the root hash, and the last byte of the last consistency proof.
	for _, pos := range []int{start + 20, start + len(ext) - 1} {
		bad := bytes.Clone(lm[0])
		bad[pos] ^= 1
		rp2, err := NewRelyingParty([][]byte{ca.Certificate(), bad}, now)
		if err != nil || len(rp2.Rejected) != 1 {
			t.Errorf("a landmark certificate changed at %d: %v, rejected %v", pos-start, err, rp2.Rejected)
		}
	}
}

// The credential list orders the landmark-relative path first, and its trust anchor
// groups match the landmark groups that relying parties send (section 8.2.1).
func TestCredentials(t *testing.T) {
	id := tai.MustParse("32473.22")
	ca, _ := NewCA(id, 7*24*time.Hour, t0)
	certs, _ := ca.Issue(t0, inputs(t, 1)...)
	only, err := ca.Credentials(0, certs[0])
	if err != nil || bytes.Count(only, []byte("BEGIN CERTIFICATE PROPERTIES")) != 1 {
		t.Fatalf("credentials before a landmark: %s, %v", only, err)
	}
	if _, _, err := ca.AllocateLandmark(t0); err != nil {
		t.Fatal(err)
	}
	both, _ := ca.Credentials(0, certs[0])
	var props [][]byte
	for rest := both; ; {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			break
		}
		if b.Type == "CERTIFICATE PROPERTIES" {
			props = append(props, b.Bytes)
		}
	}
	want := [][]byte{
		tai.Properties(id.Child(1, 1, 1), tai.Pattern(id, tai.Exact(2), tai.Exact(1), tai.From(1))),
		tai.Properties(id, tai.Pattern(id, tai.Exact(2), tai.From(0), tai.From(0))),
	}
	if len(props) != 2 || !bytes.Equal(props[0], want[0]) || !bytes.Equal(props[1], want[1]) {
		t.Errorf("properties %x", props)
	}
	relGroup := tai.Pattern(id, tai.Exact(2), tai.Exact(1), tai.From(1))
	for l, ok := range map[uint64]bool{0: false, 1: true, 9: true} {
		if got := tai.PatternContains(relGroup, id.Child(2, 1, l)); got != ok {
			t.Errorf("landmark group %d matches the landmark 1 certificate: %v", l, got)
		}
	}
	if !tai.PatternContains(tai.Pattern(id, tai.Exact(2), tai.From(0), tai.From(0)), id.Child(2, 1, 0)) {
		t.Error("the standalone group does not match a landmark group")
	}
}
