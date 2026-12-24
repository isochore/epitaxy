// SPDX-License-Identifier: Apache-2.0

package pki

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"strings"
	"testing"
	"time"

	"github.com/isochore/valence/internal/composite"
	"github.com/isochore/valence/internal/tai"
)

var now = time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)

func request(t *testing.T, alg string) []byte {
	t.Helper()
	key, err := GenerateKey(alg)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := CreateRequest(key, SubjectAltName([]string{"spiffe://cluster.local/ns/shop/sa/web"}, []string{"web.shop.svc"}))
	if err != nil {
		t.Fatal(err)
	}
	return csr
}

func parse(t *testing.T, der []byte) *x509.Certificate {
	t.Helper()
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// An ML-DSA hierarchy verifies with crypto/x509, through the root and with the
// intermediate as a trust anchor (intermediate elision).
func TestMLDSAHierarchy(t *testing.T) {
	arc := tai.MustParse("32473.10")
	h, err := NewHierarchy("ML-DSA-65", arc, 365*24*time.Hour, 7*24*time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, alg := range []string{"ML-DSA-44", "ECDSA-P256"} {
		leafDER, issuer, err := h.Issue(request(t, alg), nil, 24*time.Hour, now)
		if err != nil {
			t.Fatal(err)
		}
		leaf := parse(t, leafDER)
		if leaf.URIs[0].String() != "spiffe://cluster.local/ns/shop/sa/web" || leaf.DNSNames[0] != "web.shop.svc" || len(leaf.Subject.Names) != 0 {
			t.Errorf("leaf identities %v %v %v", leaf.URIs, leaf.DNSNames, leaf.Subject)
		}
		if leaf.KeyUsage != x509.KeyUsageDigitalSignature || len(leaf.ExtKeyUsage) != 2 {
			t.Errorf("leaf usages %v %v", leaf.KeyUsage, leaf.ExtKeyUsage)
		}
		opts := func(roots ...[]byte) x509.VerifyOptions {
			o := x509.VerifyOptions{Roots: x509.NewCertPool(), Intermediates: x509.NewCertPool(), CurrentTime: now.Add(time.Hour), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
			for _, r := range roots {
				o.Roots.AddCert(parse(t, r))
			}
			return o
		}
		full := opts(h.Root().Cert)
		full.Intermediates.AddCert(parse(t, issuer.Cert))
		if _, err := leaf.Verify(full); err != nil {
			t.Errorf("%s: full path: %v", alg, err)
		}
		if _, err := leaf.Verify(opts(issuer.Cert)); err != nil {
			t.Errorf("%s: elided path: %v", alg, err)
		}
		if _, err := leaf.Verify(opts(h.Root().Cert)); err == nil {
			t.Errorf("%s: the leaf verified without its intermediate", alg)
		}
	}
	for i, der := range h.TrustAnchors(now) {
		id, ok := tai.FromCertificate(parse(t, der))
		want := []string{"32473.10.1", "32473.10.2.1"}[i]
		if !ok || id.String() != want {
			t.Errorf("trust anchor %d has ID %v, want %s", i, id, want)
		}
	}
	old := h.Current()
	if err := h.RotateIntermediate(now.Add(24 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	if got := len(h.TrustAnchors(now)); got != 3 || h.Current().ID.String() != "32473.10.2.2" {
		t.Errorf("after rotation: %d anchors, current %s", got, h.Current().ID)
	}
	if got := len(h.TrustAnchors(old.NotAfter)); got != 2 {
		t.Errorf("at the old expiry: %d anchors, want 2", got)
	}
}

// A composite hierarchy issues composite leaves whose signatures verify, and the
// credential list carries the two paths and their trust anchor IDs.
func TestCompositeHierarchy(t *testing.T) {
	h, err := NewHierarchy("id-MLDSA65-ECDSA-P256-SHA512", tai.MustParse("32473.11"), 365*24*time.Hour, 7*24*time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	leafDER, issuer, err := h.Issue(request(t, "id-MLDSA44-Ed25519-SHA512"), []string{"digital signature", "server auth"}, time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	leaf, inter, root := parse(t, leafDER), parse(t, issuer.Cert), parse(t, h.Root().Cert)
	for _, pair := range [][2]*x509.Certificate{{leaf, inter}, {inter, root}, {root, root}} {
		if err := composite.VerifyCertificateSignature(pair[0], pair[1]); err != nil {
			t.Errorf("%x: %v", pair[0].RawSubject, err)
		}
	}
	if composite.VerifyCertificateSignature(leaf, root) == nil {
		t.Error("the root verified a leaf that the intermediate signed")
	}
	for _, c := range []*x509.Certificate{leaf, inter, root} {
		if err := composite.CheckKeyUsage(c); err != nil {
			t.Error(err)
		}
	}
	var blocks []*pem.Block
	for rest := Credentials(leafDER, issuer, h.Root().ID); ; {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			break
		}
		blocks = append(blocks, b)
	}
	types := ""
	for _, b := range blocks {
		types += b.Type + ";"
	}
	if types != "CERTIFICATE PROPERTIES;CERTIFICATE;CERTIFICATE PROPERTIES;CERTIFICATE;CERTIFICATE;" ||
		!bytes.Equal(blocks[0].Bytes, tai.Properties(issuer.ID)) || !bytes.Equal(blocks[2].Bytes, tai.Properties(h.Root().ID)) || !bytes.Equal(blocks[4].Bytes, issuer.Cert) {
		t.Errorf("credential list %s", types)
	}
}

// RFC 10073 section 5.2 and RFC 9881 section 5: the CA refuses each of the five
// forbidden bits and a key usage without a required bit, for composite and ML-DSA keys.
func TestSignatureKeyUsageRules(t *testing.T) {
	h, err := NewHierarchy("ML-DSA-44", tai.MustParse("32473.12"), time.Hour, time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, alg := range []string{"id-MLDSA65-ECDSA-P256-SHA512", "ML-DSA-65"} {
		csr := request(t, alg)
		for _, bad := range []string{"key encipherment", "data encipherment", "key agreement", "encipher only", "decipher only"} {
			if _, _, err := h.Issue(csr, []string{"digital signature", bad}, time.Hour, now); err == nil || !strings.Contains(err.Error(), "encipherment or key agreement") {
				t.Errorf("%s with %q: %v", alg, bad, err)
			}
		}
		if _, _, err := h.Issue(csr, []string{"key agreement"}, time.Hour, now); err == nil {
			t.Errorf("%s: a key usage without a required bit was issued", alg)
		}
		for _, ok := range []string{"digital signature", "content commitment", "cert sign", "crl sign"} {
			if _, _, err := h.Issue(csr, []string{ok}, time.Hour, now); err != nil {
				t.Errorf("%s with %q: %v", alg, ok, err)
			}
		}
	}
	if _, _, err := h.Issue(request(t, "ECDSA-P256"), []string{"digital signature", "key encipherment"}, time.Hour, now); err != nil {
		t.Errorf("an ECDSA key is not restricted: %v", err)
	}
}

// The DER positions of KeyUsage: named bit 0 is the most significant bit
// of the first content octet, and decipherOnly is the first bit of octet 2.
func TestKeyUsageDER(t *testing.T) {
	for ku, want := range map[x509.KeyUsage]string{
		x509.KeyUsageDigitalSignature:                "03020780",
		x509.KeyUsageKeyEncipherment:                 "03020520",
		x509.KeyUsageDataEncipherment:                "03020410",
		x509.KeyUsageKeyAgreement:                    "03020308",
		x509.KeyUsageEncipherOnly:                    "03020001",
		x509.KeyUsageDecipherOnly:                    "0303070080",
		x509.KeyUsageCertSign | x509.KeyUsageCRLSign: "03020106",
	} {
		if got := hex.EncodeToString(KeyUsage(ku).Value); got != want {
			t.Errorf("KeyUsage(%#x) = %s, want %s", ku, got, want)
		}
		key, _ := GenerateKey("ECDSA-P256")
		spki, _ := MarshalPublicKey(key.Public())
		name := tai.MustParse("32473.13").Name()
		der, err := CreateCertificate(&Template{Serial: SerialNumber(), Issuer: name, Subject: name, NotBefore: now, NotAfter: now.Add(time.Hour), SPKI: spki, Extensions: []pkix.Extension{KeyUsage(ku)}}, key)
		if err != nil {
			t.Fatal(err)
		}
		if got := parse(t, der).KeyUsage; got != ku {
			t.Errorf("crypto/x509 parses %#x as %#x", ku, got)
		}
	}
}
