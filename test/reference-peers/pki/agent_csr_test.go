// SPDX-License-Identifier: Apache-2.0

package pki

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/isochore/valence/internal/composite"
	"github.com/isochore/valence/internal/tai"
)

// The CSRs of the credential agent (Rust, aws-lc-rs) verify in this CA (Go, crypto/mldsa).
// VALENCE_AGENT_CSR names the composite-csr example of crates/credential-agent;
// make test-reference-peers sets it.
func TestAgentCompositeCSR(t *testing.T) {
	bin := os.Getenv("VALENCE_AGENT_CSR")
	if bin == "" {
		t.Skip("VALENCE_AGENT_CSR is not set")
	}
	h, err := NewHierarchy("id-MLDSA65-ECDSA-P256-SHA512", tai.MustParse("32473.14"), time.Hour, time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{
		"id-MLDSA44-Ed25519-SHA512", "id-MLDSA44-ECDSA-P256-SHA256", "id-MLDSA65-ECDSA-P256-SHA512",
		"id-MLDSA65-ECDSA-P384-SHA512", "id-MLDSA65-Ed25519-SHA512", "id-MLDSA87-ECDSA-P384-SHA512",
		"id-MLDSA87-ECDSA-P521-SHA512",
	} {
		out, err := exec.Command(bin, name).Output()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		b, _ := pem.Decode(out)
		if b == nil || b.Type != "CERTIFICATE REQUEST" {
			t.Fatalf("%s: no CSR in %q", name, out)
		}
		leafDER, issuer, err := h.Issue(b.Bytes, nil, time.Hour, now)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		csr, _ := x509.ParseCertificateRequest(b.Bytes)
		leaf := parse(t, leafDER)
		pk, err := composite.ParsePKIX(leaf.RawSubjectPublicKeyInfo)
		if err != nil || pk.Alg.Name != name || !bytes.Equal(leaf.RawSubjectPublicKeyInfo, csr.RawSubjectPublicKeyInfo) {
			t.Errorf("%s: leaf key %v", name, err)
		}
		if err := composite.VerifyCertificateSignature(leaf, parse(t, issuer.Cert)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if leaf.URIs[0].String() != "spiffe://cluster.local/ns/shop/sa/web" || leaf.DNSNames[0] != "web.shop.svc" {
			t.Errorf("%s: identities %v %v", name, leaf.URIs, leaf.DNSNames)
		}
		// A changed request info breaks the proof of possession.
		bad := bytes.Clone(b.Bytes)
		bad[bytes.Index(bad, []byte("web.shop.svc"))] ^= 1
		if _, _, err := h.Issue(bad, nil, time.Hour, now); err == nil {
			t.Errorf("%s: a changed CSR was issued", name)
		}
	}
}
