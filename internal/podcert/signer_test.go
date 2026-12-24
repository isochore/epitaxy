// SPDX-License-Identifier: Apache-2.0

package podcert

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"testing"

	v1alpha1 "github.com/isochore/valence/api/v1alpha1"
	"github.com/isochore/valence/internal/featuregate"
)

// TestSlot covers the key type rules, also the ML-DSA ones that Kubernetes
// 1.37 cannot carry through the API (gate PodCertificateMLDSA, Kubernetes 1.38).
func TestSlot(t *testing.T) {
	key := func(f func() (crypto.Signer, error)) crypto.PublicKey {
		k, err := f()
		if err != nil {
			t.Fatal(err)
		}
		return k.Public()
	}
	p256 := key(func() (crypto.Signer, error) { return ecdsa.GenerateKey(elliptic.P256(), rand.Reader) })
	p384 := key(func() (crypto.Signer, error) { return ecdsa.GenerateKey(elliptic.P384(), rand.Reader) })
	ml65 := key(func() (crypto.Signer, error) { return mldsa.GenerateKey(mldsa.MLDSA65()) })
	ml44 := key(func() (crypto.Signer, error) { return mldsa.GenerateKey(mldsa.MLDSA44()) })
	ed, _, _ := ed25519.GenerateKey(rand.Reader)
	policy := func(strategy string) *v1alpha1.CryptoMigrationPolicy {
		return &v1alpha1.CryptoMigrationPolicy{Spec: v1alpha1.CryptoMigrationPolicySpec{TargetProfile: v1alpha1.TargetCryptoProfileSpec{
			CertificateStrategy: strategy, TargetSignatureAlgorithm: "ML-DSA-65",
		}}}
	}
	for _, tc := range []struct {
		name     string
		key      crypto.PublicKey
		gate     bool
		strategy string
		slot     string
		ok       bool
	}{
		{"ECDSA P-256", p256, false, "PureMLDSA", "classical", true},
		{"ECDSA P-384", p384, true, "PureMLDSA", "classical", false},
		{"Ed25519", ed, true, "PureMLDSA", "", false},
		{"ML-DSA-65 with the gate", ml65, true, "PureMLDSA", "pqc", true},
		{"ML-DSA-65 without the gate", ml65, false, "PureMLDSA", "pqc", false},
		{"ML-DSA-44 for an ML-DSA-65 policy", ml44, true, "PureMLDSA", "pqc", false},
		{"ML-DSA-65 for a classical strategy", ml65, true, "ClassicalCertWithHybridKEM", "pqc", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &Signer{Gates: featuregate.Gates{featuregate.PodCertificateMLDSA: tc.gate}}
			slot, ok := s.slot(policy(tc.strategy), tc.key)
			if ok != tc.ok || (ok && slot != tc.slot) {
				t.Fatalf("slot = %q, %v; want %q, %v", slot, ok, tc.slot, tc.ok)
			}
		})
	}
}
