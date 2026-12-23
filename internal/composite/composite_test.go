// SPDX-License-Identifier: Apache-2.0

package composite

import (
	"bytes"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

type vectors struct {
	M     []byte `json:"m"`
	Ctx   []byte `json:"ctx"`
	Tests []struct {
		TcID         string `json:"tcId"`
		PK           []byte `json:"pk"`
		X5C          []byte `json:"x5c"`
		SK           []byte `json:"sk"`
		SKPKCS8      []byte `json:"sk_pkcs8"`
		S            []byte `json:"s"`
		SWithContext []byte `json:"sWithContext"`
	} `json:"tests"`
}

// loadVectors reads the RFC 10073 Appendix E test vectors.
func loadVectors(t *testing.T) vectors {
	t.Helper()
	b, err := os.ReadFile("testdata/rfc10073-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestAppendixEVectors(t *testing.T) {
	v := loadVectors(t)
	unsupported := map[string]bool{
		"id-MLDSA65-ECDSA-brainpoolP256r1-SHA512": true,
		"id-MLDSA87-ECDSA-brainpoolP384r1-SHA512": true,
		"id-MLDSA87-Ed448-SHAKE256":               true,
	}
	composites := 0
	for _, tc := range v.Tests {
		t.Run(tc.TcID, func(t *testing.T) {
			if params, ok := map[string]mldsa.Parameters{"id-ML-DSA-44": mldsa.MLDSA44(), "id-ML-DSA-65": mldsa.MLDSA65(), "id-ML-DSA-87": mldsa.MLDSA87()}[tc.TcID]; ok {
				pk, err := mldsa.NewPublicKey(params, tc.PK)
				if err != nil {
					t.Fatal(err)
				}
				if err := mldsa.Verify(pk, v.M, tc.S, nil); err != nil {
					t.Fatal(err)
				}
				return
			}
			alg, err := ByName(tc.TcID)
			if unsupported[tc.TcID] {
				if err == nil {
					t.Fatal("Go cannot compose this algorithm, but ByName accepted it")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			composites++
			pk, err := ParsePublicKey(alg, tc.PK)
			if err != nil {
				t.Fatal(err)
			}
			if got, _ := pk.Bytes(); !bytes.Equal(got, tc.PK) {
				t.Error("SerializePublicKey does not reproduce pk")
			}
			if err := Verify(pk, v.M, tc.S, nil); err != nil {
				t.Errorf("s: %v", err)
			}
			if err := Verify(pk, v.M, tc.SWithContext, v.Ctx); err != nil {
				t.Errorf("sWithContext: %v", err)
			}
			if Verify(pk, v.M, tc.SWithContext, nil) == nil || Verify(pk, append([]byte("x"), v.M...), tc.S, nil) == nil {
				t.Error("a signature verified for the wrong context or message")
			}

			cert, err := x509.ParseCertificate(tc.X5C)
			if err != nil {
				t.Fatal(err)
			}
			certPK, err := ParsePKIX(cert.RawSubjectPublicKeyInfo)
			if err != nil {
				t.Fatal(err)
			}
			if spki, _ := MarshalPKIX(certPK); !bytes.Equal(spki, cert.RawSubjectPublicKeyInfo) {
				t.Error("MarshalPKIX does not reproduce the SubjectPublicKeyInfo of x5c")
			}
			if err := VerifyCertificateSignature(cert, cert); err != nil {
				t.Errorf("x5c self-signature: %v", err)
			}
			if err := CheckKeyUsage(cert); err != nil {
				t.Error(err)
			}

			sk, err := ParsePrivateKey(alg, tc.SK)
			if err != nil {
				t.Fatal(err)
			}
			if got, _ := sk.Bytes(); !bytes.Equal(got, tc.SK) {
				t.Error("SerializePrivateKey does not reproduce sk")
			}
			if got, _ := sk.PublicKey().Bytes(); !bytes.Equal(got, tc.PK) {
				t.Error("sk does not derive pk")
			}
			p8, err := ParsePKCS8(tc.SKPKCS8)
			if err != nil {
				t.Fatal(err)
			}
			if got, _ := p8.Bytes(); !bytes.Equal(got, tc.SK) {
				t.Error("sk_pkcs8 does not hold sk")
			}
			if der, _ := MarshalPKCS8(sk); !bytes.Equal(der, tc.SKPKCS8) {
				t.Error("MarshalPKCS8 does not reproduce sk_pkcs8")
			}
			sig, err := sk.Sign(nil, v.M, &Options{Context: v.Ctx})
			if err != nil {
				t.Fatal(err)
			}
			if err := Verify(pk, v.M, sig, v.Ctx); err != nil {
				t.Errorf("new signature: %v", err)
			}
		})
	}
	if composites != 15 {
		t.Errorf("tested %d composite algorithms, want 15", composites)
	}
}

// Appendix D of RFC 10073.
func TestMessageRepresentative(t *testing.T) {
	alg, err := ByName("id-MLDSA65-ECDSA-P256-SHA512")
	if err != nil {
		t.Fatal(err)
	}
	m, _ := hex.DecodeString("00010203040506070809")
	ctx, _ := hex.DecodeString("0813061205162623")
	for _, tc := range []struct {
		ctx  []byte
		want string
	}{
		{nil, "436f6d706f73697465416c676f726974686d5369676e61747572657332303235434f4d505349472d4d4c44534136352d45434453412d503235362d534841353132000f89ee1fcb7b0a4f7809d1267a029719004c5a5e5ec323a7c3523a20974f9a3f202f56fadba4cd9e8d654ab9f2e96dc5c795ea176fa20ede8d854c342f903533"},
		{ctx, "436f6d706f73697465416c676f726974686d5369676e61747572657332303235434f4d505349472d4d4c44534136352d45434453412d503235362d5348413531320808130612051626230f89ee1fcb7b0a4f7809d1267a029719004c5a5e5ec323a7c3523a20974f9a3f202f56fadba4cd9e8d654ab9f2e96dc5c795ea176fa20ede8d854c342f903533"},
	} {
		got, err := alg.MessageRepresentative(m, tc.ctx)
		if err != nil || hex.EncodeToString(got) != tc.want {
			t.Errorf("M' with ctx %x = %x, %v", tc.ctx, got, err)
		}
	}
	if _, err := alg.MessageRepresentative(m, make([]byte, 256)); err == nil {
		t.Error("a 256-byte context was accepted")
	}
}

func TestGeneratedKeysRoundTrip(t *testing.T) {
	for _, name := range []string{"id-MLDSA44-Ed25519-SHA512", "id-MLDSA65-ECDSA-P384-SHA512", "id-MLDSA87-ECDSA-P521-SHA512", "id-MLDSA44-RSA2048-PSS-SHA256"} {
		alg, err := ByName(name)
		if err != nil {
			t.Fatal(err)
		}
		k, err := GenerateKey(alg)
		if err != nil {
			t.Fatal(err)
		}
		der, err := MarshalPKCS8(k)
		if err != nil {
			t.Fatal(err)
		}
		k2, err := ParsePKCS8(der)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := k2.Sign(nil, []byte("tbs"), nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := Verify(k.PublicKey(), []byte("tbs"), sig, nil); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		// A signature whose ML-DSA half comes from another key must fail.
		other, _ := GenerateKey(alg)
		sig2, _ := other.Sign(nil, []byte("tbs"), nil)
		n := alg.MLDSA.SignatureSize()
		if Verify(k.PublicKey(), []byte("tbs"), append(sig2[:n:n], sig[n:]...), nil) == nil {
			t.Errorf("%s: a mixed signature verified", name)
		}
	}
	if _, err := ByName("ML-DSA-65"); err == nil || !strings.Contains(err.Error(), "not an RFC 10073") {
		t.Errorf("ByName(ML-DSA-65) = %v", err)
	}
}
