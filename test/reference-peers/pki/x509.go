// SPDX-License-Identifier: Apache-2.0

// Package pki builds the X.509 certificates of the Valence reference CA. It writes
// the TBSCertificate itself, because crypto/x509 cannot sign with or certify a
// Composite ML-DSA key and cannot express an MTC proof. It is test infrastructure.
package pki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"slices"
	"strings"
	"time"

	"github.com/isochore/valence/internal/composite"
)

var (
	oidECDSAWithSHA256 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
	oidMLDSA           = map[string]asn1.ObjectIdentifier{
		"ML-DSA-44": {2, 16, 840, 1, 101, 3, 4, 3, 17},
		"ML-DSA-65": {2, 16, 840, 1, 101, 3, 4, 3, 18},
		"ML-DSA-87": {2, 16, 840, 1, 101, 3, 4, 3, 19},
	}
	oidKeyUsage         = asn1.ObjectIdentifier{2, 5, 29, 15}
	oidSubjectAltName   = asn1.ObjectIdentifier{2, 5, 29, 17}
	oidBasicConstraints = asn1.ObjectIdentifier{2, 5, 29, 19}
	oidExtKeyUsage      = asn1.ObjectIdentifier{2, 5, 29, 37}
	oidSubjectKeyID     = asn1.ObjectIdentifier{2, 5, 29, 14}
	oidAuthorityKeyID   = asn1.ObjectIdentifier{2, 5, 29, 35}
	// OIDUnsigned is id-alg-unsigned (RFC 9925).
	OIDUnsigned = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 36}
)

// GenerateKey generates a key for "ECDSA-P256", an ML-DSA name of RFC 9881 or an
// RFC 10073 algorithm name.
func GenerateKey(alg string) (crypto.Signer, error) {
	switch {
	case alg == "ECDSA-P256":
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case oidMLDSA[alg] != nil:
		return mldsa.GenerateKey(map[string]mldsa.Parameters{"ML-DSA-44": mldsa.MLDSA44(), "ML-DSA-65": mldsa.MLDSA65(), "ML-DSA-87": mldsa.MLDSA87()}[alg])
	case strings.HasPrefix(alg, "id-MLDSA"):
		a, err := composite.ByName(alg)
		if err != nil {
			return nil, err
		}
		return composite.GenerateKey(a)
	}
	return nil, fmt.Errorf("pki: unsupported key algorithm %q", alg)
}

// SignatureAlgorithm returns the AlgorithmIdentifier of signatures by key.
func SignatureAlgorithm(key crypto.Signer) (pkix.AlgorithmIdentifier, error) {
	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		if k.Curve == elliptic.P256() {
			return pkix.AlgorithmIdentifier{Algorithm: oidECDSAWithSHA256}, nil
		}
	case *mldsa.PrivateKey:
		return pkix.AlgorithmIdentifier{Algorithm: oidMLDSA[k.PublicKey().Parameters().String()]}, nil
	case *composite.PrivateKey:
		return pkix.AlgorithmIdentifier{Algorithm: k.Alg.OID}, nil
	}
	return pkix.AlgorithmIdentifier{}, fmt.Errorf("pki: no signature algorithm for %T", key)
}

// Sign signs a TBS structure with an empty context.
func Sign(key crypto.Signer, tbs []byte) ([]byte, error) {
	if _, ok := key.(*ecdsa.PrivateKey); ok {
		d := sha256.Sum256(tbs)
		return key.Sign(rand.Reader, d[:], crypto.SHA256)
	}
	return key.Sign(rand.Reader, tbs, crypto.Hash(0))
}

// MarshalPublicKey returns the SubjectPublicKeyInfo of pub.
func MarshalPublicKey(pub crypto.PublicKey) ([]byte, error) {
	if p, ok := pub.(*composite.PublicKey); ok {
		return composite.MarshalPKIX(p)
	}
	return x509.MarshalPKIXPublicKey(pub)
}

// MarshalPrivateKey returns the PKCS #8 OneAsymmetricKey of key.
func MarshalPrivateKey(key crypto.Signer) ([]byte, error) {
	if k, ok := key.(*composite.PrivateKey); ok {
		return composite.MarshalPKCS8(k)
	}
	return x509.MarshalPKCS8PrivateKey(key)
}

// ParsePrivateKey parses a PKCS #8 key that MarshalPrivateKey wrote.
func ParsePrivateKey(der []byte) (crypto.Signer, error) {
	if k, err := composite.ParsePKCS8(der); err == nil {
		return k, nil
	}
	k, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, err
	}
	s, ok := k.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("pki: %T is not a signer", k)
	}
	return s, nil
}

// Template is the content of a TBSCertificate without the signature algorithm.
// Issuer and Subject are DER Names. SPKI is a DER SubjectPublicKeyInfo.
type Template struct {
	Serial              *big.Int
	Issuer, Subject     []byte
	NotBefore, NotAfter time.Time
	SPKI                []byte
	Extensions          []pkix.Extension
}

type validity struct{ NotBefore, NotAfter time.Time }

type tbsCertificate struct {
	Version    int `asn1:"explicit,tag:0"`
	Serial     *big.Int
	Signature  pkix.AlgorithmIdentifier
	Issuer     asn1.RawValue
	Validity   validity
	Subject    asn1.RawValue
	SPKI       asn1.RawValue
	Extensions []pkix.Extension `asn1:"optional,explicit,tag:3"`
}

// TBS returns the DER TBSCertificate (version 3).
func (t *Template) TBS(sigAlg pkix.AlgorithmIdentifier) ([]byte, error) {
	return asn1.Marshal(tbsCertificate{
		Version:    2,
		Serial:     t.Serial,
		Signature:  sigAlg,
		Issuer:     asn1.RawValue{FullBytes: t.Issuer},
		Validity:   validity{t.NotBefore.UTC().Truncate(time.Second), t.NotAfter.UTC().Truncate(time.Second)},
		Subject:    asn1.RawValue{FullBytes: t.Subject},
		SPKI:       asn1.RawValue{FullBytes: t.SPKI},
		Extensions: t.Extensions,
	})
}

// Assemble returns the DER Certificate.
func Assemble(tbs []byte, sigAlg pkix.AlgorithmIdentifier, sig []byte) ([]byte, error) {
	return asn1.Marshal(struct {
		TBS       asn1.RawValue
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}{asn1.RawValue{FullBytes: tbs}, sigAlg, asn1.BitString{Bytes: sig, BitLength: 8 * len(sig)}})
}

// CreateCertificate signs t with key.
func CreateCertificate(t *Template, key crypto.Signer) ([]byte, error) {
	sigAlg, err := SignatureAlgorithm(key)
	if err != nil {
		return nil, err
	}
	tbs, err := t.TBS(sigAlg)
	if err != nil {
		return nil, err
	}
	sig, err := Sign(key, tbs)
	if err != nil {
		return nil, err
	}
	return Assemble(tbs, sigAlg, sig)
}

// CreateUnsigned returns an RFC 9925 unsigned certificate.
func CreateUnsigned(t *Template) ([]byte, error) {
	alg := pkix.AlgorithmIdentifier{Algorithm: OIDUnsigned}
	tbs, err := t.TBS(alg)
	if err != nil {
		return nil, err
	}
	return Assemble(tbs, alg, nil)
}

func mustMarshal(v any) []byte {
	b, err := asn1.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

// KeyUsage returns a critical keyUsage extension. Named bit n of RFC 5280 is
// x509.KeyUsage 1 << n and the most significant bit of the first DER octet.
func KeyUsage(ku x509.KeyUsage) pkix.Extension {
	var b [2]byte
	n := 0
	for i := range 9 {
		if ku&(1<<i) != 0 {
			b[i/8] |= 0x80 >> (i % 8)
			n = i + 1
		}
	}
	return pkix.Extension{Id: oidKeyUsage, Critical: true, Value: mustMarshal(asn1.BitString{Bytes: b[:(n+7)/8], BitLength: n})}
}

// BasicConstraints returns a critical basicConstraints extension.
func BasicConstraints(ca bool) pkix.Extension {
	v := mustMarshal(struct {
		CA bool `asn1:"optional"`
	}{ca})
	return pkix.Extension{Id: oidBasicConstraints, Critical: true, Value: v}
}

// ExtKeyUsage returns an extKeyUsage extension.
func ExtKeyUsage(oids ...asn1.ObjectIdentifier) pkix.Extension {
	return pkix.Extension{Id: oidExtKeyUsage, Value: mustMarshal(oids)}
}

// KeyID is the 160-bit truncated SHA-256 of the subjectPublicKey (RFC 7093 method 1).
func KeyID(spki []byte) []byte {
	var s struct {
		Algorithm asn1.RawValue
		PublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(spki, &s); err != nil {
		panic(err)
	}
	h := sha256.Sum256(s.PublicKey.Bytes)
	return h[:20]
}

func SubjectKeyID(id []byte) pkix.Extension {
	return pkix.Extension{Id: oidSubjectKeyID, Value: mustMarshal(id)}
}

func AuthorityKeyID(id []byte) pkix.Extension {
	return pkix.Extension{Id: oidAuthorityKeyID, Value: mustMarshal(struct {
		ID []byte `asn1:"optional,tag:0"`
	}{id})}
}

// Usages are the cert-manager key usage names (cert-manager.io/v1 KeyUsage).
var (
	keyUsages = map[string]x509.KeyUsage{
		"signing": x509.KeyUsageDigitalSignature, "digital signature": x509.KeyUsageDigitalSignature,
		"content commitment": x509.KeyUsageContentCommitment, "key encipherment": x509.KeyUsageKeyEncipherment,
		"key agreement": x509.KeyUsageKeyAgreement, "data encipherment": x509.KeyUsageDataEncipherment,
		"cert sign": x509.KeyUsageCertSign, "crl sign": x509.KeyUsageCRLSign,
		"encipher only": x509.KeyUsageEncipherOnly, "decipher only": x509.KeyUsageDecipherOnly,
	}
	extKeyUsages = map[string]asn1.ObjectIdentifier{
		"server auth": {1, 3, 6, 1, 5, 5, 7, 3, 1}, "client auth": {1, 3, 6, 1, 5, 5, 7, 3, 2},
		"code signing": {1, 3, 6, 1, 5, 5, 7, 3, 3}, "email protection": {1, 3, 6, 1, 5, 5, 7, 3, 4},
		"timestamping": {1, 3, 6, 1, 5, 5, 7, 3, 8}, "ocsp signing": {1, 3, 6, 1, 5, 5, 7, 3, 9},
	}
)

// Usages maps cert-manager usages to key usages and extended key usages. Without
// usages, a leaf gets digitalSignature, serverAuth and clientAuth.
func Usages(usages []string) (x509.KeyUsage, []asn1.ObjectIdentifier, error) {
	if len(usages) == 0 {
		usages = []string{"digital signature", "server auth", "client auth"}
	}
	var ku x509.KeyUsage
	var eku []asn1.ObjectIdentifier
	for _, u := range usages {
		if k, ok := keyUsages[u]; ok {
			ku |= k
		} else if e, ok := extKeyUsages[u]; ok {
			eku = append(eku, e)
		} else {
			return 0, nil, fmt.Errorf("pki: unsupported usage %q", u)
		}
	}
	return ku, eku, nil
}

// ParseRequest parses a PKCS #10 request and checks its proof of possession,
// also for a Composite ML-DSA key.
func ParseRequest(der []byte) (*x509.CertificateRequest, error) {
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return nil, fmt.Errorf("pki: parse CSR: %w", err)
	}
	if csr.PublicKeyAlgorithm == x509.UnknownPublicKeyAlgorithm {
		pk, err := composite.ParsePKIX(csr.RawSubjectPublicKeyInfo)
		if err != nil {
			return nil, fmt.Errorf("pki: CSR key: %w", err)
		}
		if err := composite.VerifySigned(pk, csr.Raw); err != nil {
			return nil, fmt.Errorf("pki: CSR proof of possession: %w", err)
		}
		return csr, nil
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("pki: CSR proof of possession: %w", err)
	}
	return csr, nil
}

// SignatureOnlyKey reports whether spki is an ML-DSA or Composite ML-DSA key, for
// which RFC 9881 section 5 and RFC 10073 section 5.2 restrict the key usage.
func SignatureOnlyKey(spki []byte) bool {
	var s struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(spki, &s); err != nil {
		return false
	}
	return composite.IsComposite(s.Algorithm.Algorithm) || slices.ContainsFunc(slices.Collect(maps.Values(oidMLDSA)), s.Algorithm.Algorithm.Equal)
}

// LeafExtensions returns the extensions of a leaf for csr: its subjectAltName,
// copied, and the key usage and extended key usage of the cert-manager usages. For an
// ML-DSA or Composite ML-DSA key the key usage must follow RFC 9881 section 5 and
// RFC 10073 section 5.2, which state the same rule.
func LeafExtensions(csr *x509.CertificateRequest, usages []string) ([]pkix.Extension, error) {
	i := slices.IndexFunc(csr.Extensions, func(e pkix.Extension) bool { return e.Id.Equal(oidSubjectAltName) })
	if i < 0 {
		return nil, errors.New("pki: the CSR has no subjectAltName")
	}
	exts := []pkix.Extension{csr.Extensions[i]}
	ku, eku, err := Usages(usages)
	if err != nil {
		return nil, err
	}
	if ku != 0 {
		exts = append(exts, KeyUsage(ku))
	}
	if len(eku) > 0 {
		exts = append(exts, ExtKeyUsage(eku...))
	}
	if SignatureOnlyKey(csr.RawSubjectPublicKeyInfo) {
		if err := composite.CheckKeyUsage(&x509.Certificate{KeyUsage: ku, Extensions: exts}); err != nil {
			return nil, fmt.Errorf("pki: %w", err)
		}
	}
	return exts, nil
}

// SerialNumber returns a random positive 127-bit serial number.
func SerialNumber() *big.Int {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		panic(err)
	}
	return n.Add(n, big.NewInt(1))
}

var oidExtensionRequest = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 14}

// SubjectAltName returns a critical subjectAltName extension with URI and DNS names.
func SubjectAltName(uris, dns []string) pkix.Extension {
	var names []asn1.RawValue
	for _, u := range uris {
		names = append(names, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 6, Bytes: []byte(u)})
	}
	for _, d := range dns {
		names = append(names, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 2, Bytes: []byte(d)})
	}
	return pkix.Extension{Id: oidSubjectAltName, Critical: true, Value: mustMarshal(names)}
}

// CreateRequest returns a PKCS #10 request with an empty subject and the
// extensions, signed by key. It works for every key that GenerateKey makes.
func CreateRequest(key crypto.Signer, extensions ...pkix.Extension) ([]byte, error) {
	spki, err := MarshalPublicKey(key.Public())
	if err != nil {
		return nil, err
	}
	type attribute struct {
		Type   asn1.ObjectIdentifier
		Values [][]pkix.Extension `asn1:"set"`
	}
	cri, err := asn1.Marshal(struct {
		Version    int
		Subject    asn1.RawValue
		SPKI       asn1.RawValue
		Attributes []attribute `asn1:"tag:0"`
	}{
		0,
		asn1.RawValue{FullBytes: mustMarshal(pkix.RDNSequence{})},
		asn1.RawValue{FullBytes: spki},
		[]attribute{{oidExtensionRequest, [][]pkix.Extension{extensions}}},
	})
	if err != nil {
		return nil, err
	}
	sigAlg, err := SignatureAlgorithm(key)
	if err != nil {
		return nil, err
	}
	sig, err := Sign(key, cri)
	if err != nil {
		return nil, err
	}
	return Assemble(cri, sigAlg, sig)
}
