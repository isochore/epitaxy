// SPDX-License-Identifier: Apache-2.0

// Package composite implements Composite ML-DSA (RFC 10073), which Go has no
// package for. It composes crypto/mldsa with crypto/ecdsa, crypto/rsa and
// crypto/ed25519 and adds no new primitive. The operator checks the CSRs and
// signs the PreFlight test CSR with it. The reference CA signs certificates with it.
//
// Go has no Ed448, no SHAKE256 pre-hash with Ed448 and no brainpool curves, so
// id-MLDSA65-ECDSA-brainpoolP256r1-SHA512, id-MLDSA87-ECDSA-brainpoolP384r1-SHA512
// and id-MLDSA87-Ed448-SHAKE256 are not supported.
package composite

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	_ "crypto/sha256"
	_ "crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/isochore/valence/api/registry"
)

// Prefix is the RFC 10073 section 2.2 prefix "CompositeAlgorithmSignatures2025".
var Prefix = []byte("CompositeAlgorithmSignatures2025")

type tradKind int

const (
	tradECDSA tradKind = iota
	tradRSAPSS
	tradRSAPKCS1
	tradEd25519
)

// Algorithm is one Composite ML-DSA algorithm of RFC 10073 section 6.
type Algorithm struct {
	Name    string
	OID     asn1.ObjectIdentifier
	Label   []byte
	MLDSA   mldsa.Parameters
	preHash crypto.Hash
	kind    tradKind
	curve   elliptic.Curve
	rsaBits int
	// tradHash is the hash of the traditional signature over M'. For RSASSA-PSS the
	// salt length equals its size (RFC 10073 section 6.1).
	tradHash crypto.Hash
}

// ByName returns the algorithm with the registry name, for example
// "id-MLDSA65-ECDSA-P256-SHA512".
func ByName(name string) (*Algorithm, error) {
	a, ok := registry.AlgorithmByName(name)
	if !ok || a.Composite == nil {
		return nil, fmt.Errorf("composite: %q is not an RFC 10073 algorithm", name)
	}
	return fromRegistry(a)
}

// ByOID returns the algorithm with the object identifier.
func ByOID(oid asn1.ObjectIdentifier) (*Algorithm, error) {
	a, ok := registry.AlgorithmByOID(oid.String())
	if !ok || a.Composite == nil {
		return nil, fmt.Errorf("composite: %s is not an RFC 10073 OID", oid)
	}
	return fromRegistry(a)
}

// IsComposite reports whether oid is an RFC 10073 algorithm in the registry.
func IsComposite(oid asn1.ObjectIdentifier) bool {
	a, ok := registry.AlgorithmByOID(oid.String())
	return ok && a.Composite != nil
}

func fromRegistry(a registry.Algorithm) (*Algorithm, error) {
	c := a.Composite
	alg := &Algorithm{Name: a.Name, Label: []byte(c.Label)}
	var err error
	if alg.OID, err = parseOID(a.OID); err != nil {
		return nil, err
	}
	switch c.MLDSA {
	case "ml-dsa-44":
		alg.MLDSA = mldsa.MLDSA44()
	case "ml-dsa-65":
		alg.MLDSA = mldsa.MLDSA65()
	case "ml-dsa-87":
		alg.MLDSA = mldsa.MLDSA87()
	default:
		return nil, fmt.Errorf("composite: %s: unknown ML-DSA component %q", a.Name, c.MLDSA)
	}
	switch c.PreHash {
	case "SHA256":
		alg.preHash = crypto.SHA256
	case "SHA512":
		alg.preHash = crypto.SHA512
	default:
		return nil, fmt.Errorf("composite: %s: pre-hash %s is not supported", a.Name, c.PreHash)
	}
	hashes := map[string]crypto.Hash{
		"ecdsa-with-SHA256": crypto.SHA256, "ecdsa-with-SHA384": crypto.SHA384, "ecdsa-with-SHA512": crypto.SHA512,
		"sha256WithRSAEncryption": crypto.SHA256, "sha384WithRSAEncryption": crypto.SHA384,
	}
	switch t := c.Traditional; {
	case t == "ecdsa-p256" || t == "ecdsa-p384" || t == "ecdsa-p521":
		alg.kind, alg.tradHash = tradECDSA, hashes[c.TraditionalSignature]
		alg.curve = map[string]elliptic.Curve{"ecdsa-p256": elliptic.P256(), "ecdsa-p384": elliptic.P384(), "ecdsa-p521": elliptic.P521()}[t]
	case strings.HasPrefix(t, "rsa-"):
		if alg.rsaBits, err = strconv.Atoi(strings.TrimPrefix(t, "rsa-")); err != nil {
			return nil, fmt.Errorf("composite: %s: %w", a.Name, err)
		}
		if c.TraditionalSignature == "id-RSASSA-PSS" {
			alg.kind, alg.tradHash = tradRSAPSS, crypto.SHA256
			if alg.rsaBits == 4096 {
				alg.tradHash = crypto.SHA384
			}
		} else {
			alg.kind, alg.tradHash = tradRSAPKCS1, hashes[c.TraditionalSignature]
		}
	case t == "ed25519":
		alg.kind = tradEd25519
	default:
		return nil, fmt.Errorf("composite: %s: Go has no %s primitive", a.Name, t)
	}
	if alg.kind != tradEd25519 && alg.tradHash == 0 {
		return nil, fmt.Errorf("composite: %s: unknown traditional signature %s", a.Name, c.TraditionalSignature)
	}
	return alg, nil
}

func parseOID(s string) (asn1.ObjectIdentifier, error) {
	var oid asn1.ObjectIdentifier
	for f := range strings.SplitSeq(s, ".") {
		n, err := strconv.Atoi(f)
		if err != nil {
			return nil, fmt.Errorf("composite: OID %q: %w", s, err)
		}
		oid = append(oid, n)
	}
	return oid, nil
}

// MessageRepresentative returns M' = Prefix || Label || len(ctx) || ctx || PH(M)
// (RFC 10073 section 3.2).
func (a *Algorithm) MessageRepresentative(m, ctx []byte) ([]byte, error) {
	if len(ctx) > 255 {
		return nil, errors.New("composite: context longer than 255 bytes")
	}
	h := a.preHash.New()
	h.Write(m)
	out := append(append(bytes.Clone(Prefix), a.Label...), byte(len(ctx)))
	return h.Sum(append(out, ctx...)), nil
}

// PublicKey is a Composite ML-DSA public key.
type PublicKey struct {
	Alg   *Algorithm
	MLDSA *mldsa.PublicKey
	Trad  crypto.PublicKey
}

// PrivateKey is a Composite ML-DSA private key. It implements crypto.Signer.
type PrivateKey struct {
	Alg   *Algorithm
	MLDSA *mldsa.PrivateKey
	Trad  crypto.Signer
}

// GenerateKey generates fresh keys for both components (RFC 10073 section 3.1).
func GenerateKey(a *Algorithm) (*PrivateKey, error) {
	ml, err := mldsa.GenerateKey(a.MLDSA)
	if err != nil {
		return nil, err
	}
	k := &PrivateKey{Alg: a, MLDSA: ml}
	switch a.kind {
	case tradECDSA:
		k.Trad, err = ecdsa.GenerateKey(a.curve, rand.Reader)
	case tradRSAPSS, tradRSAPKCS1:
		k.Trad, err = rsa.GenerateKey(rand.Reader, a.rsaBits)
	case tradEd25519:
		_, k.Trad, err = ed25519.GenerateKey(rand.Reader)
	}
	if err != nil {
		return nil, fmt.Errorf("composite: generate the traditional key: %w", err)
	}
	return k, nil
}

func (k *PrivateKey) Public() crypto.PublicKey { return k.PublicKey() }

func (k *PrivateKey) PublicKey() *PublicKey {
	return &PublicKey{Alg: k.Alg, MLDSA: k.MLDSA.PublicKey(), Trad: k.Trad.Public()}
}

// Options carries the application context of RFC 10073 section 3.2.
type Options struct{ Context []byte }

func (*Options) HashFunc() crypto.Hash { return 0 }

// Sign signs the full message. opts must be nil, crypto.Hash(0) or *Options,
// because Composite ML-DSA does its own pre-hash.
func (k *PrivateKey) Sign(_ io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	var ctx []byte
	if o, ok := opts.(*Options); ok {
		ctx = o.Context
	} else if opts != nil && opts.HashFunc() != 0 {
		return nil, errors.New("composite: the message must not be pre-hashed")
	}
	a := k.Alg
	mp, err := a.MessageRepresentative(msg, ctx)
	if err != nil {
		return nil, err
	}
	mlSig, err := k.MLDSA.Sign(rand.Reader, mp, &mldsa.Options{Context: string(a.Label)})
	if err != nil {
		return nil, fmt.Errorf("composite: ML-DSA: %w", err)
	}
	var tradSig []byte
	switch a.kind {
	case tradEd25519:
		tradSig, err = k.Trad.Sign(rand.Reader, mp, crypto.Hash(0))
	case tradRSAPSS:
		tradSig, err = k.Trad.Sign(rand.Reader, digest(a.tradHash, mp), &rsa.PSSOptions{SaltLength: a.tradHash.Size(), Hash: a.tradHash})
	default:
		tradSig, err = k.Trad.Sign(rand.Reader, digest(a.tradHash, mp), a.tradHash)
	}
	if err != nil {
		return nil, fmt.Errorf("composite: traditional signature: %w", err)
	}
	return append(mlSig, tradSig...), nil
}

func digest(h crypto.Hash, m []byte) []byte {
	d := h.New()
	d.Write(m)
	return d.Sum(nil)
}

// Verify checks a composite signature over msg with the application context ctx
// (RFC 10073 section 3.3). Both components must verify.
func Verify(pk *PublicKey, msg, sig, ctx []byte) error {
	a := pk.Alg
	n := a.MLDSA.SignatureSize()
	if len(sig) <= n {
		return errors.New("composite: signature too short")
	}
	mp, err := a.MessageRepresentative(msg, ctx)
	if err != nil {
		return err
	}
	if err := mldsa.Verify(pk.MLDSA, mp, sig[:n], &mldsa.Options{Context: string(a.Label)}); err != nil {
		return fmt.Errorf("composite: ML-DSA component: %w", err)
	}
	trad := sig[n:]
	ok := false
	switch p := pk.Trad.(type) {
	case *ecdsa.PublicKey:
		ok = ecdsa.VerifyASN1(p, digest(a.tradHash, mp), trad)
	case *rsa.PublicKey:
		if a.kind == tradRSAPSS {
			ok = rsa.VerifyPSS(p, a.tradHash, digest(a.tradHash, mp), trad, &rsa.PSSOptions{SaltLength: a.tradHash.Size(), Hash: a.tradHash}) == nil
		} else {
			ok = rsa.VerifyPKCS1v15(p, a.tradHash, digest(a.tradHash, mp), trad) == nil
		}
	case ed25519.PublicKey:
		ok = ed25519.Verify(p, mp, trad)
	}
	if !ok {
		return errors.New("composite: traditional component does not verify")
	}
	return nil
}

// Bytes is SerializePublicKey (RFC 10073 section 4.1): mldsaPK || tradPK.
func (pk *PublicKey) Bytes() ([]byte, error) {
	var trad []byte
	var err error
	switch p := pk.Trad.(type) {
	case *ecdsa.PublicKey:
		trad, err = p.Bytes()
	case *rsa.PublicKey:
		trad = x509.MarshalPKCS1PublicKey(p)
	case ed25519.PublicKey:
		trad = p
	default:
		err = fmt.Errorf("composite: unsupported traditional key %T", p)
	}
	return append(pk.MLDSA.Bytes(), trad...), err
}

// ParsePublicKey is DeserializePublicKey followed by the component parsers.
func ParsePublicKey(a *Algorithm, b []byte) (*PublicKey, error) {
	n := a.MLDSA.PublicKeySize()
	if len(b) <= n {
		return nil, errors.New("composite: public key too short")
	}
	ml, err := mldsa.NewPublicKey(a.MLDSA, b[:n])
	if err != nil {
		return nil, err
	}
	pk := &PublicKey{Alg: a, MLDSA: ml}
	trad := b[n:]
	switch a.kind {
	case tradECDSA:
		pk.Trad, err = ecdsa.ParseUncompressedPublicKey(a.curve, trad)
	case tradRSAPSS, tradRSAPKCS1:
		var p *rsa.PublicKey
		if p, err = x509.ParsePKCS1PublicKey(trad); err == nil && p.N.BitLen() != a.rsaBits {
			err = fmt.Errorf("composite: RSA key has %d bits, want %d", p.N.BitLen(), a.rsaBits)
		}
		pk.Trad = p
	case tradEd25519:
		if len(trad) != ed25519.PublicKeySize {
			err = errors.New("composite: Ed25519 key is not 32 bytes")
		}
		pk.Trad = ed25519.PublicKey(trad)
	}
	if err != nil {
		return nil, fmt.Errorf("composite: traditional public key: %w", err)
	}
	return pk, nil
}

// ecPrivateKey is the RFC 5915 ECPrivateKey without the publicKey field, as RFC 10073
// section 4 requires.
type ecPrivateKey struct {
	Version       int
	PrivateKey    []byte
	NamedCurveOID asn1.ObjectIdentifier `asn1:"explicit,tag:0"`
}

var curveOIDs = map[elliptic.Curve]asn1.ObjectIdentifier{
	elliptic.P256(): {1, 2, 840, 10045, 3, 1, 7},
	elliptic.P384(): {1, 3, 132, 0, 34},
	elliptic.P521(): {1, 3, 132, 0, 35},
}

// Bytes is SerializePrivateKey (RFC 10073 section 4.2): mldsaSeed || tradSK.
func (k *PrivateKey) Bytes() ([]byte, error) {
	var trad []byte
	var err error
	switch p := k.Trad.(type) {
	case *ecdsa.PrivateKey:
		var d []byte
		if d, err = p.Bytes(); err == nil {
			trad, err = asn1.Marshal(ecPrivateKey{Version: 1, PrivateKey: d, NamedCurveOID: curveOIDs[p.Curve]})
		}
	case *rsa.PrivateKey:
		trad = x509.MarshalPKCS1PrivateKey(p)
	case ed25519.PrivateKey:
		trad = p.Seed()
	default:
		err = fmt.Errorf("composite: unsupported traditional key %T", p)
	}
	return append(k.MLDSA.Bytes(), trad...), err
}

// ParsePrivateKey is DeserializePrivateKey followed by the component parsers. The
// ML-DSA key is regenerated from its seed.
func ParsePrivateKey(a *Algorithm, b []byte) (*PrivateKey, error) {
	if len(b) <= 32 {
		return nil, errors.New("composite: private key too short")
	}
	ml, err := mldsa.NewPrivateKey(a.MLDSA, b[:32])
	if err != nil {
		return nil, err
	}
	k := &PrivateKey{Alg: a, MLDSA: ml}
	trad := b[32:]
	switch a.kind {
	case tradECDSA:
		var e ecPrivateKey
		if err := unmarshalExact(trad, &e); err != nil {
			return nil, fmt.Errorf("composite: ECPrivateKey: %w", err)
		}
		if !e.NamedCurveOID.Equal(curveOIDs[a.curve]) {
			return nil, errors.New("composite: ECPrivateKey for another curve")
		}
		k.Trad, err = ecdsa.ParseRawPrivateKey(a.curve, e.PrivateKey)
	case tradRSAPSS, tradRSAPKCS1:
		k.Trad, err = x509.ParsePKCS1PrivateKey(trad)
	case tradEd25519:
		if len(trad) != ed25519.SeedSize {
			return nil, errors.New("composite: Ed25519 key is not 32 bytes")
		}
		k.Trad = ed25519.NewKeyFromSeed(trad)
	}
	if err != nil {
		return nil, fmt.Errorf("composite: traditional private key: %w", err)
	}
	return k, nil
}

// unmarshalExact parses DER that must hold exactly one value.
func unmarshalExact(der []byte, v any) error {
	rest, err := asn1.Unmarshal(der, v)
	if err != nil {
		return err
	}
	if len(rest) != 0 {
		return errors.New("trailing data")
	}
	return nil
}

type algorithmIdentifier struct {
	Algorithm asn1.ObjectIdentifier
}

type spki struct {
	Algorithm algorithmIdentifier
	PublicKey asn1.BitString
}

// MarshalPKIX returns the SubjectPublicKeyInfo with absent parameters (RFC 10073 section 5.1).
func MarshalPKIX(pk *PublicKey) ([]byte, error) {
	b, err := pk.Bytes()
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(spki{algorithmIdentifier{pk.Alg.OID}, asn1.BitString{Bytes: b, BitLength: 8 * len(b)}})
}

// ParsePKIX parses a composite SubjectPublicKeyInfo. Parameters must be absent.
func ParsePKIX(der []byte) (*PublicKey, error) {
	var s spki
	if err := unmarshalExact(der, &s); err != nil {
		return nil, fmt.Errorf("composite: SubjectPublicKeyInfo: %w", err)
	}
	if s.PublicKey.BitLength%8 != 0 {
		return nil, errors.New("composite: public key is not a whole number of bytes")
	}
	a, err := ByOID(s.Algorithm.Algorithm)
	if err != nil {
		return nil, err
	}
	return ParsePublicKey(a, s.PublicKey.Bytes)
}

type oneAsymmetricKey struct {
	Version    int
	Algorithm  algorithmIdentifier
	PrivateKey []byte
}

// MarshalPKCS8 returns a OneAsymmetricKey v1 without the optional public key
// (RFC 10073 section 5.3).
func MarshalPKCS8(k *PrivateKey) ([]byte, error) {
	b, err := k.Bytes()
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(oneAsymmetricKey{Algorithm: algorithmIdentifier{k.Alg.OID}, PrivateKey: b})
}

// ParsePKCS8 parses a composite OneAsymmetricKey. It ignores attributes and the
// optional public key.
func ParsePKCS8(der []byte) (*PrivateKey, error) {
	var raw struct {
		Version    int
		Algorithm  algorithmIdentifier
		PrivateKey []byte
		Rest       asn1.RawValue `asn1:"optional"`
		Rest2      asn1.RawValue `asn1:"optional"`
	}
	if err := unmarshalExact(der, &raw); err != nil {
		return nil, fmt.Errorf("composite: OneAsymmetricKey: %w", err)
	}
	a, err := ByOID(raw.Algorithm.Algorithm)
	if err != nil {
		return nil, err
	}
	return ParsePrivateKey(a, raw.PrivateKey)
}

// signed is the outer structure that Certificate and CertificationRequest share.
type signed struct {
	TBS       asn1.RawValue
	Algorithm pkix.AlgorithmIdentifier
	Signature asn1.BitString
}

// VerifySigned checks the signature of a DER Certificate or CertificationRequest
// with pk. The signature algorithm must be the OID of pk with absent parameters
// (RFC 10073 section 5.3), and the context is empty.
func VerifySigned(pk *PublicKey, der []byte) error {
	var s signed
	if err := unmarshalExact(der, &s); err != nil {
		return fmt.Errorf("composite: signed structure: %w", err)
	}
	if !s.Algorithm.Algorithm.Equal(pk.Alg.OID) || len(s.Algorithm.Parameters.FullBytes) != 0 {
		return fmt.Errorf("composite: signature algorithm %v does not match the %s key", s.Algorithm.Algorithm, pk.Alg.Name)
	}
	if s.Signature.BitLength%8 != 0 {
		return errors.New("composite: signature is not a whole number of bytes")
	}
	return Verify(pk, s.TBS.FullBytes, s.Signature.Bytes, nil)
}

// CreateRequest returns a DER CertificationRequest with the names of tmpl for k. crypto/x509
// encodes the request for a throwaway key; then k replaces the key and the signature.
func CreateRequest(k *PrivateKey, tmpl *x509.CertificateRequest) ([]byte, error) {
	throwaway, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, throwaway)
	if err != nil {
		return nil, err
	}
	var s signed
	if err := unmarshalExact(der, &s); err != nil {
		return nil, err
	}
	var info struct {
		Version    int
		Subject    asn1.RawValue
		SPKI       asn1.RawValue
		Attributes asn1.RawValue
	}
	if err := unmarshalExact(s.TBS.FullBytes, &info); err != nil {
		return nil, err
	}
	pub, err := MarshalPKIX(k.PublicKey())
	if err != nil {
		return nil, err
	}
	info.SPKI = asn1.RawValue{FullBytes: pub}
	tbs, err := asn1.Marshal(info)
	if err != nil {
		return nil, err
	}
	sig, err := k.Sign(rand.Reader, tbs, nil)
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(signed{
		TBS: asn1.RawValue{FullBytes: tbs}, Algorithm: pkix.AlgorithmIdentifier{Algorithm: k.Alg.OID},
		Signature: asn1.BitString{Bytes: sig, BitLength: 8 * len(sig)},
	})
}

// VerifyCertificateSignature checks that parent, which has a composite key, signed cert.
func VerifyCertificateSignature(cert, parent *x509.Certificate) error {
	pk, err := ParsePKIX(parent.RawSubjectPublicKeyInfo)
	if err != nil {
		return err
	}
	return VerifySigned(pk, cert.Raw)
}
