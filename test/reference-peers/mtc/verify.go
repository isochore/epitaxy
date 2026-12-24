// SPDX-License-Identifier: Apache-2.0

package mtc

import (
	"bytes"
	"crypto/mldsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"time"

	"github.com/isochore/valence/internal/tai"
)

type trustedCA struct {
	id                   tai.ID
	name                 []byte
	cosigner             *mldsa.PublicKey
	minSerial, maxSerial uint64
	subtrees             map[[3]uint64]Hash // log number, start, end
	latest               map[uint64]uint64  // log number to newest landmark
}

// RelyingParty is the configuration of section 7.1 that a trust bundle gives: Merkle
// Tree CAs from their CA certificates, with a policy that requires the CA cosigner
// only (section 7.3), and trusted subtrees from landmark certificates (section 7.4).
type RelyingParty struct {
	cas []*trustedCA
	// Rejected lists the landmark certificates that failed a check and were ignored.
	Rejected []error
}

// NewRelyingParty reads the CA and landmark certificates of a trust bundle. It
// ignores other certificates and landmarks that expired at now.
func NewRelyingParty(bundle [][]byte, now time.Time) (*RelyingParty, error) {
	rp := &RelyingParty{}
	var certs []*x509.Certificate
	for _, der := range bundle {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, err
		}
		if e := extension(c, OIDCACertificate); e != nil {
			if c, err = x509.ParseCertificate(e.Value); err != nil {
				return nil, fmt.Errorf("mtc: carried CA certificate: %w", err)
			}
		}
		certs = append(certs, c)
	}
	for _, c := range certs {
		if ext := extension(c, OIDMTCCertificationAuthority); ext != nil {
			ca, err := parseCA(c, ext)
			if err != nil {
				return nil, err
			}
			rp.cas = append(rp.cas, ca)
		}
	}
	for _, c := range certs {
		if ext := extension(c, OIDLandmarkSubtrees); ext != nil && now.Before(c.NotAfter) {
			if err := rp.addLandmark(c, ext.Value); err != nil {
				rp.Rejected = append(rp.Rejected, err)
			}
		}
	}
	return rp, nil
}

func extension(c *x509.Certificate, oid asn1.ObjectIdentifier) *pkix.Extension {
	i := slices.IndexFunc(c.Extensions, func(e pkix.Extension) bool { return e.Id.Equal(oid) })
	if i < 0 {
		return nil
	}
	return &c.Extensions[i]
}

func parseCA(c *x509.Certificate, ext *pkix.Extension) (*trustedCA, error) {
	var v struct {
		SigAlg               pkix.AlgorithmIdentifier
		MinSerial, MaxSerial *big.Int
	}
	if err := unmarshalExact(ext.Value, &v); err != nil {
		return nil, fmt.Errorf("mtc: MTCCertificationAuthority extension: %w", err)
	}
	if !ext.Critical {
		return nil, errors.New("mtc: the MTCCertificationAuthority extension is not critical")
	}
	if !v.SigAlg.Algorithm.Equal(oidMLDSA44) || v.MinSerial.BitLen() > 64 || v.MaxSerial.BitLen() > 64 || v.MinSerial.Uint64()>>48 == 0 {
		return nil, errors.New("mtc: unsupported MTC CA parameters")
	}
	id, ok := tai.FromName(c.RawSubject)
	if !ok {
		return nil, errors.New("mtc: the CA subject is not a trust anchor ID")
	}
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(c.RawSubjectPublicKeyInfo, &spki); err != nil || !spki.Algorithm.Algorithm.Equal(oidMLDSA44) {
		return nil, errors.New("mtc: the CA key is not ML-DSA-44")
	}
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA44(), spki.PublicKey.Bytes)
	if err != nil {
		return nil, err
	}
	return &trustedCA{
		id: id, name: c.RawSubject, cosigner: pk, minSerial: v.MinSerial.Uint64(), maxSerial: v.MaxSerial.Uint64(),
		subtrees: map[[3]uint64]Hash{}, latest: map[uint64]uint64{},
	}, nil
}

func (rp *RelyingParty) addLandmark(c *x509.Certificate, value []byte) error {
	var r landmarkRecord
	if err := unmarshalExact(value, &r); err != nil {
		return fmt.Errorf("mtc: landmark extension: %w", err)
	}
	if len(r.Subtrees) != 2 || r.LogNumber <= 0 || r.Landmark <= 0 || r.Timestamp <= 0 || len(r.RootHash) != HashSize {
		return errors.New("mtc: invalid landmark extension")
	}
	i := slices.IndexFunc(rp.cas, func(ca *trustedCA) bool { return bytes.Equal(ca.id, r.CAID) })
	if i < 0 {
		return fmt.Errorf("mtc: landmark %d of an unknown CA", r.Landmark)
	}
	ca := rp.cas[i]
	log, n := uint64(r.LogNumber), uint64(r.TreeSize)
	root := Hash(r.RootHash)
	msg := CosignedSubtree(ca.id, ca.id.Child(0, log), uint64(r.Timestamp), Subtree{0, n}, root)
	if err := mldsa.Verify(ca.cosigner, msg, r.CheckpointCosignature, nil); err != nil {
		return fmt.Errorf("mtc: landmark %d checkpoint: %w", r.Landmark, err)
	}
	left, right := r.Subtrees[0], r.Subtrees[1]
	if left.End != right.Start || uint64(right.End) != n {
		return fmt.Errorf("mtc: landmark %d subtrees do not end at the landmark", r.Landmark)
	}
	for _, s := range r.Subtrees {
		if s.Start < 0 || len(s.Hash) != HashSize {
			return errors.New("mtc: invalid landmark subtree")
		}
		st := Subtree{uint64(s.Start), uint64(s.End)}
		if err := VerifyConsistencyProof(n, st.Start, st.End, s.ConsistencyProof, Hash(s.Hash), root); err != nil {
			return fmt.Errorf("mtc: landmark %d subtree [%d, %d): %w", r.Landmark, st.Start, st.End, err)
		}
		if st.Start != st.End {
			ca.subtrees[[3]uint64{log, st.Start, st.End}] = Hash(s.Hash)
		}
	}
	ca.latest[log] = max(ca.latest[log], uint64(r.Landmark))
	return nil
}

// TrustAnchorIDs are the IDs to request in the trust_anchors extension: the landmark
// group {caID 2 N L} of the newest landmark, or the CA ID without landmarks (section 8.2.1).
func (rp *RelyingParty) TrustAnchorIDs() []tai.ID {
	var out []tai.ID
	for _, ca := range rp.cas {
		if len(ca.latest) == 0 {
			out = append(out, ca.id)
		}
		for log, l := range ca.latest {
			out = append(out, ca.id.Child(2, log, l))
		}
	}
	return out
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

// Proof is a decoded MTCProof.
type Proof struct {
	Extensions []byte
	Subtree    Subtree
	Inclusion  []byte
	Signatures []Cosignature
}

// ParseProof decodes an MTCProof and rejects trailing data and unordered or
// duplicate cosigner IDs (section 6.2).
func ParseProof(b []byte) (*Proof, error) {
	fail := errors.New("mtc: invalid MTCProof")
	take := func(n int) []byte {
		if len(b) < n {
			b = nil
			return nil
		}
		v := b[:n]
		b = b[n:]
		return v
	}
	vec := func(lenBytes int) []byte {
		l := take(lenBytes)
		if l == nil {
			return nil
		}
		var n int
		for _, x := range l {
			n = n<<8 | int(x)
		}
		return take(n)
	}
	p := &Proof{}
	ext := vec(2)
	se := take(12)
	if ext == nil || se == nil {
		return nil, fail
	}
	p.Extensions = ext
	p.Subtree = Subtree{binary.BigEndian.Uint64(append([]byte{0, 0}, se[:6]...)), binary.BigEndian.Uint64(append([]byte{0, 0}, se[6:]...))}
	if p.Inclusion = vec(2); p.Inclusion == nil {
		return nil, fail
	}
	list := vec(3)
	if list == nil || len(b) != 0 {
		return nil, fail
	}
	b = list
	for len(b) > 0 {
		id, sig := vec(1), vec(2)
		if len(id) == 0 || sig == nil {
			return nil, fail
		}
		if n := len(p.Signatures); n > 0 {
			prev := p.Signatures[n-1].CosignerID
			if len(prev) > len(id) || (len(prev) == len(id) && bytes.Compare(prev, id) >= 0) {
				return nil, fail
			}
		}
		p.Signatures = append(p.Signatures, Cosignature{tai.ID(id), sig})
	}
	return p, nil
}

// Verify checks the signature of a Merkle Tree certificate (section 7.2) and its
// validity at now. It reports whether a trusted subtree authenticated it.
func (rp *RelyingParty) Verify(der []byte, now time.Time) (landmark bool, err error) {
	var cert struct {
		TBS       asn1.RawValue
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}
	if err := unmarshalExact(der, &cert); err != nil {
		return false, fmt.Errorf("mtc: certificate: %w", err)
	}
	if !cert.Algorithm.Algorithm.Equal(OIDMTCProof) || len(cert.Algorithm.Parameters.FullBytes) != 0 || cert.Signature.BitLength%8 != 0 {
		return false, errors.New("mtc: the signature is not an MTCProof")
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return false, err
	}
	if now.Before(c.NotBefore) || now.After(c.NotAfter) {
		return false, errors.New("mtc: the certificate is not valid now")
	}
	i := slices.IndexFunc(rp.cas, func(ca *trustedCA) bool { return bytes.Equal(ca.name, c.RawIssuer) })
	if i < 0 {
		return false, errors.New("mtc: unknown Merkle Tree CA")
	}
	ca := rp.cas[i]
	proof, err := ParseProof(cert.Signature.Bytes)
	if err != nil {
		return false, err
	}
	entry, serial, err := EntryFromTBS(cert.TBS.FullBytes, proof.Extensions)
	if err != nil {
		return false, err
	}
	if serial < ca.minSerial || serial > ca.maxSerial || serial>>48 == 0 {
		return false, errors.New("mtc: the serial number is revoked")
	}
	log, index := serial>>48, serial&maxIndex
	expected, err := EvaluateInclusionProof(proof.Inclusion, index, leafHash(entry), proof.Subtree.Start, proof.Subtree.End)
	if err != nil {
		return false, err
	}
	if h, ok := ca.subtrees[[3]uint64{log, proof.Subtree.Start, proof.Subtree.End}]; ok {
		if h != expected {
			return false, errors.New("mtc: the entry is not in the trusted subtree")
		}
		return true, nil
	}
	for _, s := range proof.Signatures {
		if bytes.Equal(s.CosignerID, ca.id) {
			msg := CosignedSubtree(ca.id, ca.id.Child(0, log), 0, proof.Subtree, expected)
			if err := mldsa.Verify(ca.cosigner, msg, s.Signature, nil); err != nil {
				return false, fmt.Errorf("mtc: CA cosignature: %w", err)
			}
			return false, nil
		}
	}
	return false, errors.New("mtc: no trusted subtree and no CA cosignature")
}
