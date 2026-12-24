// SPDX-License-Identifier: Apache-2.0

package mtc

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"sync"
	"time"

	"github.com/isochore/valence/internal/tai"
	"github.com/isochore/valence/test/reference-peers/pki"
)

var (
	// OIDMTCProof is id-alg-mtcProof (section 6.2).
	OIDMTCProof = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 67}
	// OIDMTCCertificationAuthority is id-pe-mtcCertificationAuthority-SHA256 (section 5.5).
	OIDMTCCertificationAuthority = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 38}
	// OIDLandmarkSubtrees identifies the landmark certificate extension of the Valence
	// test trust bundle format (test/reference-peers/README.md). The arc
	// 1.3.6.1.4.1.32473 is reserved for documentation (RFC 5612), because the format is
	// for tests only.
	OIDLandmarkSubtrees = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 32473, 1, 1}
	// OIDCACertificate carries a section 5.5 CA certificate in a carrier certificate of the
	// same test format, because the CA ID subject of section 5.5 does not parse in Go 1.26,
	// with which Kubernetes 1.37 validates ClusterTrustBundles.
	OIDCACertificate = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 32473, 1, 3}
	// unsignedIssuer is the RFC 9925 section 3.2 placeholder issuer 1.3.6.1.5.5.7.25.1=#0C00.
	unsignedIssuer = []byte{0x30, 0x10, 0x31, 0x0e, 0x30, 0x0c, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x19, 0x01, 0x0c, 0x00}
	oidMLDSA44     = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}
)

// LogNumber is the only issuance log of the reference CA.
const LogNumber = 1

const maxIndex = 1<<48 - 1

// CA is a Merkle Tree CA with one issuance log and a CA cosigner that signs with
// ML-DSA-44, the algorithm of the tlog-cosignature format that section 5.3.1 follows.
type CA struct {
	ID          tai.ID
	MaxLifetime time.Duration

	mu         sync.Mutex
	cosigner   *mldsa.PrivateKey
	cert       []byte
	tree       Tree
	tbs        [][]byte
	notAfter   []time.Time
	checkpoint uint64
	landmarks  []Landmark
}

// Landmark is one landmark of the log (section 6.4.1) and the CA-cosigned checkpoint
// at its tree size, which the landmark certificate carries.
type Landmark struct {
	Number, TreeSize      uint64
	Allocated, Expiry     time.Time
	root                  Hash
	timestamp             uint64
	checkpointCosignature []byte
}

// NewCA creates a CA with landmark zero.
func NewCA(id tai.ID, maxLifetime time.Duration, now time.Time) (*CA, error) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		return nil, err
	}
	ca := &CA{ID: id, MaxLifetime: maxLifetime, cosigner: key, landmarks: []Landmark{{Expiry: time.Unix(0, 0)}}}
	spki, err := pki.MarshalPublicKey(key.Public())
	if err != nil {
		return nil, err
	}
	ext, err := asn1.Marshal(struct {
		SigAlg               pkix.AlgorithmIdentifier
		MinSerial, MaxSerial *big.Int
	}{pkix.AlgorithmIdentifier{Algorithm: oidMLDSA44}, big.NewInt(LogNumber << 48), big.NewInt(LogNumber<<48 | maxIndex)})
	if err != nil {
		return nil, err
	}
	// Section 5.5: subject is the CA ID, the key is the CA cosigner key, and the
	// certificate is unsigned (RFC 9925) with the subject as placeholder issuer.
	ca.cert, err = pki.CreateUnsigned(&pki.Template{
		Serial: big.NewInt(1), Issuer: id.Name(), Subject: id.Name(), NotBefore: now, NotAfter: now.Add(10 * 365 * 24 * time.Hour), SPKI: spki,
		Extensions: []pkix.Extension{
			{Id: OIDMTCCertificationAuthority, Critical: true, Value: ext},
			pki.KeyUsage(x509.KeyUsageCertSign),
			pki.BasicConstraints(true),
			pki.SubjectKeyID(id),
		},
	})
	return ca, err
}

// Certificate returns the CA certificate of section 5.5.
func (ca *CA) Certificate() []byte { return ca.cert }

// Carrier returns the carrier certificate of the CA certificate for a trust bundle: an
// unsigned CA certificate with an ordinary subject whose OIDCACertificate extension
// holds the section 5.5 certificate.
func (ca *CA) Carrier() ([]byte, error) {
	spki, err := pki.MarshalPublicKey(ca.cosigner.Public())
	if err != nil {
		return nil, err
	}
	c, err := x509.ParseCertificate(ca.cert)
	if err != nil {
		return nil, err
	}
	return pki.CreateUnsigned(&pki.Template{
		Serial: big.NewInt(1), Issuer: unsignedIssuer, Subject: tai.PlainName("MTC CA " + ca.ID.String()),
		NotBefore: c.NotBefore, NotAfter: c.NotAfter, SPKI: spki,
		Extensions: []pkix.Extension{pki.BasicConstraints(true), {Id: OIDCACertificate, Value: ca.cert}},
	})
}

func (ca *CA) logID() tai.ID { return ca.ID.Child(0, LogNumber) }

// CosignedSubtree returns the message that a cosigner signs (section 5.3.1).
func CosignedSubtree(cosigner, logID tai.ID, timestamp uint64, s Subtree, h Hash) []byte {
	b := []byte("subtree/v1\n\x00")
	for i, id := range []tai.ID{cosigner, logID} {
		name := "oid/1.3.6.1.4.1." + id.String()
		b = append(append(b, byte(len(name))), name...)
		if i == 0 {
			b = binary.BigEndian.AppendUint64(b, timestamp)
		}
	}
	b = binary.BigEndian.AppendUint64(b, s.Start)
	b = binary.BigEndian.AppendUint64(b, s.End)
	return append(b, h[:]...)
}

func (ca *CA) cosign(timestamp uint64, s Subtree) ([]byte, error) {
	return ca.cosigner.Sign(rand.Reader, CosignedSubtree(ca.ID, ca.logID(), timestamp, s, ca.tree.Hash(s.Start, s.End)), &mldsa.Options{})
}

// Input is the content that the CA certifies for one certificate.
type Input struct {
	Subject             []byte // DER Name
	SPKI                []byte // DER SubjectPublicKeyInfo
	NotBefore, NotAfter time.Time
	Extensions          []pkix.Extension
}

var mtcAlgorithm = pkix.AlgorithmIdentifier{Algorithm: OIDMTCProof}

// Issue adds one log entry per input, then runs the checkpoint job of section 6.3:
// it signs the checkpoint and the two subtrees that cover the new entries, and
// returns one standalone certificate per input.
func (ca *CA) Issue(now time.Time, inputs ...Input) ([][]byte, error) {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	first := ca.tree.Size()
	if first+uint64(len(inputs)) > maxIndex {
		return nil, errors.New("mtc: the issuance log is full")
	}
	for i, in := range inputs {
		if in.NotAfter.After(now.Add(ca.MaxLifetime)) {
			return nil, fmt.Errorf("mtc: input %d: lifetime exceeds %v", i, ca.MaxLifetime)
		}
		t := &pki.Template{
			Serial: new(big.Int).SetUint64(LogNumber<<48 | ca.tree.Size()), Issuer: ca.ID.Name(), Subject: in.Subject,
			NotBefore: in.NotBefore, NotAfter: in.NotAfter, SPKI: in.SPKI, Extensions: in.Extensions,
		}
		tbs, err := t.TBS(mtcAlgorithm)
		if err != nil {
			return nil, err
		}
		entry, _, err := EntryFromTBS(tbs, nil)
		if err != nil {
			return nil, err
		}
		ca.tree.Append(entry)
		ca.tbs = append(ca.tbs, tbs)
		ca.notAfter = append(ca.notAfter, in.NotAfter)
	}
	n := ca.tree.Size()
	if _, err := ca.cosign(uint64(now.Unix()), Subtree{0, n}); err != nil {
		return nil, err
	}
	left, right := CoveringSubtrees(ca.checkpoint, n)
	ca.checkpoint = n
	sigs := map[Subtree][]byte{}
	for _, s := range []Subtree{left, right} {
		if s.Start != s.End {
			sig, err := ca.cosign(0, s)
			if err != nil {
				return nil, err
			}
			sigs[s] = sig
		}
	}
	var out [][]byte
	for idx := first; idx < n; idx++ {
		s := left
		if idx >= right.Start {
			s = right
		}
		cert, err := ca.certificate(idx, s, []Cosignature{{ca.ID, sigs[s]}})
		if err != nil {
			return nil, err
		}
		out = append(out, cert)
	}
	return out, nil
}

// Cosignature is one entry of MTCProof.signatures.
type Cosignature struct {
	CosignerID tai.ID
	Signature  []byte
}

func (ca *CA) certificate(idx uint64, s Subtree, sigs []Cosignature) ([]byte, error) {
	proof := MarshalProof(nil, s, flatten(ca.tree.InclusionProof(s.Start, s.End, idx)), sigs)
	return pki.Assemble(ca.tbs[idx], mtcAlgorithm, proof)
}

// MarshalProof encodes an MTCProof (section 6.2). sigs must be sorted by cosigner ID.
func MarshalProof(extensions []byte, s Subtree, inclusion []byte, sigs []Cosignature) []byte {
	b := append(binary.BigEndian.AppendUint16(nil, uint16(len(extensions))), extensions...)
	b = append(b, uint48(s.Start)...)
	b = append(b, uint48(s.End)...)
	b = binary.BigEndian.AppendUint16(b, uint16(len(inclusion)))
	b = append(b, inclusion...)
	var list []byte
	for _, c := range sigs {
		list = append(append(list, byte(len(c.CosignerID))), c.CosignerID...)
		list = binary.BigEndian.AppendUint16(list, uint16(len(c.Signature)))
		list = append(list, c.Signature...)
	}
	b = append(b, byte(len(list)>>16), byte(len(list)>>8), byte(len(list)))
	return append(b, list...)
}

func uint48(v uint64) []byte { return binary.BigEndian.AppendUint64(nil, v)[2:] }

// AllocateLandmark runs one step of the procedure of section 6.4.2. It returns
// false when the tree did not grow since the last landmark.
func (ca *CA) AllocateLandmark(now time.Time) (Landmark, bool, error) {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	last := ca.landmarks[len(ca.landmarks)-1]
	n := ca.tree.Size()
	if n == last.TreeSize {
		return last, false, nil
	}
	l := Landmark{Number: last.Number + 1, TreeSize: n, Allocated: now, Expiry: now.Add(ca.MaxLifetime), root: ca.tree.Hash(0, n), timestamp: uint64(now.Unix())}
	var err error
	if l.checkpointCosignature, err = ca.cosign(l.timestamp, Subtree{0, n}); err != nil {
		return Landmark{}, false, err
	}
	ca.landmarks = append(ca.landmarks, l)
	return l, true, nil
}

// LandmarkSubtrees returns the two landmark subtrees of landmark l (section 6.4.1).
func (ca *CA) landmarkSubtrees(l uint64) (Subtree, Subtree) {
	if l == 0 {
		return Subtree{}, Subtree{}
	}
	return CoveringSubtrees(ca.landmarks[l-1].TreeSize, ca.landmarks[l].TreeSize)
}

// ErrNoLandmark means that no landmark contains the entry yet.
var ErrNoLandmark = errors.New("mtc: no landmark contains the entry yet")

// LandmarkRelative returns the landmark-relative certificate of entry idx and its
// landmark number (section 6.4.4).
func (ca *CA) LandmarkRelative(idx uint64) ([]byte, uint64, error) {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	for _, l := range ca.landmarks {
		if l.TreeSize > idx {
			left, right := ca.landmarkSubtrees(l.Number)
			s := left
			if idx >= right.Start {
				s = right
			}
			cert, err := ca.certificate(idx, s, nil)
			return cert, l.Number, err
		}
	}
	return nil, 0, ErrNoLandmark
}

// Credentials returns the PEM credential list (draft-ietf-tls-trust-anchor-ids-08
// section 7.5) of entry idx with the trust anchor IDs and groups of section 8.2.1:
// the landmark-relative certificate first when a landmark contains the entry, then
// the standalone certificate.
func (ca *CA) Credentials(idx uint64, standalone []byte) ([]byte, error) {
	out := tai.PEMWithProperties(tai.Properties(ca.ID, tai.Pattern(ca.ID, tai.Exact(2), tai.From(0), tai.From(0))), [][]byte{standalone})
	cert, l, err := ca.LandmarkRelative(idx)
	if errors.Is(err, ErrNoLandmark) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	relative := tai.PEMWithProperties(tai.Properties(ca.ID.Child(1, LogNumber, l), tai.Pattern(ca.ID, tai.Exact(2), tai.Exact(LogNumber), tai.From(l))), [][]byte{cert})
	return append(relative, out...), nil
}

type subtreeRecord struct {
	Start, End       int64
	Hash             []byte
	ConsistencyProof []byte
}

// landmarkRecord is the value of the OIDLandmarkSubtrees extension:
//
//	LandmarkSubtrees ::= SEQUENCE {
//	    caID                 OCTET STRING, -- binary trust anchor ID
//	    logNumber            INTEGER,
//	    landmark             INTEGER,
//	    treeSize             INTEGER,
//	    rootHash             OCTET STRING,
//	    timestamp            INTEGER,
//	    checkpointCosignature OCTET STRING,
//	    subtrees             SEQUENCE OF SEQUENCE {
//	        start INTEGER, end INTEGER, hash OCTET STRING, consistencyProof OCTET STRING } }
type landmarkRecord struct {
	CAID                          []byte
	LogNumber, Landmark, TreeSize int64
	RootHash                      []byte
	Timestamp                     int64
	CheckpointCosignature         []byte
	Subtrees                      []subtreeRecord
}

// LandmarkCertificates returns one landmark certificate per active landmark (README
// section "Trust bundle file layout"). Each is an unsigned CA certificate whose
// extension names the CA and the landmark {caID 1 N L} and holds the two
// landmark subtrees, a CA-cosigned checkpoint at the landmark tree size and a
// subtree consistency proof per subtree, so a relying party can check the subtrees
// itself (section 7.4).
func (ca *CA) LandmarkCertificates(now time.Time) ([][]byte, error) {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	var out [][]byte
	spki, err := pki.MarshalPublicKey(ca.cosigner.Public())
	if err != nil {
		return nil, err
	}
	for _, l := range ca.landmarks[1:] {
		if !now.Before(l.Expiry) {
			continue
		}
		rec := landmarkRecord{CAID: ca.ID, LogNumber: LogNumber, Landmark: int64(l.Number), TreeSize: int64(l.TreeSize), RootHash: l.root[:], Timestamp: int64(l.timestamp), CheckpointCosignature: l.checkpointCosignature}
		left, right := ca.landmarkSubtrees(l.Number)
		for _, s := range []Subtree{left, right} {
			h := ca.tree.Hash(s.Start, s.End)
			rec.Subtrees = append(rec.Subtrees, subtreeRecord{int64(s.Start), int64(s.End), h[:], flatten(ca.tree.ConsistencyProof(s.Start, s.End, l.TreeSize))})
		}
		ext, err := asn1.Marshal(rec)
		if err != nil {
			return nil, err
		}
		cert, err := pki.CreateUnsigned(&pki.Template{
			Serial: new(big.Int).SetUint64(l.Number), Issuer: unsignedIssuer, Subject: tai.PlainName("MTC landmark " + ca.ID.Child(1, LogNumber, l.Number).String()),
			NotBefore: l.Allocated, NotAfter: l.Expiry, SPKI: spki,
			Extensions: []pkix.Extension{pki.BasicConstraints(true), {Id: OIDLandmarkSubtrees, Value: ext}},
		})
		if err != nil {
			return nil, err
		}
		out = append(out, cert)
	}
	return out, nil
}

// EntryFromTBS builds the MTCLogEntry of a TBSCertificate (section 7.2 steps 7 and 8)
// and returns it with the serial number.
func EntryFromTBS(tbs, proofExtensions []byte) ([]byte, uint64, error) {
	var t struct {
		Version    asn1.RawValue `asn1:"optional,tag:0"`
		Serial     *big.Int
		Signature  asn1.RawValue
		Issuer     asn1.RawValue
		Validity   asn1.RawValue
		Subject    asn1.RawValue
		SPKI       asn1.RawValue
		Unique1    asn1.RawValue `asn1:"optional,tag:1"`
		Unique2    asn1.RawValue `asn1:"optional,tag:2"`
		Extensions asn1.RawValue `asn1:"optional,tag:3"`
	}
	rest, err := asn1.Unmarshal(tbs, &t)
	if err != nil {
		return nil, 0, fmt.Errorf("mtc: TBSCertificate: %w", err)
	}
	if len(rest) != 0 {
		return nil, 0, errors.New("mtc: data after the TBSCertificate")
	}
	if t.Serial.Sign() <= 0 || t.Serial.BitLen() > 64 {
		return nil, 0, errors.New("mtc: serial number out of range")
	}
	var sigAlg pkix.AlgorithmIdentifier
	if _, err := asn1.Unmarshal(t.Signature.FullBytes, &sigAlg); err != nil || !sigAlg.Algorithm.Equal(OIDMTCProof) || len(sigAlg.Parameters.FullBytes) != 0 {
		return nil, 0, errors.New("mtc: TBSCertificate signature is not id-alg-mtcProof")
	}
	var spki struct {
		Algorithm asn1.RawValue
		PublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(t.SPKI.FullBytes, &spki); err != nil {
		return nil, 0, fmt.Errorf("mtc: SubjectPublicKeyInfo: %w", err)
	}
	h := sha256.Sum256(t.SPKI.FullBytes)
	entry := binary.BigEndian.AppendUint16(nil, uint16(len(proofExtensions)))
	entry = append(entry, proofExtensions...)
	entry = append(entry, 0, 1) // tbs_cert_entry
	for _, f := range []asn1.RawValue{t.Version, t.Issuer, t.Validity, t.Subject, spki.Algorithm} {
		entry = append(entry, f.FullBytes...)
	}
	entry = append(append(entry, 0x04, HashSize), h[:]...)
	for _, f := range []asn1.RawValue{t.Unique1, t.Unique2, t.Extensions} {
		entry = append(entry, f.FullBytes...)
	}
	return entry, t.Serial.Uint64(), nil
}
