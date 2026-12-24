// SPDX-License-Identifier: Apache-2.0

// Package tai implements the data formats of TLS Trust Anchor Identifiers,
// draft-ietf-tls-trust-anchor-ids-08: trust anchor IDs, their distinguished
// names, ID patterns and CertificatePropertyLists. The operator builds the credential
// lists of servers with it, and the reference CA its certificates.
package tai

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"math/big"
	"strings"
)

// ExtensionType is the trust_anchors TLS extension (section 5.1).
const ExtensionType = 51764

// OIDTrustAnchorIDAttribute is id-rdna-trustAnchorID (section 4.1).
var OIDTrustAnchorIDAttribute = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 25, 3}

// OIDTrustAnchorIDExtension is the certificate extension of the Epitaxy test trust bundle
// format (README "Trust bundle file layout") that carries the trust anchor ID of a CA
// certificate with an ordinary subject. Kubernetes 1.37 builds with Go 1.26, whose
// crypto/x509 rejects the RELATIVE-OID attribute of section 4.1, so a ClusterTrustBundle
// cannot hold section 4.1 names. The arc is the documentation PEN of RFC 5612.
var OIDTrustAnchorIDExtension = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 32473, 1, 2}

// ID is a trust anchor ID in binary representation: the contents octets of the
// DER RELATIVE-OID (section 4).
type ID []byte

// Parse parses the ASCII representation, for example "32473.1".
func Parse(dotted string) (ID, error) {
	var id ID
	for f := range strings.SplitSeq(dotted, ".") {
		n, ok := new(big.Int).SetString(f, 10)
		if !ok || n.Sign() < 0 || (len(f) > 1 && f[0] == '0') {
			return nil, fmt.Errorf("tai: invalid component %q in %q", f, dotted)
		}
		id = appendComponent(id, n)
	}
	if !Valid(id) {
		return nil, fmt.Errorf("tai: %q is longer than 32 bytes", dotted)
	}
	return id, nil
}

// MustParse is Parse for constants.
func MustParse(dotted string) ID {
	id, err := Parse(dotted)
	if err != nil {
		panic(err)
	}
	return id
}

func appendComponent(b []byte, n *big.Int) []byte {
	var digits []byte
	v := new(big.Int).Set(n)
	for {
		digits = append(digits, byte(new(big.Int).And(v, big.NewInt(0x7f)).Int64()))
		v.Rsh(v, 7)
		if v.Sign() == 0 {
			break
		}
	}
	for i := len(digits) - 1; i >= 0; i-- {
		d := digits[i]
		if i > 0 {
			d |= 0x80
		}
		b = append(b, d)
	}
	return b
}

// Child returns the ID with more components appended, for example the landmark
// ID {caID 1 N L} of draft-ietf-plants-merkle-tree-certs-09 section 5.1.
func (id ID) Child(components ...uint64) ID {
	out := bytes.Clone(id)
	for _, c := range components {
		out = appendComponent(out, new(big.Int).SetUint64(c))
	}
	return out
}

// components splits a byte string into minimally encoded base-128 integers.
func components(b []byte) ([][]byte, bool) {
	var out [][]byte
	for len(b) > 0 {
		c, rest, ok := removeInteger(b)
		if !ok {
			return nil, false
		}
		out, b = append(out, c), rest
	}
	return out, true
}

// Valid reports whether id is a non-empty, minimally encoded relative OID of at most 32 bytes.
func Valid(id []byte) bool {
	_, ok := components(id)
	return ok && len(id) > 0 && len(id) <= 32
}

func (id ID) String() string {
	cs, ok := components(id)
	if !ok {
		return fmt.Sprintf("invalid(%x)", []byte(id))
	}
	parts := make([]string, len(cs))
	for i, c := range cs {
		n := new(big.Int)
		for _, d := range c {
			n.Lsh(n, 7).Or(n, big.NewInt(int64(d&0x7f)))
		}
		parts[i] = n.String()
	}
	return strings.Join(parts, ".")
}

type attribute struct {
	Type  asn1.ObjectIdentifier
	Value asn1.RawValue
}

// encoding/asn1 encodes a slice type whose name ends in SET as SET OF.
type rdnSET []attribute

// Name returns the DER Name with a single id-rdna-trustAnchorID attribute (section 4.1).
func (id ID) Name() []byte {
	b, err := asn1.Marshal([]rdnSET{{{OIDTrustAnchorIDAttribute, asn1.RawValue{Tag: 13, Bytes: id}}}})
	if err != nil {
		panic(err)
	}
	return b
}

// Extension returns the OIDTrustAnchorIDExtension of id. Its value is the DER RELATIVE-OID.
func (id ID) Extension() pkix.Extension {
	v, err := asn1.Marshal(asn1.RawValue{Tag: 13, Bytes: id})
	if err != nil {
		panic(err)
	}
	return pkix.Extension{Id: OIDTrustAnchorIDExtension, Value: v}
}

// FromCertificate returns the associated trust anchor ID of a CA certificate: its
// subject in the section 4.1 form, or its OIDTrustAnchorIDExtension.
func FromCertificate(c *x509.Certificate) (ID, bool) {
	if id, ok := FromName(c.RawSubject); ok {
		return id, true
	}
	for _, e := range c.Extensions {
		var v asn1.RawValue
		if e.Id.Equal(OIDTrustAnchorIDExtension) {
			if rest, err := asn1.Unmarshal(e.Value, &v); err == nil && len(rest) == 0 && v.Class == 0 && v.Tag == 13 && Valid(v.Bytes) {
				return ID(v.Bytes), true
			}
		}
	}
	return nil, false
}

// PlainName returns a DER Name with one UTF8String commonName.
func PlainName(cn string) []byte {
	b, err := asn1.Marshal([]rdnSET{{{asn1.ObjectIdentifier{2, 5, 4, 3}, asn1.RawValue{Tag: asn1.TagUTF8String, Bytes: []byte(cn)}}}})
	if err != nil {
		panic(err)
	}
	return b
}

// FromName returns the trust anchor ID of a DER Name of the section 4.1 form.
func FromName(der []byte) (ID, bool) {
	var rdns []rdnSET
	rest, err := asn1.Unmarshal(der, &rdns)
	if err != nil || len(rest) != 0 || len(rdns) != 1 || len(rdns[0]) != 1 {
		return nil, false
	}
	a := rdns[0][0]
	if !a.Type.Equal(OIDTrustAnchorIDAttribute) || a.Value.Class != 0 || a.Value.Tag != 13 || !Valid(a.Value.Bytes) {
		return nil, false
	}
	return ID(a.Value.Bytes), true
}

// removeInteger implements "remove an encoded base-128 integer" of section 5.3.1.
func removeInteger(in []byte) (v, rest []byte, ok bool) {
	if len(in) == 0 || in[0] == 0x80 {
		return nil, nil, false
	}
	for i := range in {
		if in[i]&0x80 == 0 {
			return in[:i+1], in[i+1:], true
		}
	}
	return nil, nil, false
}

func compare(a, b []byte) int {
	if len(a) != len(b) {
		return len(a) - len(b)
	}
	return bytes.Compare(a, b)
}

// PatternContains is the procedure of section 5.3.1 on byte representations. It
// fails closed on invalid input.
func PatternContains(pattern, id []byte) bool {
	for len(id) > 0 {
		v, rest, ok := removeInteger(id)
		if !ok {
			return false
		}
		id = rest
		lo, rest, ok := removeInteger(pattern)
		if !ok {
			return false
		}
		pattern = rest
		if compare(v, lo) < 0 {
			return false
		}
		if len(pattern) > 0 && pattern[0] == 0x80 {
			pattern = pattern[1:]
			continue
		}
		hi, rest, ok := removeInteger(pattern)
		if !ok {
			return false
		}
		pattern = rest
		if compare(hi, v) < 0 {
			return false
		}
	}
	return len(pattern) == 0
}

// Range is one min and max pair of a pattern. Inf means max is infinity.
type Range struct {
	Min, Max uint64
	Inf      bool
}

// Exact is the range {n-n}.
func Exact(n uint64) Range { return Range{Min: n, Max: n} }

// From is the range {n-}.
func From(n uint64) Range { return Range{Min: n, Inf: true} }

// Pattern returns the byte representation of a pattern whose leading components
// are those of prefix.
func Pattern(prefix ID, ranges ...Range) []byte {
	var out []byte
	cs, _ := components(prefix)
	for _, c := range cs {
		out = append(append(out, c...), c...)
	}
	for _, r := range ranges {
		out = appendComponent(out, new(big.Int).SetUint64(r.Min))
		if r.Inf {
			out = append(out, 0x80)
		} else {
			out = appendComponent(out, new(big.Int).SetUint64(r.Max))
		}
	}
	return out
}

// CertificatePropertyType values of section 7.
const (
	PropertyTrustAnchorID     = 0
	PropertyTrustAnchorGroups = 1
)

// Properties returns a CertificatePropertyList with a trust_anchor_id and, when
// patterns is not empty, a trust_anchor_groups property (sections 7.1 and 7.2).
func Properties(id ID, patterns ...[]byte) []byte {
	var list []byte
	list = appendProperty(list, PropertyTrustAnchorID, id)
	if len(patterns) > 0 {
		var groups []byte
		for _, p := range patterns {
			groups = append(append(groups, byte(len(p))), p...)
		}
		list = appendProperty(list, PropertyTrustAnchorGroups, binary.BigEndian.AppendUint16(nil, uint16(len(groups))), groups...)
	}
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(list))), list...)
}

func appendProperty(b []byte, typ uint16, data []byte, more ...byte) []byte {
	data = append(bytes.Clone(data), more...)
	b = binary.BigEndian.AppendUint16(b, typ)
	b = binary.BigEndian.AppendUint16(b, uint16(len(data)))
	return append(b, data...)
}

// PEMWithProperties encodes one certification path in the
// application/pem-certificate-chain-with-properties format (section 7.3). chain
// starts with the end-entity certificate and omits the trust anchor.
func PEMWithProperties(properties []byte, chain [][]byte) []byte {
	out := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE PROPERTIES", Bytes: properties})
	for _, c := range chain {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c})...)
	}
	return out
}
