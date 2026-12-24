// SPDX-License-Identifier: Apache-2.0

// Package registry exposes registry.json, the table of codepoints, OIDs and
// security levels that the Go and Rust components share.
// The crate crates/registry embeds the same file.
//
// The returned values share memory with the registry. Callers must not modify them.
package registry

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
)

//go:embed registry.json
var raw []byte

// GroupClass is the kernel group_class byte and the GroupClass enum of agility.proto.
type GroupClass uint8

const (
	Classical     GroupClass = 0
	ObsoleteDraft GroupClass = 1
	HybridMLKEM   GroupClass = 2
	PureMLKEM     GroupClass = 3
)

var classNames = [...]string{"Classical", "ObsoleteDraft", "HybridMLKEM", "PureMLKEM"}

func (c GroupClass) String() string { return classNames[c] }

func (c *GroupClass) UnmarshalText(b []byte) error {
	i := slices.Index(classNames[:], string(b))
	if i < 0 {
		return fmt.Errorf("unknown group class %q", b)
	}
	*c = GroupClass(i)
	return nil
}

// Codepoint is a 16-bit TLS codepoint. The data file writes it as "0x11EC".
type Codepoint uint16

func (c Codepoint) String() string { return fmt.Sprintf("0x%04X", uint16(c)) }

func (c *Codepoint) UnmarshalText(b []byte) error {
	v, err := strconv.ParseUint(string(b), 0, 16)
	*c = Codepoint(v)
	return err
}

// Algorithm is one CycloneDX algorithm component. ID is the registry name in
// the bom-ref "algorithm/<id>". Family and Curve use the CycloneDX 1.7.2 enums.
type Algorithm struct {
	ID             string     `json:"id"`
	Name           string     `json:"name"`
	Primitive      string     `json:"primitive"`
	Family         string     `json:"family,omitempty"`
	Curve          string     `json:"curve,omitempty"`
	ParameterSet   string     `json:"parameterSet,omitempty"`
	Mode           string     `json:"mode,omitempty"`
	OID            string     `json:"oid,omitempty"`
	CurveOID       string     `json:"curveOid,omitempty"`    // named curve of an X.509 id-ecPublicKey key
	KeySizeBits    int        `json:"keySizeBits,omitempty"` // for CryptoSunsetRule maxKeySizeBits; 0 when the algorithm has no key size
	ClassicalLevel int        `json:"classicalLevel"`
	QuantumLevel   int        `json:"quantumLevel"`
	SunsetClass    string     `json:"sunsetClass,omitempty"` // a CryptoSunsetRule algorithmClasses value
	Composite      *Composite `json:"composite,omitempty"`
}

// Composite holds the RFC 10073 section 6 parameters of a Composite ML-DSA algorithm.
// MLDSA and Traditional are algorithm IDs. TraditionalSignature is the RFC 10073
// name of the traditional signature algorithm, for example "ecdsa-with-SHA256".
// For "id-RSASSA-PSS", RFC 10073 section 6.1 fixes the parameters by RSA size.
type Composite struct {
	Label                string `json:"label"`
	MLDSA                string `json:"mldsa"`
	Traditional          string `json:"traditional"`
	TraditionalSignature string `json:"traditionalSignature"`
	PreHash              string `json:"preHash"` // SHA256, SHA512 or SHAKE256 (64-byte output)
}

// NamedGroup is a TLS named group. Constituents are algorithm IDs in shared-secret order.
type NamedGroup struct {
	Codepoint      Codepoint  `json:"codepoint"`
	Name           string     `json:"name"` // IANA name
	Class          GroupClass `json:"class"`
	ClassicalLevel int        `json:"classicalLevel"`
	QuantumLevel   int        `json:"quantumLevel"`
	Constituents   []string   `json:"constituents,omitempty"`
	SecretOrder    string     `json:"secretOrder,omitempty"` // epitaxy:hybrid:secretOrder
	EnvoyName      string     `json:"envoyName,omitempty"`   // BoringSSL name for Envoy ecdh_curves
	SunsetClass    string     `json:"sunsetClass"`
}

type CipherSuite struct {
	Codepoint  Codepoint `json:"codepoint"`
	Name       string    `json:"name"`
	Algorithms []string  `json:"algorithms"`
}

// SignatureScheme is a TLS SignatureScheme. It names an Algorithm, or a KeyFamily
// when the certificate key decides the algorithm.
type SignatureScheme struct {
	Codepoint Codepoint `json:"codepoint"`
	Name      string    `json:"name"`
	Algorithm string    `json:"algorithm,omitempty"`
	KeyFamily string    `json:"keyFamily,omitempty"`
}

// X509OID is an X.509 algorithm OID whose algorithm depends on the key.
// Algorithms with their own OID carry it in Algorithm.OID.
type X509OID struct {
	OID       string `json:"oid"`
	Name      string `json:"name"`
	KeyFamily string `json:"keyFamily"`
}

// SSHKex is an SSH key exchange method. Constituents are algorithm IDs in shared-secret order.
type SSHKex struct {
	Name           string     `json:"name"`
	Class          GroupClass `json:"class"`
	ClassicalLevel int        `json:"classicalLevel"`
	QuantumLevel   int        `json:"quantumLevel"`
	Constituents   []string   `json:"constituents,omitempty"`
	SunsetClass    string     `json:"sunsetClass"`
}

// SSHHostKey is an SSH public key algorithm of a host key. It names an Algorithm, a
// KeyFamily when the key size decides the algorithm (RSA), or the Constituents of a
// composite signature, ML-DSA first. The ML-DSA names follow draft-sfluhrer-ssh-mldsa-08
// and the composites draft-ietf-sshm-composite-sigs-01; both are Internet-Drafts.
type SSHHostKey struct {
	Name         string   `json:"name"`
	Algorithm    string   `json:"algorithm,omitempty"`
	KeyFamily    string   `json:"keyFamily,omitempty"`
	Constituents []string `json:"constituents,omitempty"`
}

// JOSEAlg is a JWS "alg" value. It names an Algorithm or a KeyFamily.
type JOSEAlg struct {
	Alg       string `json:"alg"`
	Algorithm string `json:"algorithm,omitempty"`
	KeyFamily string `json:"keyFamily,omitempty"`
}

var reg = mustLoad()

type registry struct {
	Algorithms          []Algorithm       `json:"algorithms"`
	TLSGroups           []NamedGroup      `json:"tlsGroups"`
	TLSCipherSuites     []CipherSuite     `json:"tlsCipherSuites"`
	TLSSignatureSchemes []SignatureScheme `json:"tlsSignatureSchemes"`
	X509OIDs            []X509OID         `json:"x509Oids"`
	SSHKex              []SSHKex          `json:"sshKex"`
	SSHHostKeys         []SSHHostKey      `json:"sshHostKeys"`
	JOSE                []JOSEAlg         `json:"jose"`
}

func mustLoad() registry {
	var r registry
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&r); err != nil {
		panic("registry.json: " + err.Error())
	}
	return r
}

func find[T any](s []T, match func(*T) bool) (T, bool) {
	for i := range s {
		if match(&s[i]) {
			return s[i], true
		}
	}
	var zero T
	return zero, false
}

// Groups returns every TLS named group in file order.
func Groups() []NamedGroup { return reg.TLSGroups }

func GroupByCodepoint(cp uint16) (NamedGroup, bool) {
	return find(reg.TLSGroups, func(g *NamedGroup) bool { return uint16(g.Codepoint) == cp })
}

func GroupByName(name string) (NamedGroup, bool) {
	return find(reg.TLSGroups, func(g *NamedGroup) bool { return g.Name == name })
}

func GroupByEnvoyName(name string) (NamedGroup, bool) {
	return find(reg.TLSGroups, func(g *NamedGroup) bool { return g.EnvoyName != "" && g.EnvoyName == name })
}

func AlgorithmByID(id string) (Algorithm, bool) {
	return find(reg.Algorithms, func(a *Algorithm) bool { return a.ID == id })
}

func AlgorithmByName(name string) (Algorithm, bool) {
	return find(reg.Algorithms, func(a *Algorithm) bool { return a.Name == name })
}

func AlgorithmByOID(oid string) (Algorithm, bool) {
	return find(reg.Algorithms, func(a *Algorithm) bool { return a.OID != "" && a.OID == oid })
}

func CipherSuiteByCodepoint(cp uint16) (CipherSuite, bool) {
	return find(reg.TLSCipherSuites, func(s *CipherSuite) bool { return uint16(s.Codepoint) == cp })
}

func SignatureSchemeByCodepoint(cp uint16) (SignatureScheme, bool) {
	return find(reg.TLSSignatureSchemes, func(s *SignatureScheme) bool { return uint16(s.Codepoint) == cp })
}

func X509ByOID(oid string) (X509OID, bool) {
	return find(reg.X509OIDs, func(x *X509OID) bool { return x.OID == oid })
}

func SSHKexByName(name string) (SSHKex, bool) {
	return find(reg.SSHKex, func(k *SSHKex) bool { return k.Name == name })
}

func JOSEByAlg(alg string) (JOSEAlg, bool) {
	return find(reg.JOSE, func(j *JOSEAlg) bool { return j.Alg == alg })
}

func SSHHostKeyByName(name string) (SSHHostKey, bool) {
	return find(reg.SSHHostKeys, func(k *SSHHostKey) bool { return k.Name == name })
}
