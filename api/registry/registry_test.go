// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"sigs.k8s.io/yaml"

	agilityv1 "github.com/isochore/epitaxy/proto/epitaxy/agility/v1"
)

func TestKnownAnswers(t *testing.T) {
	groups := []struct {
		cp            uint16
		name          string
		class         GroupClass
		classical, pq int
		order, envoy  string
	}{
		{0x001D, "x25519", Classical, 128, 0, "", "X25519"},
		{0x0017, "secp256r1", Classical, 128, 0, "", "P-256"},
		{0x0018, "secp384r1", Classical, 192, 0, "", "P-384"},
		{0x6399, "X25519Kyber768Draft00", ObsoleteDraft, 128, 0, "", ""},
		{0x639A, "SecP256r1Kyber768Draft00", ObsoleteDraft, 128, 0, "", ""},
		{0x11EB, "SecP256r1MLKEM768", HybridMLKEM, 128, 3, "ECDH-P256,ML-KEM-768", ""},
		{0x11EC, "X25519MLKEM768", HybridMLKEM, 128, 3, "ML-KEM-768,X25519", "X25519MLKEM768"},
		{0x11ED, "SecP384r1MLKEM1024", HybridMLKEM, 192, 5, "ECDH-P384,ML-KEM-1024", ""},
		{0x0200, "MLKEM512", PureMLKEM, 128, 1, "", ""},
		{0x0201, "MLKEM768", PureMLKEM, 192, 3, "", ""},
		{0x0202, "MLKEM1024", PureMLKEM, 256, 5, "", "MLKEM1024"},
	}
	for _, w := range groups {
		g, ok := GroupByCodepoint(w.cp)
		got := fmt.Sprintln(g.Name, g.Class, g.ClassicalLevel, g.QuantumLevel, g.SecretOrder, g.EnvoyName)
		want := fmt.Sprintln(w.name, w.class, w.classical, w.pq, w.order, w.envoy)
		if !ok || got != want {
			t.Errorf("group %#04x = %q, want %q", w.cp, got, want)
		}
	}
	if g, _ := GroupByEnvoyName("X25519MLKEM768"); g.Codepoint != 0x11EC || g.Codepoint.String() != "0x11EC" {
		t.Errorf("GroupByEnvoyName(X25519MLKEM768) = %v", g.Codepoint)
	}

	algs := []struct {
		id, name, family, curve, params, oid string
		classical, pq                        int
	}{
		{"ml-kem-512", "ML-KEM-512", "ML-KEM", "", "512", "2.16.840.1.101.3.4.4.1", 128, 1},
		{"ml-kem-768", "ML-KEM-768", "ML-KEM", "", "768", "2.16.840.1.101.3.4.4.2", 192, 3},
		{"ml-kem-1024", "ML-KEM-1024", "ML-KEM", "", "1024", "2.16.840.1.101.3.4.4.3", 256, 5},
		{"x25519", "X25519", "ECDH", "other/Curve25519", "", "1.3.101.110", 128, 0},
		{"ecdh-p256", "ECDH-P256", "ECDH", "nist/P-256", "", "", 128, 0},
		{"ecdh-p384", "ECDH-P384", "ECDH", "nist/P-384", "", "", 192, 0},
		{"ml-dsa-44", "ML-DSA-44", "ML-DSA", "", "44", "2.16.840.1.101.3.4.3.17", 128, 2},
		{"ml-dsa-65", "ML-DSA-65", "ML-DSA", "", "65", "2.16.840.1.101.3.4.3.18", 192, 3},
		{"ml-dsa-87", "ML-DSA-87", "ML-DSA", "", "87", "2.16.840.1.101.3.4.3.19", 256, 5},
		{"ecdsa-p256", "ECDSA-P256", "ECDSA", "nist/P-256", "", "", 128, 0},
		{"ecdsa-p384", "ECDSA-P384", "ECDSA", "nist/P-384", "", "", 192, 0},
		{"ed25519", "Ed25519", "EdDSA", "other/Ed25519", "", "1.3.101.112", 128, 0},
		{"aes-128-gcm", "AES-128-GCM", "AES", "", "128", "", 128, 1},
		{"aes-256-gcm", "AES-256-GCM", "AES", "", "256", "", 256, 5},
		{"mldsa65-ecdsa-p256-sha512", "id-MLDSA65-ECDSA-P256-SHA512", "", "", "", "1.3.6.1.5.5.7.6.45", 128, 3},
	}
	for _, w := range algs {
		a, ok := AlgorithmByID(w.id)
		got := fmt.Sprintln(a.Name, a.Family, a.Curve, a.ParameterSet, a.OID, a.ClassicalLevel, a.QuantumLevel)
		want := fmt.Sprintln(w.name, w.family, w.curve, w.params, w.oid, w.classical, w.pq)
		if !ok || got != want {
			t.Errorf("algorithm %s = %q, want %q", w.id, got, want)
		}
	}
	slh := map[int][2]int{128: {128, 1}, 192: {192, 3}, 256: {256, 5}}
	for _, a := range reg.Algorithms {
		if a.Family == "SLH-DSA" {
			lv := slh[a.ClassicalLevel]
			if lv[1] != a.QuantumLevel || !strings.HasPrefix(a.OID, "2.16.840.1.101.3.4.3.") {
				t.Errorf("SLH-DSA %s levels %d/%d, OID %s", a.ID, a.ClassicalLevel, a.QuantumLevel, a.OID)
			}
		}
	}
	for i := 37; i <= 54; i++ {
		a, ok := AlgorithmByOID(fmt.Sprintf("1.3.6.1.5.5.7.6.%d", i))
		mldsa, _, _ := strings.Cut(strings.TrimPrefix(a.Name, "id-"), "-")
		level := map[string]int{"MLDSA44": 2, "MLDSA65": 3, "MLDSA87": 5}[mldsa]
		if !ok || a.SunsetClass != "CompositeMLDSA" || a.Family != "" || level == 0 || a.QuantumLevel != level || a.Composite == nil {
			t.Errorf("composite OID .%d = %+v", i, a)
			continue
		}
		if m, _ := AlgorithmByID(a.Composite.MLDSA); "ML"+strings.ReplaceAll(m.Name, "-", "") != "ML"+mldsa {
			t.Errorf("composite OID .%d: ML-DSA component %s does not match the name", i, a.Composite.MLDSA)
		}
	}
	// RFC 10073 section 6. The labels of .47 and .50 shorten the curve name.
	for oid, want := range map[string]Composite{
		"1.3.6.1.5.5.7.6.37": {"COMPSIG-MLDSA44-RSA2048-PSS-SHA256", "ml-dsa-44", "rsa-2048", "id-RSASSA-PSS", "SHA256"},
		"1.3.6.1.5.5.7.6.42": {"COMPSIG-MLDSA65-RSA3072-PKCS15-SHA512", "ml-dsa-65", "rsa-3072", "sha256WithRSAEncryption", "SHA512"},
		"1.3.6.1.5.5.7.6.44": {"COMPSIG-MLDSA65-RSA4096-PKCS15-SHA512", "ml-dsa-65", "rsa-4096", "sha384WithRSAEncryption", "SHA512"},
		"1.3.6.1.5.5.7.6.45": {"COMPSIG-MLDSA65-ECDSA-P256-SHA512", "ml-dsa-65", "ecdsa-p256", "ecdsa-with-SHA256", "SHA512"},
		"1.3.6.1.5.5.7.6.47": {"COMPSIG-MLDSA65-ECDSA-BP256-SHA512", "ml-dsa-65", "ecdsa-brainpoolp256r1", "ecdsa-with-SHA256", "SHA512"},
		"1.3.6.1.5.5.7.6.48": {"COMPSIG-MLDSA65-Ed25519-SHA512", "ml-dsa-65", "ed25519", "id-Ed25519", "SHA512"},
		"1.3.6.1.5.5.7.6.50": {"COMPSIG-MLDSA87-ECDSA-BP384-SHA512", "ml-dsa-87", "ecdsa-brainpoolp384r1", "ecdsa-with-SHA384", "SHA512"},
		"1.3.6.1.5.5.7.6.51": {"COMPSIG-MLDSA87-Ed448-SHAKE256", "ml-dsa-87", "ed448", "id-Ed448", "SHAKE256"},
		"1.3.6.1.5.5.7.6.54": {"COMPSIG-MLDSA87-ECDSA-P521-SHA512", "ml-dsa-87", "ecdsa-p521", "ecdsa-with-SHA512", "SHA512"},
	} {
		if a, _ := AlgorithmByOID(oid); a.Composite == nil || *a.Composite != want {
			t.Errorf("composite %s = %+v, want %+v", oid, a.Composite, want)
		}
	}

	for cp, name := range map[uint16]string{0x0904: "mldsa44", 0x0905: "mldsa65", 0x0906: "mldsa87"} {
		if s, _ := SignatureSchemeByCodepoint(cp); s.Name != name || s.Algorithm != "ml-dsa-"+name[5:] {
			t.Errorf("signature scheme %#04x = %+v", cp, s)
		}
	}
	for cp, name := range map[uint16]string{0x1301: "TLS_AES_128_GCM_SHA256", 0x1302: "TLS_AES_256_GCM_SHA384", 0x1305: "TLS_AES_128_CCM_8_SHA256"} {
		if s, _ := CipherSuiteByCodepoint(cp); s.Name != name {
			t.Errorf("cipher suite %#04x = %q, want %q", cp, s.Name, name)
		}
	}
	for _, alg := range []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"} {
		if j, _ := JOSEByAlg(alg); j.Algorithm != strings.ToLower(alg) {
			t.Errorf("JOSE %s = %+v", alg, j)
		}
	}
	for _, name := range []string{"mlkem768x25519-sha256", "mlkem768nistp256-sha256", "mlkem1024nistp384-sha384"} {
		if k, _ := SSHKexByName(name); k.Class != HybridMLKEM {
			t.Errorf("SSH kex %s = %+v", name, k)
		}
	}
}

func TestSSHHostKeys(t *testing.T) {
	for name, want := range map[string]string{"ssh-ed25519": "ed25519", "ecdsa-sha2-nistp384": "ecdsa-p384", "ssh-mldsa-65": "ml-dsa-65"} {
		if k, _ := SSHHostKeyByName(name); k.Algorithm != want {
			t.Errorf("SSH host key %s = %+v, want %s", name, k, want)
		}
	}
	if k, _ := SSHHostKeyByName("rsa-sha2-512"); k.KeyFamily != "RSA" {
		t.Errorf("rsa-sha2-512 = %+v", k)
	}
	if k, _ := SSHHostKeyByName("ssh-mldsa87-p384"); !slices.Equal(k.Constituents, []string{"ml-dsa-87", "ecdsa-p384"}) {
		t.Errorf("ssh-mldsa87-p384 = %+v", k)
	}
	if _, ok := SSHHostKeyByName("ssh-dss"); ok {
		t.Error("ssh-dss is not in the registry")
	}
}

func TestReferencesResolve(t *testing.T) {
	keys := map[string]bool{}
	unique := func(kind, key string) {
		if keys[kind+key] {
			t.Errorf("duplicate %s %s", kind, key)
		}
		keys[kind+key] = true
	}
	resolve := func(where string, ids ...string) {
		for _, id := range ids {
			if _, ok := AlgorithmByID(id); !ok {
				t.Errorf("%s: unknown algorithm %q", where, id)
			}
		}
	}
	oneOf := func(where, alg, family string) {
		if (alg == "") == (family == "") {
			t.Errorf("%s: set exactly one of algorithm and keyFamily", where)
		}
		if alg != "" {
			resolve(where, alg)
		}
	}
	for _, a := range reg.Algorithms {
		unique("algorithm", a.ID)
		unique("name", a.Name)
		if a.OID != "" {
			unique("oid", a.OID)
		}
		if c := a.Composite; c != nil {
			unique("label", c.Label)
			resolve(a.Name, c.MLDSA, c.Traditional)
		}
	}
	for _, x := range reg.X509OIDs {
		unique("oid", x.OID)
	}
	for _, g := range reg.TLSGroups {
		unique("group", g.Codepoint.String())
		resolve(g.Name, g.Constituents...)
		hybrid := g.Class == HybridMLKEM
		if hybrid != (len(g.Constituents) == 2 && g.SecretOrder != "") {
			t.Errorf("%s: hybrid groups and only hybrid groups have two constituents and a secret order", g.Name)
		}
		if hybrid {
			a, _ := AlgorithmByID(g.Constituents[0])
			b, _ := AlgorithmByID(g.Constituents[1])
			if g.SecretOrder != a.Name+","+b.Name {
				t.Errorf("%s: secretOrder %q does not follow the constituents", g.Name, g.SecretOrder)
			}
		}
	}
	for _, s := range reg.TLSCipherSuites {
		unique("suite", s.Codepoint.String())
		resolve(s.Name, s.Algorithms...)
	}
	for _, s := range reg.TLSSignatureSchemes {
		unique("scheme", s.Codepoint.String())
		oneOf(s.Name, s.Algorithm, s.KeyFamily)
	}
	for _, k := range reg.SSHKex {
		unique("ssh", k.Name)
		resolve(k.Name, k.Constituents...)
	}
	for _, k := range reg.SSHHostKeys {
		unique("sshhostkey", k.Name)
		n := 0
		for _, set := range []bool{k.Algorithm != "", k.KeyFamily != "", len(k.Constituents) > 0} {
			if set {
				n++
			}
		}
		if n != 1 {
			t.Errorf("%s: set exactly one of algorithm, keyFamily and constituents", k.Name)
		}
		resolve(k.Name, k.Constituents...)
		if k.Algorithm != "" {
			resolve(k.Name, k.Algorithm)
		}
	}
	for _, j := range reg.JOSE {
		unique("jose", j.Alg)
		oneOf(j.Alg, j.Algorithm, j.KeyFamily)
	}
}

// The kernel byte, the proto enum and the registry class must agree.
func TestGroupClassMatchesProto(t *testing.T) {
	for c := Classical; c <= PureMLKEM; c++ {
		want := "GROUP_CLASS_" + map[GroupClass]string{Classical: "CLASSICAL", ObsoleteDraft: "OBSOLETE_DRAFT", HybridMLKEM: "HYBRID_MLKEM", PureMLKEM: "PURE_MLKEM"}[c]
		if got := agilityv1.GroupClass(c).String(); got != want {
			t.Errorf("class %d: proto %s, want %s", c, got, want)
		}
	}
}

// Every CRD enum value that names an algorithm must resolve in the registry.
func TestCRDEnumsResolve(t *testing.T) {
	groups := crdEnum(t, "epitaxy.isochore.github.io_cryptomigrationpolicies.yaml", "spec", "targetProfile", "preferredTlsGroups")
	for _, g := range groups {
		if _, ok := GroupByName(g); !ok {
			t.Errorf("preferredTlsGroups value %q is not a registry group", g)
		}
	}
	classes := crdEnum(t, "epitaxy.isochore.github.io_cryptosunsetrules.yaml", "spec", "match", "algorithmClasses")
	for _, a := range reg.Algorithms {
		if a.SunsetClass != "" && !slices.Contains(classes, a.SunsetClass) {
			t.Errorf("algorithm %s: sunsetClass %q is not a CRD algorithmClasses value", a.ID, a.SunsetClass)
		}
	}
	for _, g := range reg.TLSGroups {
		if !slices.Contains(classes, g.SunsetClass) {
			t.Errorf("group %s: sunsetClass %q is not a CRD algorithmClasses value", g.Name, g.SunsetClass)
		}
	}
	for _, name := range []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "id-MLDSA65-ECDSA-P256-SHA512"} {
		if _, ok := AlgorithmByName(name); !ok {
			t.Errorf("targetSignatureAlgorithm %q is not a registry algorithm", name)
		}
	}
}

func crdEnum(t *testing.T, file string, path ...string) []string {
	t.Helper()
	b, err := os.ReadFile("../../config/crd/" + file)
	if err != nil {
		t.Fatal(err)
	}
	var crd apiextensionsv1.CustomResourceDefinition
	if err := yaml.Unmarshal(b, &crd); err != nil {
		t.Fatal(err)
	}
	s := crd.Spec.Versions[0].Schema.OpenAPIV3Schema
	for _, p := range path {
		next := s.Properties[p]
		s = &next
		if s.Items != nil {
			s = s.Items.Schema
		}
	}
	var out []string
	for _, v := range s.Enum {
		out = append(out, strings.Trim(string(v.Raw), `"`))
	}
	if len(out) == 0 {
		t.Fatalf("%s %v has no enum", file, path)
	}
	return out
}
