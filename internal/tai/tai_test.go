// SPDX-License-Identifier: Apache-2.0

package tai

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"testing"
)

func h(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// Section 4 and section 4.1 examples.
func TestIDRepresentations(t *testing.T) {
	id := MustParse("32473.1")
	if !bytes.Equal(id, h("81fd5901")) || id.String() != "32473.1" {
		t.Fatalf("32473.1 = %x %s", []byte(id), id)
	}
	// RFC 4514 form 1.3.6.1.5.5.7.25.3=#0d0481fd5901: the attribute value is the DER RELATIVE-OID.
	if name := id.Name(); !bytes.Equal(name, h("30143112301006082b06010505071903"+"0d0481fd5901")) {
		t.Errorf("Name() = %x", name)
	}
	if got, ok := FromName(id.Name()); !ok || !bytes.Equal(got, id) {
		t.Errorf("FromName(Name()) = %x, %v", []byte(got), ok)
	}
	if got := id.Child(1, 8, 42); got.String() != "32473.1.1.8.42" {
		t.Errorf("Child = %s", got)
	}
	big := MustParse("32473.18446744073709551616")
	if big.String() != "32473.18446744073709551616" || !bytes.Equal(big, h("81fd5982808080808080808000")) {
		t.Errorf("2^64 component = %x", []byte(big))
	}
	for _, bad := range []string{"", "1..2", "01", "-1", "1.a", "1." + string(bytes.Repeat([]byte("1"), 80))} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("Parse(%q) accepted", bad)
		}
	}
	for _, bad := range [][]byte{nil, h("80"), h("8001"), h("81"), bytes.Repeat([]byte{1}, 33)} {
		if Valid(bad) {
			t.Errorf("Valid(%x) = true", bad)
		}
	}
}

// Appendix B test vectors.
func TestPatternVectors(t *testing.T) {
	for _, tc := range []struct {
		pattern string
		in, out []string
	}{
		{
			"81fd5981fd597b8348861580",
			[]string{"81fd597b8615", "81fd59822c8704", "81fd598348868d1f", "81fd59834881ffffffffffffffff7f", "81fd59834882808080808080808000"},
			[]string{"81fd597b", "81fd597b861500", "81fd5a7b8615", "81fd5983748615", "81fd597b853c", "8081fd597b8615", "81fd597b8695"},
		},
		{
			"81fd5981fd598280808080808080800182808080808080808003",
			[]string{"81fd5982808080808080808001", "81fd5982808080808080808002", "81fd5982808080808080808003"},
			[]string{"81fd5902", "81fd5982808080808080808000", "81fd5982808080808080808004"},
		},
		// Appendix B.1: invalid patterns.
		{"81fd59", nil, []string{"81fd59"}},
		{"81fd", nil, []string{"81fd59"}},
		{"81fd5981ffff", nil, []string{"81fd59"}},
		{"8042", nil, []string{"00"}},
	} {
		for _, id := range tc.in {
			if !PatternContains(h(tc.pattern), h(id)) {
				t.Errorf("%s does not contain %s", tc.pattern, id)
			}
		}
		for _, id := range tc.out {
			if PatternContains(h(tc.pattern), h(id)) {
				t.Errorf("%s contains %s", tc.pattern, id)
			}
		}
	}
	if got := Pattern(MustParse("32473"), Range{Min: 123, Max: 456}, From(789)); !bytes.Equal(got, h("81fd5981fd597b8348861580")) {
		t.Errorf("Pattern = %x", got)
	}
}

// The CertificatePropertyList of the section 7.3 example.
func TestPropertiesExample(t *testing.T) {
	got := Properties(MustParse("32473.1"),
		Pattern(MustParse("2187.2"), Range{Min: 100, Max: 200}),
		Pattern(MustParse("32473.3"), From(42), Range{Min: 100, Max: 200}))
	want, _ := base64.StdEncoding.DecodeString("ACYAAAAEgf1ZAQABABoAGAmRC5ELAgJkgUgNgf1Zgf1ZAwMqgGSBSA==")
	if !bytes.Equal(got, want) {
		t.Errorf("Properties = %x, want %x", got, want)
	}
	if pem := PEMWithProperties(got, [][]byte{{1}}); !bytes.HasPrefix(pem, []byte("-----BEGIN CERTIFICATE PROPERTIES-----\nACYAAAAEgf1ZAQABABoAGAmRC5ELAgJkgUgNgf1Zgf1ZAwMqgGSBSA==\n")) {
		t.Errorf("PEM = %s", pem)
	}
}
