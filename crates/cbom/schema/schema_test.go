// SPDX-License-Identifier: Apache-2.0

// Package schema validates the CycloneDX documents of epitaxy-cbom-engine against the official
// CycloneDX 1.7.2 JSON schema: the golden documents in testdata/.
package schema

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

// The files of tag 1.7.2 of github.com/CycloneDX/specification, schema/.
var pinned = map[string]string{
	"bom-1.7.schema.json":           "73308edec3ab2d38bfffd993e96a042b594314143b6971a6e9ed98bbb6bd76ce",
	"cryptography-defs.schema.json": "027b059a729a06d591bac79a584ef04f83fc32d91a826fdba6ad3c98a10e5b44",
	"spdx.schema.json":              "4b345e2329f209f34e960ae2a8e7cb46a166907e6a45e94978565925dc47b359",
	"jsf-0.82.schema.json":          "8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae",
}

func compile(t *testing.T) *jsonschema.Schema {
	t.Helper()
	c := jsonschema.NewCompiler()
	for name, sum := range pinned {
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if got := sha256.Sum256(b); hex.EncodeToString(got[:]) != sum {
			t.Fatalf("%s has SHA-256 %x, want the pinned %s", name, got, sum)
		}
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(b))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := c.AddResource("http://cyclonedx.org/schema/"+name, doc); err != nil {
			t.Fatal(err)
		}
	}
	s, err := c.Compile("http://cyclonedx.org/schema/bom-1.7.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestDocumentsValidate(t *testing.T) {
	s := compile(t)
	docs := map[string][]byte{}
	files, err := filepath.Glob("testdata/*.json")
	if err != nil || len(files) < 7 {
		t.Fatalf("golden documents: %v %v", files, err)
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		docs[f] = b
	}
	for name, b := range docs {
		t.Run(name, func(t *testing.T) {
			v, err := jsonschema.UnmarshalJSON(bytes.NewReader(b))
			if err != nil {
				t.Fatal(err)
			}
			if err := s.Validate(v); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// A document that breaks a rule of the schema must fail, so the test cannot pass vacuously.
func TestSchemaRejectsInvalidFamily(t *testing.T) {
	b, err := os.ReadFile("testdata/hybrid-tls13-mldsa.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	c := doc["components"].([]any)[0].(map[string]any)
	c["cryptoProperties"].(map[string]any)["algorithmProperties"].(map[string]any)["algorithmFamily"] = "Kyber-Draft"
	b, _ = json.Marshal(doc)
	v, _ := jsonschema.UnmarshalJSON(bytes.NewReader(b))
	if compile(t).Validate(v) == nil {
		t.Fatal("the schema accepts algorithmFamily Kyber-Draft")
	}
}

// The registry stores algorithmFamily and ellipticCurve as free strings, so each value must be
// in the CycloneDX 1.7.2 enums.
func TestRegistryUsesSchemaEnums(t *testing.T) {
	var defs struct {
		Definitions map[string]struct {
			Enum []string `json:"enum"`
		} `json:"definitions"`
	}
	var reg struct {
		Algorithms []struct {
			ID, Family, Curve string
		} `json:"algorithms"`
	}
	for f, v := range map[string]any{"cryptography-defs.schema.json": &defs, "../../../api/registry/registry.json": &reg} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(b, v); err != nil {
			t.Fatal(err)
		}
	}
	in := func(enum, v string) bool {
		for _, e := range defs.Definitions[enum].Enum {
			if e == v {
				return true
			}
		}
		return false
	}
	for _, a := range reg.Algorithms {
		if a.Family != "" && !in("algorithmFamiliesEnum", a.Family) {
			t.Errorf("algorithm %s: family %q is not in algorithmFamiliesEnum", a.ID, a.Family)
		}
		if a.Curve != "" && !in("ellipticCurvesEnum", a.Curve) {
			t.Errorf("algorithm %s: curve %q is not in ellipticCurvesEnum", a.ID, a.Curve)
		}
	}
}
