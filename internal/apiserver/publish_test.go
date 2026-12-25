// SPDX-License-Identifier: Apache-2.0

package apiserver

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

// publisher is the executable form of the publication contract. It pushes artifacts the way epitaxy-cbom-engine must.
type publisher struct {
	signer crypto.Signer // *ecdsa.PrivateKey (P-256) or *mldsa.PrivateKey
	opts   []remote.Option
}

// artifact is a pushed CBOM artifact.
type artifact struct {
	ref  name.Digest // <repository>@sha256:<manifest digest>, the latestCbomOciUri value
	desc v1.Descriptor
}

// publish pushes doc and attaches its signed attestation with predicate type
// https://cyclonedx.org/bom.
func (p publisher) publish(t testing.TB, repo name.Repository, doc []byte) artifact {
	t.Helper()
	a := p.push(t, repo, doc)
	p.attest(t, a, statement(a.ref, "https://cyclonedx.org/bom", doc))
	return a
}

// push writes the artifact manifest, tagged with the posture digest hex.
func (p publisher) push(t testing.TB, repo name.Repository, doc []byte) artifact {
	t.Helper()
	d, err := parseDocument(doc)
	if err != nil {
		t.Fatal(err)
	}
	m := v1.Manifest{
		SchemaVersion: 2,
		MediaType:     mediaTypeManifest,
		ArtifactType:  mediaTypeCycloneDX,
		Config:        p.blob(t, repo, []byte("{}"), mediaTypeEmpty),
		Layers:        []v1.Descriptor{p.blob(t, repo, doc, mediaTypeCycloneDX)},
		Annotations:   map[string]string{"org.opencontainers.image.created": d.GeneratedAt.UTC().Format(time.RFC3339)},
	}
	desc := p.putManifest(t, repo, d.PostureDigest[len("sha256:"):], m)
	return artifact{ref: repo.Digest(desc.Digest.String()), desc: desc}
}

// attest signs stmt and attaches it to a through the referrers API.
func (p publisher) attest(t testing.TB, a artifact, stmt []byte) {
	t.Helper()
	var st struct {
		PredicateType string `json:"predicateType"`
	}
	if err := json.Unmarshal(stmt, &st); err != nil {
		t.Fatal(err)
	}
	repo := a.ref.Context()
	m := v1.Manifest{
		SchemaVersion: 2,
		MediaType:     mediaTypeManifest,
		ArtifactType:  mediaTypeBundle,
		Config:        p.blob(t, repo, []byte("{}"), mediaTypeEmpty),
		Layers:        []v1.Descriptor{p.blob(t, repo, p.bundle(t, stmt), mediaTypeBundle)},
		Subject:       &a.desc,
		Annotations: map[string]string{
			"dev.sigstore.bundle.content":       "dsse-envelope",
			"dev.sigstore.bundle.predicateType": st.PredicateType,
			"org.opencontainers.image.created":  time.Now().UTC().Format(time.RFC3339),
		},
	}
	p.putManifest(t, repo, "", m)
}

// statement is the in-toto statement about the artifact manifest.
func statement(subject name.Digest, predicateType string, doc []byte) []byte {
	b, err := json.Marshal(map[string]any{
		"_type": "https://in-toto.io/Statement/v1",
		"subject": []any{map[string]any{
			"name":   subject.Context().Name(),
			"digest": map[string]string{"sha256": subject.DigestStr()[len("sha256:"):]},
		}},
		"predicateType": predicateType,
		"predicate":     json.RawMessage(doc),
	})
	if err != nil {
		panic(err)
	}
	return b
}

// bundle is a Sigstore bundle v0.3 with a DSSE envelope and a public key hint.
func (p publisher) bundle(t testing.TB, stmt []byte) []byte {
	t.Helper()
	pae := fmt.Appendf(nil, "DSSEv1 %d %s %d %s", len(payloadTypeInToto), payloadTypeInToto, len(stmt), stmt)
	var sig []byte
	var err error
	if _, ok := p.signer.(*ecdsa.PrivateKey); ok {
		h := sha256.Sum256(pae)
		sig, err = p.signer.Sign(rand.Reader, h[:], crypto.SHA256)
	} else {
		sig, err = p.signer.Sign(rand.Reader, pae, crypto.Hash(0))
	}
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(p.signer.Public())
	if err != nil {
		t.Fatal(err)
	}
	hint := sha256.Sum256(der)
	b, err := json.Marshal(map[string]any{
		"mediaType": mediaTypeBundle,
		"verificationMaterial": map[string]any{
			"publicKey": map[string]string{"hint": base64.StdEncoding.EncodeToString(hint[:])},
		},
		"dsseEnvelope": map[string]any{
			"payload":     stmt,
			"payloadType": payloadTypeInToto,
			"signatures":  []any{map[string]any{"sig": sig}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func (p publisher) blob(t testing.TB, repo name.Repository, b []byte, mediaType string) v1.Descriptor {
	t.Helper()
	l := static.NewLayer(b, types.MediaType(mediaType))
	if err := remote.WriteLayer(repo, l, p.opts...); err != nil {
		t.Fatal(err)
	}
	h, _ := l.Digest()
	return v1.Descriptor{MediaType: types.MediaType(mediaType), Size: int64(len(b)), Digest: h}
}

// putManifest pushes m by tag, or by digest when tag is empty.
func (p publisher) putManifest(t testing.TB, repo name.Repository, tag string, m v1.Manifest) v1.Descriptor {
	t.Helper()
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	h, size, err := v1.SHA256(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	var ref name.Reference = repo.Digest(h.String())
	if tag != "" {
		ref = repo.Tag(tag)
	}
	if err := remote.Put(ref, rawManifest(raw), p.opts...); err != nil {
		t.Fatal(err)
	}
	return v1.Descriptor{MediaType: mediaTypeManifest, Size: size, Digest: h, ArtifactType: m.ArtifactType}
}

type rawManifest []byte

func (r rawManifest) RawManifest() ([]byte, error)        { return r, nil }
func (r rawManifest) MediaType() (types.MediaType, error) { return mediaTypeManifest, nil }

func publicKeyPEM(t testing.TB, signers ...crypto.Signer) []byte {
	t.Helper()
	var out []byte
	for _, s := range signers {
		der, err := x509.MarshalPKIXPublicKey(s.Public())
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})...)
	}
	return out
}

// testDocument is a compact CycloneDX 1.7 document for one workload.
func testDocument(namespace, kind, workload, posture string) []byte {
	b, err := json.Marshal(map[string]any{
		"bomFormat":    "CycloneDX",
		"specVersion":  "1.7",
		"serialNumber": "urn:uuid:6a1f3c2e-9b4d-5e8f-a0b1-c2d3e4f5a6b7",
		"version":      1,
		"metadata": map[string]any{
			"timestamp": "2026-12-20T09:00:00Z",
			"component": map[string]any{
				"type": "application", "bom-ref": "workload/" + namespace + "/" + kind + "/" + workload,
				"group": namespace, "name": workload,
				"properties": []any{
					map[string]string{"name": "epitaxy:workload:kind", "value": kind},
					map[string]string{"name": "epitaxy:posture:digest", "value": posture},
				},
			},
		},
		"components": []any{map[string]any{
			"type": "cryptographic-asset", "bom-ref": "algorithm/x25519mlkem768", "name": "X25519MLKEM768",
			"cryptoProperties": map[string]any{"assetType": "algorithm", "algorithmProperties": map[string]any{
				"primitive": "combiner", "classicalSecurityLevel": 128, "nistQuantumSecurityLevel": 3,
			}},
		}},
		"dependencies": []any{map[string]any{"ref": "workload/" + namespace + "/" + kind + "/" + workload}},
	})
	if err != nil {
		panic(err)
	}
	return b
}

func posture(seed string) string {
	h := sha256.Sum256([]byte(seed))
	return fmt.Sprintf("sha256:%x", h)
}
