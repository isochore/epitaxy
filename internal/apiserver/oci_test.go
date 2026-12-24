// SPDX-License-Identifier: Apache-2.0

package apiserver

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	ggcrregistry "github.com/google/go-containerregistry/pkg/registry"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"k8s.io/component-base/metrics/testutil"
)

const testWorkload = "workload/payments/Deployment/api"

// testRegistry is an in-process OCI 1.1 registry behind TLS. Clients reach it
// as example.com, which is in the httptest certificate and is not an address
// that ggcr would contact over plain HTTP.
type testRegistry struct {
	repo      name.Repository
	transport *http.Transport
	requests  atomic.Int64
	srv       *httptest.Server
}

func newTestRegistry(t *testing.T, wrap func(http.Handler) http.Handler) *testRegistry {
	t.Helper()
	r := &testRegistry{}
	h := ggcrregistry.New(ggcrregistry.WithReferrersSupport(true), ggcrregistry.Logger(log.New(io.Discard, "", 0)))
	if wrap != nil {
		h = wrap(h)
	}
	r.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.requests.Add(1)
		h.ServeHTTP(w, req)
	}))
	t.Cleanup(r.srv.Close)
	r.transport = r.srv.Client().Transport.(*http.Transport).Clone()
	addr := r.srv.Listener.Addr().String()
	r.transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	repo, err := name.NewRepository("example.com/epitaxy/kind-test/payments/deployment-api", name.StrictValidation)
	if err != nil {
		t.Fatal(err)
	}
	r.repo = repo
	return r
}

func (r *testRegistry) publisher(s crypto.Signer) publisher {
	return publisher{signer: s, opts: []remote.Option{remote.WithTransport(r.transport)}}
}

func (r *testRegistry) loader(t *testing.T, keys []byte) *Loader {
	t.Helper()
	f := filepath.Join(t.TempDir(), "cosign.pub")
	if err := os.WriteFile(f, keys, 0o600); err != nil {
		t.Fatal(err)
	}
	l, err := NewLoader(f, "", r.transport)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func ecdsaKey(t *testing.T) crypto.Signer {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func mldsaKey(t *testing.T) crypto.Signer {
	t.Helper()
	k, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestLoaderServesVerifiedDocument(t *testing.T) {
	ec, ml := ecdsaKey(t), mldsaKey(t)
	for _, tc := range []struct {
		name      string
		signer    crypto.Signer
		predicate string
	}{
		{"ECDSA P-256 with predicate bom", ec, "https://cyclonedx.org/bom"},
		{"ECDSA P-256 with predicate bom/v1", ec, "https://cyclonedx.org/bom/v1"},
		{"ML-DSA-65", ml, "https://cyclonedx.org/bom"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reg := newTestRegistry(t, nil)
			p := reg.publisher(tc.signer)
			doc := testDocument("payments", "Deployment", "api", posture("a"))
			a := p.push(t, reg.repo, doc)
			p.attest(t, a, statement(a.ref, tc.predicate, doc))

			d, err := reg.loader(t, publicKeyPEM(t, ec, ml)).Load(t.Context(), a.ref.String(), testWorkload, posture("a"))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(d.Raw, doc) || d.Components != 1 || d.GeneratedAt.IsZero() {
				t.Fatalf("got document %+v, want the published bytes", d)
			}
		})
	}
}

func TestLoaderRejects(t *testing.T) {
	signer, other := ecdsaKey(t), ecdsaKey(t)
	doc := testDocument("payments", "Deployment", "api", posture("a"))
	big := testDocument("payments", "Deployment", "api", posture("a"))
	big = append(big[:len(big)-1], []byte(`,"padding":"`+strings.Repeat("x", maxDocumentBytes)+`"}`)...)

	for _, tc := range []struct {
		name     string
		wrap     func(http.Handler) http.Handler
		publish  func(t *testing.T, reg *testRegistry) string
		workload string
		posture  string
		reason   string
	}{
		{
			name: "missing attestation",
			publish: func(t *testing.T, reg *testRegistry) string {
				return reg.publisher(signer).push(t, reg.repo, doc).ref.String()
			},
			reason: "NoAttestation",
		},
		{
			name: "attestation signed by another key",
			publish: func(t *testing.T, reg *testRegistry) string {
				return reg.publisher(other).publish(t, reg.repo, doc).ref.String()
			},
			reason: "SignatureNotVerified",
		},
		{
			name: "attestation for another subject",
			publish: func(t *testing.T, reg *testRegistry) string {
				p := reg.publisher(signer)
				a := p.push(t, reg.repo, doc)
				b := p.push(t, reg.repo, testDocument("payments", "Deployment", "api", posture("b")))
				p.attest(t, a, statement(b.ref, "https://cyclonedx.org/bom", doc))
				return a.ref.String()
			},
			reason: "InvalidAttestation",
		},
		{
			name: "attestation with another predicate type",
			publish: func(t *testing.T, reg *testRegistry) string {
				p := reg.publisher(signer)
				a := p.push(t, reg.repo, doc)
				p.attest(t, a, statement(a.ref, "https://spdx.dev/Document", doc))
				return a.ref.String()
			},
			reason: "InvalidAttestation",
		},
		{
			name: "document that does not match its digest",
			wrap: tamper(func(b []byte) bool { return bytes.HasPrefix(b, []byte(`{"bomFormat"`)) }),
			publish: func(t *testing.T, reg *testRegistry) string {
				return reg.publisher(signer).publish(t, reg.repo, doc).ref.String()
			},
			reason: "DigestMismatch",
		},
		{
			name: "manifest that does not match its digest",
			wrap: tamper(func(b []byte) bool { return bytes.Contains(b, []byte(`"artifactType":"`+mediaTypeCycloneDX+`"`)) }),
			publish: func(t *testing.T, reg *testRegistry) string {
				return reg.publisher(signer).publish(t, reg.repo, doc).ref.String()
			},
			reason: "DigestMismatch",
		},
		{
			name: "oversized document",
			publish: func(t *testing.T, reg *testRegistry) string {
				return reg.publisher(signer).publish(t, reg.repo, big).ref.String()
			},
			reason: "TooLarge",
		},
		{
			name: "artifact not in the registry",
			publish: func(t *testing.T, reg *testRegistry) string {
				return reg.repo.Digest(posture("absent")).String()
			},
			reason: "NotFound",
		},
		{
			name: "reference without a digest",
			publish: func(t *testing.T, reg *testRegistry) string {
				return reg.repo.Tag("latest").String()
			},
			reason: "InvalidReference",
		},
		{
			name: "document of another workload",
			publish: func(t *testing.T, reg *testRegistry) string {
				return reg.publisher(signer).publish(t, reg.repo, doc).ref.String()
			},
			workload: "workload/payments/Deployment/checkout",
			reason:   "BindingMismatch",
		},
		{
			name: "document with another posture digest",
			publish: func(t *testing.T, reg *testRegistry) string {
				return reg.publisher(signer).publish(t, reg.repo, doc).ref.String()
			},
			posture: posture("b"),
			reason:  "BindingMismatch",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reg := newTestRegistry(t, tc.wrap)
			uri := tc.publish(t, reg)
			workload, want := testWorkload, posture("a")
			if tc.workload != "" {
				workload = tc.workload
			}
			if tc.posture != "" {
				want = tc.posture
			}
			before := counter(t, tc.reason)

			_, err := reg.loader(t, publicKeyPEM(t, signer)).Load(t.Context(), uri, workload, want)
			var le *LoadError
			if !errors.As(err, &le) || le.Reason != tc.reason {
				t.Fatalf("got error %v, want a LoadError with reason %q", err, tc.reason)
			}
			if got := counter(t, tc.reason) - before; got != 1 {
				t.Errorf("verification failure counter for %q grew by %v, want 1", tc.reason, got)
			}
		})
	}
}

func TestLoaderRegistryUnavailable(t *testing.T) {
	signer := ecdsaKey(t)
	defer func(d time.Duration) { loadTimeout = d }(loadTimeout)
	loadTimeout = 300 * time.Millisecond

	for _, slow := range []bool{false, true} {
		t.Run(map[bool]string{false: "registry down", true: "slow registry"}[slow], func(t *testing.T) {
			hold := make(chan struct{})
			defer close(hold)
			var stall atomic.Bool
			reg := newTestRegistry(t, func(h http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if stall.Load() {
						select {
						case <-hold:
						case <-r.Context().Done():
						}
					}
					h.ServeHTTP(w, r)
				})
			})
			a := reg.publisher(signer).publish(t, reg.repo, testDocument("payments", "Deployment", "api", posture("a")))
			l := reg.loader(t, publicKeyPEM(t, signer))
			if slow {
				stall.Store(true)
			} else {
				reg.srv.Close()
			}
			before, _ := testutil.GetCounterMetricValue(registryErrors)

			start := time.Now()
			_, err := l.Load(t.Context(), a.ref.String(), testWorkload, posture("a"))
			if err == nil || errors.As(err, new(*LoadError)) {
				t.Fatalf("got error %v, want a registry error", err)
			}
			if d := time.Since(start); d > loadTimeout+time.Second {
				t.Errorf("Load took %v, want about the load timeout %v", d, loadTimeout)
			}
			if after, _ := testutil.GetCounterMetricValue(registryErrors); after-before != 1 {
				t.Errorf("registry error counter grew by %v, want 1", after-before)
			}
		})
	}
}

func TestLoaderCacheAndKeyRotation(t *testing.T) {
	oldKey, newKey := ecdsaKey(t), mldsaKey(t)
	reg := newTestRegistry(t, nil)
	a := reg.publisher(oldKey).publish(t, reg.repo, testDocument("payments", "Deployment", "api", posture("a")))
	l := reg.loader(t, publicKeyPEM(t, oldKey, newKey))

	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for range 8 {
		wg.Go(func() {
			_, err := l.Load(t.Context(), a.ref.String(), testWorkload, posture("a"))
			errs <- err
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	fetched := reg.requests.Load()
	if _, err := l.Load(t.Context(), a.ref.String(), testWorkload, posture("a")); err != nil {
		t.Fatal(err)
	}
	if reg.requests.Load() != fetched {
		t.Fatal("a cached document caused registry requests")
	}

	// Drop the old key: the cached document must be verified again, and now fail.
	if err := os.WriteFile(l.keyFile, publicKeyPEM(t, newKey), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := l.reloadKeys(); err != nil {
		t.Fatal(err)
	}
	_, err := l.Load(t.Context(), a.ref.String(), testWorkload, posture("a"))
	var le *LoadError
	if !errors.As(err, &le) || le.Reason != "SignatureNotVerified" {
		t.Fatalf("after the key rotation got %v, want a signature failure", err)
	}

	// A bad key file keeps the previous keys.
	if err := os.WriteFile(l.keyFile, []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := l.reloadKeys(); err == nil {
		t.Fatal("reload of a bad key file succeeded")
	}
	if got := len(*l.keys.Load()); got != 1 {
		t.Fatalf("after a bad reload the loader has %d keys, want 1", got)
	}
}

func TestParseKeysRejectsOtherKeyTypes(t *testing.T) {
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string][]byte{
		"empty":            nil,
		"P-384":            publicKeyPEM(t, p384),
		"not a public key": []byte("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"),
	} {
		if _, err := parseKeys(b); err == nil {
			t.Errorf("%s: parseKeys succeeded", name)
		}
	}
}

func TestDocCacheEvictsLeastRecentlyUsed(t *testing.T) {
	c := newDocCache(10)
	doc := func(n int) *Document { return &Document{Raw: make([]byte, n)} }
	c.add("a", doc(4))
	c.add("b", doc(4))
	c.get("a")
	c.add("c", doc(4))
	if c.get("b") != nil || c.get("a") == nil || c.get("c") == nil {
		t.Fatal("cache did not evict the least recently used entry")
	}
	c.add("huge", doc(11))
	if c.get("huge") != nil || c.size != 8 {
		t.Fatalf("cache took an entry larger than its bound, size %d", c.size)
	}
}

func TestRegistryAuth(t *testing.T) {
	f := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(f, []byte(`{"auths":{"registry.epitaxy-e2e.svc:5000":{"auth":"cHVsbDpzZWNyZXQ="}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		file, registry, user string
	}{
		{f, "registry.epitaxy-e2e.svc:5000", "pull"},
		{f, "other.example", ""},
		{filepath.Join(t.TempDir(), "absent"), "registry.epitaxy-e2e.svc:5000", ""},
		{"", "registry.epitaxy-e2e.svc:5000", ""},
	} {
		reg, err := name.NewRegistry(tc.registry)
		if err != nil {
			t.Fatal(err)
		}
		a, err := registryAuth(tc.file).Resolve(reg)
		if err != nil {
			t.Fatal(err)
		}
		cfg, err := a.Authorization()
		if err != nil {
			t.Fatal(err)
		}
		if cfg.Username != tc.user {
			t.Errorf("%s %s: got user %q, want %q", tc.file, tc.registry, cfg.Username, tc.user)
		}
	}
}

// tamper changes one byte of each GET response body that match selects.
func tamper(match func([]byte) bool) func(http.Handler) http.Handler {
	return func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, r)
			body := rec.Body.Bytes()
			if r.Method == http.MethodGet && match(body) {
				body[len(body)-2] ^= 1
			}
			for k, v := range rec.Header() {
				w.Header()[k] = v
			}
			w.WriteHeader(rec.Code)
			_, _ = w.Write(body)
		})
	}
}

func counter(t *testing.T, reason string) float64 {
	t.Helper()
	v, err := testutil.GetCounterMetricValue(verificationFailures.WithLabelValues(reason))
	if err != nil {
		t.Fatal(err)
	}
	return v
}
