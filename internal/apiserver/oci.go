// SPDX-License-Identifier: Apache-2.0

package apiserver

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"slices"
	"sync/atomic"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
	"golang.org/x/sync/singleflight"
	"k8s.io/klog/v2"
)

// Media and statement types of the publication contract.
const (
	mediaTypeCycloneDX = "application/vnd.cyclonedx+json"
	mediaTypeBundle    = "application/vnd.dev.sigstore.bundle.v0.3+json"
	mediaTypeManifest  = "application/vnd.oci.image.manifest.v1+json"
	mediaTypeIndex     = "application/vnd.oci.image.index.v1+json"
	mediaTypeEmpty     = "application/vnd.oci.empty.v1+json"
	payloadTypeInToto  = "application/vnd.in-toto+json"
)

var (
	predicateTypes = []string{"https://cyclonedx.org/bom", "https://cyclonedx.org/bom/v1"}
	statementTypes = []string{"https://in-toto.io/Statement/v1", "https://in-toto.io/Statement/v0.1"}
)

// Bounds on registry content. The registry is outside the trust boundary.
const (
	maxManifestBytes = 64 << 10
	maxIndexBytes    = 1 << 20
	maxDocumentBytes = 4 << 20
	// The bundle holds the document as the base64 DSSE payload.
	maxBundleBytes      = 6 << 20
	maxReferrers        = 16
	cacheBytes          = 256 << 20
	registryConcurrency = 16
	keyReloadInterval   = 30 * time.Second
)

// loadTimeout bounds one artifact fetch with its attestation. Tests shorten it.
var loadTimeout = 10 * time.Second

// A LoadError is a failure that a retry cannot fix: the registry answered,
// but the content must not be served. Reason is the reason of condition
// Verified=False and the label of the verification failure counter.
type LoadError struct {
	Reason string
	Err    error
}

func (e *LoadError) Error() string { return e.Err.Error() }
func (e *LoadError) Unwrap() error { return e.Err }

func loadErr(reason, format string, args ...any) error {
	return &LoadError{Reason: reason, Err: fmt.Errorf(format, args...)}
}

// Document is a CycloneDX document that passed verification.
type Document struct {
	Raw           []byte
	Workload      string // metadata.component bom-ref
	PostureDigest string
	GeneratedAt   time.Time
	Components    int
}

// Loader fetches CycloneDX artifacts by manifest digest and serves only
// those with an attestation that a key in the key file signed.
type Loader struct {
	keyFile  string
	keyPEM   []byte
	keys     atomic.Pointer[[]crypto.PublicKey]
	auth     registryAuth
	base     http.RoundTripper
	cache    *docCache
	flights  singleflight.Group
	inflight chan struct{}
}

// NewLoader reads the verification keys. authFile is a docker config.json
// file with registry credentials; an empty or missing file means anonymous pull.
func NewLoader(keyFile, authFile string, base http.RoundTripper) (*Loader, error) {
	l := &Loader{
		keyFile:  keyFile,
		auth:     registryAuth(authFile),
		base:     base,
		cache:    newDocCache(cacheBytes),
		inflight: make(chan struct{}, registryConcurrency),
	}
	if err := l.reloadKeys(); err != nil {
		return nil, err
	}
	return l, nil
}

// Run reloads the key file until ctx ends. The kubelet updates a mounted
// ConfigMap in place, so a key rotation needs no restart.
func (l *Loader) Run(ctx context.Context) {
	t := time.NewTicker(keyReloadInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := l.reloadKeys(); err != nil {
				keyReloadFailures.Inc()
				klog.ErrorS(err, "Keep the previous CBOM verification keys", "file", l.keyFile)
			}
		}
	}
}

func (l *Loader) reloadKeys() error {
	b, err := os.ReadFile(l.keyFile)
	if err != nil {
		return fmt.Errorf("read CBOM verification keys: %w", err)
	}
	if bytes.Equal(b, l.keyPEM) {
		return nil
	}
	keys, err := parseKeys(b)
	if err != nil {
		return fmt.Errorf("parse CBOM verification keys in %s: %w", l.keyFile, err)
	}
	l.keyPEM = b
	l.keys.Store(&keys)
	// Cached documents were verified against the old keys.
	l.cache.purge()
	klog.InfoS("Loaded CBOM verification keys", "file", l.keyFile, "keys", len(keys))
	return nil
}

// parseKeys accepts PEM "PUBLIC KEY" blocks with ECDSA P-256 or ML-DSA keys.
func parseKeys(b []byte) ([]crypto.PublicKey, error) {
	var keys []crypto.PublicKey
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			break
		}
		if blk.Type != "PUBLIC KEY" {
			return nil, fmt.Errorf("PEM block %q is not a PUBLIC KEY", blk.Type)
		}
		k, err := x509.ParsePKIXPublicKey(blk.Bytes)
		if err != nil {
			return nil, err
		}
		switch k := k.(type) {
		case *ecdsa.PublicKey:
			if k.Curve != elliptic.P256() {
				return nil, fmt.Errorf("ECDSA key on curve %s, want P-256", k.Curve.Params().Name)
			}
		case *mldsa.PublicKey:
		default:
			return nil, fmt.Errorf("key type %T is not ECDSA P-256 or ML-DSA", k)
		}
		keys = append(keys, k)
	}
	if len(keys) == 0 {
		return nil, errors.New("no PUBLIC KEY block")
	}
	return keys, nil
}

// Load returns the verified document at uri (<repository>@sha256:<hex>).
// The document must describe workload and carry the posture digest posture,
// so a summary cannot point at the signed document of another workload.
func (l *Loader) Load(ctx context.Context, uri, workload, posture string) (*Document, error) {
	d, err := l.load(ctx, uri)
	if err == nil && (d.Workload != workload || d.PostureDigest != posture) {
		err = loadErr("BindingMismatch", "document describes %s with posture digest %s, want %s with %s",
			d.Workload, d.PostureDigest, workload, posture)
		verificationFailures.WithLabelValues("BindingMismatch").Inc()
	}
	if err != nil {
		return nil, fmt.Errorf("CBOM %s: %w", uri, err)
	}
	return d, nil
}

func (l *Loader) load(ctx context.Context, uri string) (*Document, error) {
	ref, err := name.NewDigest(uri, name.StrictValidation)
	if err != nil {
		verificationFailures.WithLabelValues("InvalidReference").Inc()
		return nil, loadErr("InvalidReference", "parse OCI reference: %w", err)
	}
	key := ref.DigestStr()
	if d := l.cache.get(key); d != nil {
		cacheLookups.WithLabelValues("hit").Inc()
		return d, nil
	}
	cacheLookups.WithLabelValues("miss").Inc()
	ch := l.flights.DoChan(key, func() (any, error) {
		// Callers share this fetch, so one canceled request must not fail the others.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), loadTimeout)
		defer cancel()
		select {
		case l.inflight <- struct{}{}:
			defer func() { <-l.inflight }()
		case <-ctx.Done():
			registryErrors.Inc()
			return nil, fmt.Errorf("wait for a registry slot: %w", ctx.Err())
		}
		keys := l.keys.Load()
		d, err := l.fetch(ctx, ref, *keys)
		if le := (*LoadError)(nil); errors.As(err, &le) {
			verificationFailures.WithLabelValues(le.Reason).Inc()
		} else if err != nil {
			registryErrors.Inc()
		}
		if err != nil {
			return nil, err
		}
		if l.keys.Load() == keys {
			l.cache.add(key, d)
		}
		return d, nil
	})
	// A caller stops waiting when its request ends, so a slow registry
	// cannot hold a list request beyond its deadline.
	select {
	case r := <-ch:
		if r.Err != nil {
			return nil, r.Err
		}
		return r.Val.(*Document), nil
	case <-ctx.Done():
		return nil, fmt.Errorf("wait for the registry: %w", ctx.Err())
	}
}

func (l *Loader) fetch(ctx context.Context, ref name.Digest, keys []crypto.PublicKey) (*Document, error) {
	repo := ref.Context()
	auth, err := l.auth.Resolve(repo)
	if err != nil {
		return nil, fmt.Errorf("resolve registry credentials: %w", err)
	}
	rt, err := transport.NewWithContext(ctx, repo.Registry, auth, l.base, []string{repo.Scope(transport.PullScope)})
	if err != nil {
		return nil, fmt.Errorf("connect to registry %s: %w", repo.RegistryStr(), err)
	}
	// Always HTTPS: name.Registry.Scheme picks plain HTTP for private addresses.
	r := registry{client: &http.Client{Transport: rt}, base: "https://" + repo.RegistryStr() + "/v2/" + repo.RepositoryStr()}

	m, err := r.manifest(ctx, ref.DigestStr())
	if err != nil {
		return nil, err
	}
	if m.ArtifactType != mediaTypeCycloneDX || len(m.Layers) != 1 || m.Layers[0].MediaType != mediaTypeCycloneDX {
		return nil, loadErr("InvalidManifest", "manifest is not a CycloneDX artifact: artifactType %q with %d layers", m.ArtifactType, len(m.Layers))
	}
	if err := r.verifyAttestation(ctx, ref, keys); err != nil {
		return nil, err
	}
	raw, err := r.blob(ctx, m.Layers[0], maxDocumentBytes)
	if err != nil {
		return nil, err
	}
	return parseDocument(raw)
}

type registry struct {
	client *http.Client
	base   string
}

// get returns at most limit bytes of the response body.
func (r registry) get(ctx context.Context, path, accept string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.base+path, nil)
	if err != nil {
		return nil, err
	}
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	resp, err := r.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return nil, loadErr("NotFound", "GET %s: not found", path)
	}
	if err := transport.CheckError(resp, http.StatusOK); err != nil {
		return nil, err
	}
	if resp.ContentLength > limit {
		return nil, loadErr("TooLarge", "GET %s: %d bytes exceed the limit of %d", path, resp.ContentLength, limit)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", path, err)
	}
	if int64(len(b)) > limit {
		return nil, loadErr("TooLarge", "GET %s: body exceeds the limit of %d bytes", path, limit)
	}
	return b, nil
}

func (r registry) manifest(ctx context.Context, digest string) (*v1.Manifest, error) {
	b, err := r.get(ctx, "/manifests/"+digest, mediaTypeManifest, maxManifestBytes)
	if err != nil {
		return nil, err
	}
	if err := checkDigest(b, digest); err != nil {
		return nil, err
	}
	var m v1.Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, loadErr("InvalidManifest", "manifest %s: %w", digest, err)
	}
	if m.MediaType != mediaTypeManifest {
		return nil, loadErr("InvalidManifest", "manifest %s has media type %q, want %q", digest, m.MediaType, mediaTypeManifest)
	}
	return &m, nil
}

func (r registry) blob(ctx context.Context, d v1.Descriptor, limit int64) ([]byte, error) {
	if d.Size > limit {
		return nil, loadErr("TooLarge", "blob %s has %d bytes, the limit is %d", d.Digest, d.Size, limit)
	}
	b, err := r.get(ctx, "/blobs/"+d.Digest.String(), "", limit)
	if err != nil {
		return nil, err
	}
	if int64(len(b)) != d.Size {
		return nil, loadErr("DigestMismatch", "blob %s has %d bytes, the descriptor says %d", d.Digest, len(b), d.Size)
	}
	return b, checkDigest(b, d.Digest.String())
}

func checkDigest(b []byte, digest string) error {
	sum := sha256.Sum256(b)
	if got := "sha256:" + hex.EncodeToString(sum[:]); got != digest {
		return loadErr("DigestMismatch", "content has digest %s, want %s", got, digest)
	}
	return nil
}

// referrers uses the OCI 1.1 referrers API, and the referrers tag schema
// when the registry does not support the API.
func (r registry) referrers(ctx context.Context, subject name.Digest) ([]v1.Descriptor, error) {
	b, err := r.get(ctx, "/referrers/"+subject.DigestStr()+"?artifactType="+url.QueryEscape(mediaTypeBundle), mediaTypeIndex, maxIndexBytes)
	if isNotFound(err) {
		b, err = r.get(ctx, "/manifests/sha256-"+subject.DigestStr()[len("sha256:"):], mediaTypeIndex, maxIndexBytes)
		if isNotFound(err) {
			return nil, nil
		}
	}
	if err != nil {
		return nil, err
	}
	var idx v1.IndexManifest
	if err := json.Unmarshal(b, &idx); err != nil {
		return nil, loadErr("InvalidAttestation", "referrers of %s: %w", subject.DigestStr(), err)
	}
	return idx.Manifests, nil
}

func isNotFound(err error) bool {
	var le *LoadError
	return errors.As(err, &le) && le.Reason == "NotFound"
}

// verifyAttestation succeeds when one referrer of subject is a bundle that
// verifies. It checks each referrer manifest itself, because a registry may
// ignore the artifactType filter or report another artifactType in the index.
func (r registry) verifyAttestation(ctx context.Context, subject name.Digest, keys []crypto.PublicKey) error {
	refs, err := r.referrers(ctx, subject)
	if err != nil {
		return err
	}
	failure := loadErr("NoAttestation", "no %s referrer", mediaTypeBundle)
	for _, d := range refs[:min(len(refs), maxReferrers)] {
		m, err := r.manifest(ctx, d.Digest.String())
		if err != nil {
			return err
		}
		if m.ArtifactType != mediaTypeBundle {
			continue
		}
		err = r.verifyReferrer(ctx, m, subject.DigestStr(), keys)
		if err == nil {
			return nil
		}
		if le := (*LoadError)(nil); !errors.As(err, &le) {
			return err
		}
		failure = fmt.Errorf("attestation %s: %w", d.Digest, err)
	}
	return failure
}

func (r registry) verifyReferrer(ctx context.Context, m *v1.Manifest, subject string, keys []crypto.PublicKey) error {
	if m.Subject == nil || m.Subject.Digest.String() != subject {
		return loadErr("InvalidAttestation", "referrer manifest does not have subject %s", subject)
	}
	if len(m.Layers) != 1 || m.Layers[0].MediaType != mediaTypeBundle {
		return loadErr("InvalidAttestation", "referrer manifest does not have a single %s layer", mediaTypeBundle)
	}
	b, err := r.blob(ctx, m.Layers[0], maxBundleBytes)
	if err != nil {
		return err
	}
	return verifyBundle(b, subject, keys)
}

// verifyBundle checks a Sigstore bundle v0.3 with a DSSE envelope that holds
// an in-toto statement about subject.
func verifyBundle(b []byte, subject string, keys []crypto.PublicKey) error {
	var bundle struct {
		MediaType string `json:"mediaType"`
		DSSE      *struct {
			Payload     []byte          `json:"payload"`
			PayloadType string          `json:"payloadType"`
			Signatures  []dsseSignature `json:"signatures"`
		} `json:"dsseEnvelope"`
	}
	if err := json.Unmarshal(b, &bundle); err != nil {
		return loadErr("InvalidAttestation", "bundle: %w", err)
	}
	if bundle.MediaType != mediaTypeBundle || bundle.DSSE == nil || bundle.DSSE.PayloadType != payloadTypeInToto {
		return loadErr("InvalidAttestation", "bundle is not a %s DSSE envelope with payload type %s", mediaTypeBundle, payloadTypeInToto)
	}
	env := bundle.DSSE
	pae := fmt.Appendf(nil, "DSSEv1 %d %s %d %s", len(env.PayloadType), env.PayloadType, len(env.Payload), env.Payload)
	if !verifiedByAny(keys, pae, env.Signatures) {
		return loadErr("SignatureNotVerified", "no DSSE signature verifies with a CBOM verification key")
	}
	var st struct {
		Type          string `json:"_type"`
		PredicateType string `json:"predicateType"`
		Subject       []struct {
			Digest map[string]string `json:"digest"`
		} `json:"subject"`
	}
	if err := json.Unmarshal(env.Payload, &st); err != nil {
		return loadErr("InvalidAttestation", "in-toto statement: %w", err)
	}
	if !slices.Contains(statementTypes, st.Type) || !slices.Contains(predicateTypes, st.PredicateType) {
		return loadErr("InvalidAttestation", "statement type %q with predicate type %q is not a CycloneDX attestation", st.Type, st.PredicateType)
	}
	for _, s := range st.Subject {
		if "sha256:"+s.Digest["sha256"] == subject {
			return nil
		}
	}
	return loadErr("InvalidAttestation", "statement has no subject with digest %s", subject)
}

func verifiedByAny(keys []crypto.PublicKey, msg []byte, sigs []dsseSignature) bool {
	for _, s := range sigs {
		for _, k := range keys {
			if verifySignature(k, msg, s.Sig) {
				return true
			}
		}
	}
	return false
}

type dsseSignature struct {
	Sig []byte `json:"sig"`
}

func verifySignature(key crypto.PublicKey, msg, sig []byte) bool {
	switch k := key.(type) {
	case *ecdsa.PublicKey:
		h := sha256.Sum256(msg)
		return ecdsa.VerifyASN1(k, h[:], sig)
	case *mldsa.PublicKey:
		return mldsa.Verify(k, msg, sig, nil) == nil
	}
	return false
}

func parseDocument(raw []byte) (*Document, error) {
	var bom struct {
		BomFormat   string `json:"bomFormat"`
		SpecVersion string `json:"specVersion"`
		Metadata    struct {
			Timestamp time.Time `json:"timestamp"`
			Component struct {
				BomRef     string `json:"bom-ref"`
				Properties []struct {
					Name  string `json:"name"`
					Value string `json:"value"`
				} `json:"properties"`
			} `json:"component"`
		} `json:"metadata"`
		Components []json.RawMessage `json:"components"`
	}
	if err := json.Unmarshal(raw, &bom); err != nil {
		return nil, loadErr("InvalidDocument", "CycloneDX document: %w", err)
	}
	if bom.BomFormat != "CycloneDX" || bom.SpecVersion != "1.7" {
		return nil, loadErr("InvalidDocument", "document has bomFormat %q and specVersion %q, want CycloneDX 1.7", bom.BomFormat, bom.SpecVersion)
	}
	d := &Document{
		Raw:         raw,
		Workload:    bom.Metadata.Component.BomRef,
		GeneratedAt: bom.Metadata.Timestamp,
		Components:  len(bom.Components),
	}
	for _, p := range bom.Metadata.Component.Properties {
		if p.Name == "valence:posture:digest" {
			d.PostureDigest = p.Value
		}
	}
	if d.Workload == "" || d.PostureDigest == "" || d.GeneratedAt.IsZero() {
		return nil, loadErr("InvalidDocument", "document has no metadata.timestamp, metadata.component bom-ref or valence:posture:digest property")
	}
	return d, nil
}

// registryAuth is a docker config.json file, as in a kubernetes.io/dockerconfigjson
// Secret. It is read on each fetch, so a rotated Secret takes effect without a restart.
type registryAuth string

func (f registryAuth) Resolve(r authn.Resource) (authn.Authenticator, error) {
	if f == "" {
		return authn.Anonymous, nil
	}
	b, err := os.ReadFile(string(f))
	if errors.Is(err, fs.ErrNotExist) {
		return authn.Anonymous, nil
	}
	if err != nil {
		return nil, err
	}
	var cfg struct {
		Auths map[string]authn.AuthConfig `json:"auths"`
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		return nil, fmt.Errorf("parse %s: %w", f, err)
	}
	for _, k := range []string{r.RegistryStr(), "https://" + r.RegistryStr()} {
		if a, ok := cfg.Auths[k]; ok {
			return authn.FromConfig(a), nil
		}
	}
	return authn.Anonymous, nil
}
