// SPDX-License-Identifier: Apache-2.0

package rollout

import (
	"bytes"
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/isochore/valence/api/registry"
	v1alpha1 "github.com/isochore/valence/api/v1alpha1"
	"github.com/isochore/valence/internal/tai"
)

const (
	compositeStrategy = "CompositeMLDSA"
	mtcStrategy       = "CompactMerkleTreeCertExperimental"
	// maxNodeLists bounds the credential lists in the PodBindings of one node and policy. A gRPC
	// message of the agent has at most 4 MiB.
	maxNodeLists = 3 << 20
)

// oidMTCProof is id-alg-mtcProof (draft-ietf-plants-merkle-tree-certs-09 section 6.2).
var oidMTCProof = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 67}

// elides reports whether the servers of the policy get a credential list for
// intermediate elision. A Merkle Tree certificate has no intermediate.
func elides(p *v1alpha1.CryptoMigrationPolicy) bool {
	prof := p.Spec.TargetProfile
	return prof.EnableTrustAnchorIdElision && prof.CertificateStrategy != classicalStrategy && prof.CertificateStrategy != mtcStrategy
}

// needsCredentialList reports whether a server of the policy selects its
// certificate by trust anchor ID.
func needsCredentialList(p *v1alpha1.CryptoMigrationPolicy) bool {
	return elides(p) || p.Spec.TargetProfile.CertificateStrategy == mtcStrategy
}

// credentialDelivery fails when no released component between the issuer and
// the TLS server of the policy can carry the credential of the strategy.
func credentialDelivery(p *v1alpha1.CryptoMigrationPolicy, t *target) check {
	prof := p.Spec.TargetProfile
	if p.Spec.CredentialBindings.DeliveryMode == ExistingCertificate && p.Spec.RolloutStrategy.ExecutionMode == Downstream {
		return telemetryVolume(p, t)
	}
	composite := prof.CertificateStrategy == compositeStrategy
	if !composite && !needsCredentialList(p) {
		return notApplicable()
	}
	what := "a credential list with trust anchor IDs"
	if composite {
		what = "a Composite ML-DSA certificate"
	}
	switch {
	case p.Spec.RolloutStrategy.ExecutionMode == Downstream:
		return unsupported("EnvoyCredentialUnsupported", "Envoy cannot serve "+what+"; use a native workload with deliveryMode "+CSI)
	case p.Spec.CredentialBindings.DeliveryMode != CSI:
		return unsupported("DeliveryModeUnsupported", "deliveryMode "+p.Spec.CredentialBindings.DeliveryMode+" cannot deliver "+what+"; use "+CSI)
	}
	if a, _ := registry.AlgorithmByName(prof.TargetSignatureAlgorithm); composite && (a.Composite == nil || !agentComposite(a.Composite.Traditional)) {
		return unsupported("AgentKeyUnsupported", "the credential agent cannot generate a "+prof.TargetSignatureAlgorithm+" key; use a composite with ECDSA P-256, P-384, P-521 or Ed25519")
	}
	return pass("the credential agent delivers " + what + "; no released TLS library uses it, so the workload and its callers need an experimental one")
}

// telemetryVolume finds the Envoy pods that cannot send their access log. An sds volume waits for a
// certificate that no issuer signs, so the agent would never acknowledge a stage.
func telemetryVolume(p *v1alpha1.CryptoMigrationPolicy, t *target) check {
	var missing []string
	for i := range t.pods {
		if !slices.ContainsFunc(t.pods[i].Spec.Volumes, func(v corev1.Volume) bool {
			return v.CSI != nil && v.CSI.Driver == CSIDriver && v.CSI.VolumeAttributes["mode"] == "telemetry" &&
				v.CSI.VolumeAttributes["policy"] == p.Namespace+"/"+p.Name
		}) {
			missing = append(missing, t.pods[i].Name)
		}
	}
	switch {
	case len(t.pods) == 0:
		return unknown("NoPods", "the Gateway has no Envoy pod")
	case len(missing) > 0:
		return fail("TelemetryVolumeMissing", "these Envoy pods have no "+CSIDriver+" volume with mode telemetry and policy "+p.Namespace+"/"+p.Name+
			": "+strings.Join(missing, ", ")+"; set the volume in the EnvoyProxy, and restart the pods")
	}
	return pass("each Envoy pod gets its telemetry client certificate, and the listeners keep their own certificates")
}

// agentComposite reports whether the agent generates composite keys with this traditional component.
func agentComposite(traditional string) bool {
	switch traditional {
	case "ecdsa-p256", "ecdsa-p384", "ecdsa-p521", "ed25519":
		return true
	}
	return false
}

// trustAnchors checks the material that callers and servers need for selection
// by trust anchor ID: the certificate form, the IDs and the trust bundle of the issuer.
func (r *Reconciler) trustAnchors(ctx context.Context, p *v1alpha1.CryptoMigrationPolicy, certs []testCert) check {
	if !needsCredentialList(p) {
		return notApplicable()
	}
	var tc *testCert
	for i := range certs {
		if certs[i].slot == "pqc" && len(certs[i].chain) > 0 {
			tc = &certs[i]
		}
	}
	if tc == nil {
		return unknown(reasonPending, "the PQC test certificate is not issued")
	}
	issuer := p.Spec.CredentialBindings.PqcIssuerRef
	if !elides(p) && !signatureOID(tc.chain[0]).Equal(oidMTCProof) {
		return fail("NotMerkleTreeCertificate", fmt.Sprintf("issuer %s signs with algorithm %v; the strategy needs an issuer of Merkle Tree certificates (%v)", issuer.Name, signatureOID(tc.chain[0]), oidMTCProof))
	}
	if elides(p) {
		if _, err := elisionList(tc.chain, tc.ca); err != nil {
			return fail("TrustAnchorIDMissing", err.Error())
		}
	}
	bundle, err := r.issuerBundle(ctx, p)
	if err != nil {
		return fail("IssuerTrustBundleUnavailable", err.Error())
	}
	if !containsAnchors(bundle, tc.ca) {
		return fail("IssuerTrustBundleMismatch", "status.trustBundle of issuer "+issuer.Name+" lacks the CA of the test certificate")
	}
	return pass("issuer " + issuer.Name + " publishes its trust anchors")
}

func signatureOID(c *x509.Certificate) asn1.ObjectIdentifier {
	var outer struct {
		TBS       asn1.RawValue
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}
	_, _ = asn1.Unmarshal(c.Raw, &outer) // crypto/x509 parsed the same bytes
	return outer.Algorithm.Algorithm
}

func parseCertificates(b []byte) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	for {
		var blk *pem.Block
		if blk, b = pem.Decode(b); blk == nil {
			return out, nil
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
}

// elisionList is the PEM credential list of a server with intermediate elision
// (draft-ietf-tls-trust-anchor-ids-08 section 9.5): for each CA of the chain and
// for the root, the path that ends below that CA, with the trust anchor ID of the CA.
func elisionList(chain []*x509.Certificate, root []byte) ([]byte, error) {
	roots, err := parseCertificates(root)
	if err != nil {
		return nil, fmt.Errorf("parse the root of the issuer: %w", err)
	}
	if len(roots) != 1 {
		return nil, fmt.Errorf("the issuer returns %d root certificates, want 1", len(roots))
	}
	if len(chain) < 2 {
		return nil, errors.New("the chain has no intermediate to elide")
	}
	var out []byte
	var path [][]byte
	for i, ca := range append(chain[1:len(chain):len(chain)], roots[0]) {
		path = append(path, chain[i].Raw)
		id, ok := tai.FromCertificate(ca)
		if !ok {
			return nil, fmt.Errorf("CA certificate %q has no trust anchor ID", ca.Subject)
		}
		out = append(out, tai.PEMWithProperties(tai.Properties(id), path)...)
	}
	return out, nil
}

// issuerBundle reads status.trustBundle of the PQC issuer: the X.509 anchors
// with their IDs, or the Merkle Tree CA with its landmarks. It changes with each
// new intermediate and landmark. The certificates are self-checking, so a copy needs no
// verification here. cert-manager issuers have no such field.
func (r *Reconciler) issuerBundle(ctx context.Context, p *v1alpha1.CryptoMigrationPolicy) ([]byte, error) {
	ref := p.Spec.CredentialBindings.PqcIssuerRef
	if ref == nil || ref.Group == "" || ref.Group == "cert-manager.io" {
		return nil, errors.New("a cert-manager issuer publishes no status.trustBundle")
	}
	m, err := r.Client.RESTMapper().RESTMapping(schema.GroupKind{Group: ref.Group, Kind: ref.Kind})
	if err != nil {
		return nil, fmt.Errorf("find the kind of issuer %s: %w", ref.Name, err)
	}
	key := client.ObjectKey{Name: ref.Name}
	if m.Scope.Name() == meta.RESTScopeNameNamespace {
		key.Namespace = p.Namespace
	}
	issuer := &unstructured.Unstructured{}
	issuer.SetGroupVersionKind(m.GroupVersionKind)
	// An uncached read needs only the verb get on the issuer kind.
	if err := r.APIReader.Get(ctx, key, issuer); err != nil {
		return nil, fmt.Errorf("read the trust bundle of the issuer (the operator needs the verb get on %s): %w", m.Resource.GroupResource(), err)
	}
	bundle, _, _ := unstructured.NestedString(issuer.Object, "status", "trustBundle")
	if strings.TrimSpace(bundle) == "" {
		return nil, fmt.Errorf("issuer %s has no status.trustBundle", ref.Name)
	}
	return []byte(bundle), nil
}

// credentialLists returns the credential list of each pod with an issued PQC
// certificate. A Merkle Tree issuer writes the list to annotation
// <issuer group>/credentials when a landmark contains the certificate.
func (r *Reconciler) credentialLists(ctx context.Context, p *v1alpha1.CryptoMigrationPolicy) (map[string]string, error) {
	if !needsCredentialList(p) || (elides(p) && !PlanFor(p, r.Clock.Now(), r.Gates).Elide) {
		return nil, nil
	}
	requests, err := r.Broker.PQCRequests(ctx, p)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for pod, cr := range requests {
		list := []byte(cr.GetAnnotations()[p.Spec.CredentialBindings.PqcIssuerRef.Group+"/credentials"])
		if elides(p) {
			certificate, _, _ := unstructured.NestedString(cr.Object, "status", "certificate")
			ca, _, _ := unstructured.NestedString(cr.Object, "status", "ca")
			chainPEM, err := base64.StdEncoding.DecodeString(certificate)
			if err != nil {
				continue
			}
			root, err := base64.StdEncoding.DecodeString(ca)
			if err != nil {
				continue
			}
			chain, err := parseCertificates(chainPEM)
			if err == nil {
				list, err = elisionList(chain, root)
			}
			if err != nil {
				// The agent keeps the full chain in tls.crt, so the server works without elision.
				r.Log.Error(err, "no credential list for a pod", "policy", client.ObjectKeyFromObject(p), "podUID", pod)
				continue
			}
		}
		if len(bytes.TrimSpace(list)) > 0 {
			out[pod] = string(list)
		}
	}
	return out, nil
}
