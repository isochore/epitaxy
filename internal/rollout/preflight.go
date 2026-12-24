// SPDX-License-Identifier: Apache-2.0

package rollout

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	autoscalingv2 "k8s.io/api/autoscaling/v2"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gwapiv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/isochore/valence/api/registry"
	v1alpha1 "github.com/isochore/valence/api/v1alpha1"
	"github.com/isochore/valence/internal/agentsync"
	"github.com/isochore/valence/internal/composite"
	"github.com/isochore/valence/internal/featuregate"
	"github.com/isochore/valence/internal/runtimegroups"
)

// PreFlight checks. Each is condition PreFlight<Name>.
var preflightChecks = []string{
	"PathMss", "DataPlaneGroups", "ClientAddress", "CredentialDelivery", "CertificateIssuance", "TrustAnchors", "KeyUsage", "QuicAmplification",
	"EnvoyPatchPolicyProgrammed", "SdsSecretReference", "CredentialReload", "RuntimeGroups",
	"ReplicaScaling", "KernelGuard", "FeatureGates",
}

// The checks that PurePQCCanary needs again at TrustSync exit.
var pqcChecks = []string{"CredentialDelivery", "CertificateIssuance", "TrustAnchors", "KeyUsage", "QuicAmplification"}

const (
	reasonPassed        = "Passed"
	reasonNotApplicable = "NotApplicable"
	reasonPending       = "Pending"
)

type check struct {
	status metav1.ConditionStatus
	reason string
	msg    string
	// hard stops the policy also when requirePreFlightChecks is false: the policy cannot work as written.
	hard bool
}

func pass(msg string) check {
	return check{status: metav1.ConditionTrue, reason: reasonPassed, msg: msg}
}

func notApplicable() check {
	return check{status: metav1.ConditionTrue, reason: reasonNotApplicable, msg: "the check does not apply to this policy"}
}
func fail(r, msg string) check { return check{status: metav1.ConditionFalse, reason: r, msg: msg} }
func unsupported(r, msg string) check {
	return check{status: metav1.ConditionFalse, reason: r, msg: msg, hard: true}
}

func unknown(r, msg string) check {
	return check{status: metav1.ConditionUnknown, reason: r, msg: msg}
}

// testCert is the PreFlight test certificate of one slot.
type testCert struct {
	slot  string
	chain []*x509.Certificate
	ca    []byte
	state check
}

// preflight evaluates the checks into st. names limits the evaluation; nil evaluates all.
func (r *Reconciler) preflight(ctx context.Context, p *v1alpha1.CryptoMigrationPolicy, st *v1alpha1.CryptoMigrationPolicyStatus, t *target,
	wcs *v1alpha1.WorkloadCryptoSummary, eppProgrammed bool, eppMsg string, now time.Time, names []string,
) (map[string]check, []testCert, error) {
	certs, err := r.testCertificates(ctx, p, t)
	if err != nil {
		return nil, nil, err
	}
	mode, delivery := p.Spec.RolloutStrategy.ExecutionMode, p.Spec.CredentialBindings.DeliveryMode
	results := map[string]check{}
	for _, name := range preflightChecks {
		if names != nil && !slices.Contains(names, name) {
			continue
		}
		var c check
		switch name {
		case "PathMss":
			c = r.pathMss(wcs)
		case "DataPlaneGroups":
			c = dataPlaneGroups(p)
		case "ClientAddress":
			c = clientAddress(t.proxyProtocol)
			if mode != Downstream {
				c = notApplicable()
			}
		case "CredentialDelivery":
			c = credentialDelivery(p, t)
		case "CertificateIssuance":
			c = issuance(certs)
		case "TrustAnchors":
			c = r.trustAnchors(ctx, p, certs)
		case "KeyUsage":
			c = keyUsage(p, certs)
		case "QuicAmplification":
			c = quicAmplification(p, wcs, certs)
		case "EnvoyPatchPolicyProgrammed":
			switch {
			case mode != Downstream:
				c = notApplicable()
			case eppProgrammed:
				c = pass("the patch at weight 0 is accepted and programmed")
			default:
				c = fail("NotProgrammed", eppMsg)
			}
		case "SdsSecretReference":
			c = sdsSecretReference(p, t)
		case "CredentialReload":
			c = notApplicable()
			if delivery == CSI {
				c = r.credentialReload(p, st, t)
			}
		case "RuntimeGroups":
			c = runtimeGroups(p, t)
		case "ReplicaScaling":
			c, err = r.replicaScaling(ctx, p, t)
			if err != nil {
				return nil, nil, err
			}
		case "KernelGuard":
			c = kernelGuard(p, wcs)
		case "FeatureGates":
			c, err = r.featureGates(ctx, p)
			if err != nil {
				return nil, nil, err
			}
		}
		results[name] = c
		setCheck(p, now, "PreFlight"+name, c)
	}
	return results, certs, nil
}

func allTrue(results map[string]check, names []string) bool {
	for _, n := range names {
		if results[n].status != metav1.ConditionTrue {
			return false
		}
	}
	return true
}

// clientAddress fails for a listener that accepts the PROXY protocol. Envoy
// then hashes the client address of the header, but the probe sees the address
// of the load balancer, so it counts a connection in the wrong cohort. The
// proxy logs cannot replace the probe: a failed TLS handshake writes no record.
func clientAddress(proxyProtocol string) check {
	if proxyProtocol == "" {
		return pass("the probe and Envoy see the same client address")
	}
	return unsupported(ReasonProxyProtocol, "ClientTrafficPolicy "+proxyProtocol+" turns on the PROXY protocol, so the probe cannot assign connections to the cohorts that Envoy selects; "+
		"turn it off and preserve the client address with externalTrafficPolicy Local or a load balancer that keeps the source address")
}

// pathMss reads the engine evidence: the 1st percentile
// of the caller MSS and the retransmitted segments per handshake.
func (r *Reconciler) pathMss(wcs *v1alpha1.WorkloadCryptoSummary) check {
	if wcs == nil || wcs.Status.PathMssP1Bytes == 0 {
		return unknown("NoTelemetry", "the WorkloadCryptoSummary reports no caller MSS yet")
	}
	st := wcs.Status
	if st.PathMssP1Bytes < r.MinMSS {
		return fail("PathMssBelowMinimum", fmt.Sprintf("1st percentile of the caller MSS %d is below %d", st.PathMssP1Bytes, r.MinMSS))
	}
	if st.HandshakeRetransPerMille > r.MaxRetransPerMille {
		return fail("HandshakeRetransmissions", fmt.Sprintf("%d retransmitted segments per 1,000 handshakes, above %d", st.HandshakeRetransPerMille, r.MaxRetransPerMille))
	}
	return pass(fmt.Sprintf("caller MSS p1 %d, %d retransmitted segments per 1,000 handshakes", st.PathMssP1Bytes, st.HandshakeRetransPerMille))
}

// credentialReload reads the CredentialReload reports that the agents send
// after the PreFlight directive: every pod of the policy
// must open its rotated tls.crt.
func (r *Reconciler) credentialReload(p *v1alpha1.CryptoMigrationPolicy, st *v1alpha1.CryptoMigrationPolicyStatus, t *target) check {
	reports := r.Agents.CredentialReloads(client.ObjectKeyFromObject(p))
	var failed, missing []string
	n := 0
	for _, pod := range t.pods {
		if pod.Spec.NodeName == "" {
			continue
		}
		n++
		rep := reports[string(pod.UID)]
		switch {
		case rep == nil || int64(rep.GetGeneration()) < st.StageGeneration:
			missing = append(missing, pod.Name)
		case rep.GetOpenedAt() == nil:
			failed = append(failed, pod.Name)
		}
	}
	switch {
	case len(failed) > 0:
		return fail("CredentialNotReloaded", "no process opened the rotated tls.crt within 5 min in pods "+strings.Join(failed, ", "))
	case len(missing) > 0:
		return unknown(reasonPending, "no CredentialReload report from pods "+strings.Join(missing, ", "))
	case n == 0:
		return unknown("NoPods", "the policy has no scheduled pod")
	}
	return pass(fmt.Sprintf("all %d pods opened the rotated certificate", n))
}

// kernelGuard reads the probe self-test results that the engine collects for the nodes of the workload.
func kernelGuard(p *v1alpha1.CryptoMigrationPolicy, wcs *v1alpha1.WorkloadCryptoSummary) check {
	if p.Spec.DowngradeProtection.Mode != "SocketReset" {
		return notApplicable()
	}
	if p.Spec.RolloutStrategy.ExecutionMode == Downstream {
		return unsupported("SocketResetNeedsNativePods", "the kernel guard covers a whole pod, and an Envoy pod also serves listeners outside the policy; set downgradeProtection.mode ProxyReject")
	}
	if wcs == nil || wcs.Status.KernelGuard == nil {
		return unknown("NoTelemetry", "the WorkloadCryptoSummary reports no kernel guard self-test yet")
	}
	kg := wcs.Status.KernelGuard
	switch {
	case len(kg.FailedNodes) > 0:
		return fail("KernelGuardUnsupported", "the kernel guard self-test failed on "+strings.Join(kg.FailedNodes, ", "))
	case len(kg.UnreportedNodes) > 0:
		return unknown("NodesNotReported", "no kernel guard self-test result from "+strings.Join(kg.UnreportedNodes, ", "))
	case kg.PassedNodes == 0:
		return unknown("NoTelemetry", "no node reports a kernel guard self-test")
	}
	return pass(fmt.Sprintf("the self-test passed on %d nodes", kg.PassedNodes))
}

// ObservedPqcRatio formats the share of server handshakes with a post-quantum group.
func ObservedPqcRatio(c *v1alpha1.GroupClassCounts) string {
	if c == nil {
		return ""
	}
	total := c.Classical + c.ObsoleteDraft + c.HybridMLKEM + c.PureMLKEM
	if total == 0 {
		return ""
	}
	return fmt.Sprintf("%.3f", float64(c.HybridMLKEM+c.PureMLKEM)/float64(total))
}

func dataPlaneGroups(p *v1alpha1.CryptoMigrationPolicy) check {
	prof := p.Spec.TargetProfile
	if p.Spec.RolloutStrategy.ExecutionMode != Downstream {
		return pass("the pod webhook programs the runtime groups")
	}
	all, _ := envoyGroups(prof.PreferredTlsGroups)
	if prof.Fips140ComplianceMode == "StrictSp80056C" {
		for _, n := range all {
			if g, _ := registry.GroupByEnvoyName(n); g.Codepoint == 0x11EB || g.Codepoint == 0x11ED {
				return pass("Envoy offers " + n)
			}
		}
		return fail("FipsGroupUnavailable", "Envoy offers neither SecP256r1MLKEM768 nor SecP384r1MLKEM1024")
	}
	if len(all) == 0 {
		return fail("NoSupportedGroup", "Envoy offers none of preferredTlsGroups")
	}
	return pass("Envoy offers " + strings.Join(all, ", "))
}

func sdsSecretReference(p *v1alpha1.CryptoMigrationPolicy, t *target) check {
	if p.Spec.RolloutStrategy.ExecutionMode != Downstream {
		return notApplicable()
	}
	if m := p.Spec.CredentialBindings.DeliveryMode; m != EnvoySds && m != ExistingCertificate {
		return fail("DeliveryModeUnsupported", Downstream+" needs deliveryMode EnvoySds or ExistingCertificate")
	}
	for _, l := range t.targets {
		if len(l.TLS.CertificateRefs) == 0 {
			return fail("NoCertificateRef", "listener "+string(l.Name)+" has no certificateRefs")
		}
		if !listenerCondition(t.gateway, l.Name, gwapiv1.ListenerConditionResolvedRefs) {
			return fail("RefsNotResolved", "listener "+string(l.Name)+" does not report ResolvedRefs=True")
		}
	}
	return pass("each listener references its certificate and reports ResolvedRefs=True")
}

// runtimeGroups fails when the pod template or a running pod of the target
// turns off the preferred post-quantum groups of a runtime.
func runtimeGroups(p *v1alpha1.CryptoMigrationPolicy, t *target) check {
	if t.deployment == nil {
		return notApplicable()
	}
	preferred := p.Spec.TargetProfile.PreferredTlsGroups
	if msg, off := runtimegroups.Disabled(t.deployment.Spec.Template.Spec.Containers, preferred); off {
		return fail("RuntimeGroupsDisabled", msg)
	}
	for i := range t.pods {
		if msg, off := runtimegroups.Disabled(t.pods[i].Spec.Containers, preferred); off {
			return fail("RuntimeGroupsDisabled", "pod "+t.pods[i].Name+": "+msg)
		}
	}
	return pass(fmt.Sprintf("no container of the template or of %d pods disables a preferred group", len(t.pods)))
}

func (r *Reconciler) replicaScaling(ctx context.Context, p *v1alpha1.CryptoMigrationPolicy, t *target) (check, error) {
	// UpstreamBackendWeighted leaves the target replicas alone, so an autoscaler keeps working.
	if p.Spec.RolloutStrategy.ExecutionMode != Replica {
		return notApplicable(), nil
	}
	var hpas autoscalingv2.HorizontalPodAutoscalerList
	if err := r.Client.List(ctx, &hpas, client.InNamespace(p.Namespace)); err != nil {
		return check{}, fmt.Errorf("list HorizontalPodAutoscalers: %w", err)
	}
	for _, h := range hpas.Items {
		if ref := h.Spec.ScaleTargetRef; ref.Kind == "Deployment" && ref.Name == t.deployment.Name {
			return fail("ReplicaCanaryHPAConflict", "HorizontalPodAutoscaler "+h.Name+" scales the target"), nil
		}
	}
	return pass("no HorizontalPodAutoscaler scales the target"), nil
}

// RequiredGates returns the feature gates that the policy needs.
func RequiredGates(p *v1alpha1.CryptoMigrationPolicy) []string {
	prof := p.Spec.TargetProfile
	var gates []string
	switch prof.CertificateStrategy {
	case "CompositeMLDSA":
		gates = append(gates, featuregate.CompositeMLDSA)
	case "CompactMerkleTreeCertExperimental":
		gates = append(gates, featuregate.MerkleTreeCertificates)
	}
	if elides(p) {
		gates = append(gates, featuregate.TrustAnchorIDs)
	}
	if _, mldsaAlg := agentsync.MLDSAParameters(prof.TargetSignatureAlgorithm); mldsaAlg && prof.CertificateStrategy != classicalStrategy {
		if p.Spec.RolloutStrategy.ExecutionMode == Downstream {
			gates = append(gates, featuregate.EnvoyMLDSACertificates)
		}
		if p.Spec.CredentialBindings.DeliveryMode == PCR {
			gates = append(gates, featuregate.PodCertificateMLDSA)
		}
	}
	return gates
}

func (r *Reconciler) featureGates(ctx context.Context, p *v1alpha1.CryptoMigrationPolicy) (check, error) {
	var missing []string
	required := RequiredGates(p)
	for _, g := range required {
		if !r.Gates.Enabled(g) {
			missing = append(missing, g)
		}
	}
	if len(missing) > 0 {
		return unsupported("FeatureGateDisabled", "enable --feature-gates "+strings.Join(missing, "=true,")+"=true"), nil
	}
	if slices.Contains(required, featuregate.PodCertificateMLDSA) {
		keyType := strings.ReplaceAll(p.Spec.TargetProfile.TargetSignatureAlgorithm, "-", "")
		ok, err := r.PodKeyType(ctx, keyType)
		if err != nil {
			return check{}, err
		}
		if !ok {
			return unsupported("PodCertificateKeyUnsupported", "the API server rejects podCertificate key type "+keyType+
				": enable the Kubernetes feature gate PodCertificateMLDSA (1.38 or later) on the kube-apiserver and the kubelets, then restart valence-operator"), nil
		}
	}
	return pass("the strategy has its gates"), nil
}

func issuance(certs []testCert) check {
	if len(certs) == 0 {
		return notApplicable()
	}
	var msgs []string
	for _, c := range certs {
		if c.state.status != metav1.ConditionTrue {
			return c.state
		}
		msgs = append(msgs, c.slot+": "+c.state.msg)
	}
	return pass(strings.Join(msgs, "; "))
}

// keyUsage applies RFC 9881 and RFC 10073 section 5.2 to the PQC test certificate.
func keyUsage(p *v1alpha1.CryptoMigrationPolicy, certs []testCert) check {
	for _, c := range certs {
		if c.slot != "pqc" {
			continue
		}
		if c.state.status != metav1.ConditionTrue || len(c.chain) == 0 {
			return unknown(reasonPending, "the PQC test certificate is not issued")
		}
		return checkLeafKeyUsage(c.chain[0], p.Spec.TargetProfile.TargetSignatureAlgorithm)
	}
	return notApplicable()
}

var oidKeyUsage = asn1.ObjectIdentifier{2, 5, 29, 15}

func checkLeafKeyUsage(leaf *x509.Certificate, alg string) check {
	want, ok := registry.AlgorithmByName(alg)
	if !ok || want.OID == "" {
		return fail("UnknownAlgorithm", "targetSignatureAlgorithm "+alg+" is not in the registry")
	}
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(leaf.RawSubjectPublicKeyInfo, &spki); err != nil || spki.Algorithm.Algorithm.String() != want.OID {
		return fail("WrongKeyAlgorithm", fmt.Sprintf("the test certificate key is %v, want %s (%s)", spki.Algorithm.Algorithm, alg, want.OID))
	}
	present := slices.ContainsFunc(leaf.Extensions, func(e pkix.Extension) bool { return e.Id.Equal(oidKeyUsage) })
	if !present {
		return pass("no keyUsage extension")
	}
	if ku := leaf.KeyUsage & composite.ForbiddenKeyUsage; ku != 0 {
		return fail("ForbiddenKeyUsage", fmt.Sprintf("keyUsage asserts forbidden bits %#x", int(ku)))
	}
	if leaf.KeyUsage&composite.RequiredKeyUsage == 0 {
		return fail("MissingKeyUsage", "keyUsage asserts none of digitalSignature, nonRepudiation, keyCertSign or cRLSign")
	}
	return pass(fmt.Sprintf("keyUsage %#x", int(leaf.KeyUsage)))
}

// quicAmplification checks that the canary chain fits the RFC 9000 section 8 limit for one 1,200-byte Initial.
// Elision does not change the result: a caller without trust anchor IDs gets the complete chain.
func quicAmplification(p *v1alpha1.CryptoMigrationPolicy, wcs *v1alpha1.WorkloadCryptoSummary, certs []testCert) check {
	if wcs == nil || !wcs.Status.HasQuicListener || p.Spec.CredentialBindings.DeliveryMode == ExistingCertificate {
		return notApplicable()
	}
	// Clients with an address validation token skip Retry, so 90 percent counts as a listener that sends Retry.
	if st := wcs.Status; st.QuicServerHandshakes > 0 && st.QuicRetries*10 >= st.QuicServerHandshakes*9 {
		return pass(fmt.Sprintf("the listener sent Retry for %d of %d QUIC handshakes", st.QuicRetries, st.QuicServerHandshakes))
	}
	slot := "classical"
	if p.Spec.TargetProfile.CertificateStrategy != classicalStrategy {
		slot = "pqc"
	}
	for _, c := range certs {
		if c.slot != slot {
			continue
		}
		if c.state.status != metav1.ConditionTrue {
			return unknown(reasonPending, "the test certificate is not issued")
		}
		size := 1500 + signatureSize(c.chain[0])
		for _, cert := range c.chain {
			size += len(cert.Raw)
		}
		if size > 3600 {
			return fail("AmplificationLimitExceeded", fmt.Sprintf("chain, CertificateVerify and 1,500 bytes need %d bytes, above 3,600", size))
		}
		return pass(fmt.Sprintf("%d bytes", size))
	}
	return unknown(reasonPending, "no test certificate for slot "+slot)
}

func signatureSize(leaf *x509.Certificate) int {
	switch k := leaf.PublicKey.(type) {
	case *mldsa.PublicKey:
		return k.Parameters().SignatureSize()
	case *ecdsa.PublicKey:
		return 2*((k.Curve.Params().BitSize+7)/8) + 9
	}
	return 4627 + 141 // the largest ML-DSA signature and a P-521 signature, for composite keys
}

// testCertificates creates one test CertificateRequest per slot and reads its result.
func (r *Reconciler) testCertificates(ctx context.Context, p *v1alpha1.CryptoMigrationPolicy, t *target) ([]testCert, error) {
	cb := p.Spec.CredentialBindings
	if cb.DeliveryMode == ExistingCertificate {
		return nil, nil
	}
	slots := []struct {
		name string
		ref  *v1alpha1.ExternalIssuerReference
		alg  string
	}{{"classical", cb.ClassicalFallbackIssuerRef, "ECDSA-P256"}}
	if p.Spec.TargetProfile.CertificateStrategy != classicalStrategy {
		slots = append(slots, struct {
			name string
			ref  *v1alpha1.ExternalIssuerReference
			alg  string
		}{"pqc", cb.PqcIssuerRef, p.Spec.TargetProfile.TargetSignatureAlgorithm})
	}
	pod := representativePod(t)
	var out []testCert
	for _, s := range slots {
		tc := testCert{slot: s.name}
		switch {
		case s.ref == nil:
			tc.state = fail("IssuerMissing", "no issuer reference for slot "+s.name)
		case pod == nil:
			tc.state = unknown("NoPods", "the target has no pod to derive identities from")
		default:
			var err error
			tc, err = r.testCertificate(ctx, p, pod, s.name, s.ref, s.alg)
			if err != nil {
				return nil, err
			}
		}
		out = append(out, tc)
	}
	return out, nil
}

func representativePod(t *target) *corev1.Pod {
	if t.deployment != nil {
		tpl := t.deployment.Spec.Template
		return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: t.deployment.Namespace, Labels: tpl.Labels}, Spec: tpl.Spec}
	}
	if len(t.pods) > 0 {
		return &t.pods[0]
	}
	return nil
}

func (r *Reconciler) testCertificate(ctx context.Context, p *v1alpha1.CryptoMigrationPolicy, pod *corev1.Pod, slot string, ref *v1alpha1.ExternalIssuerReference, alg string) (testCert, error) {
	tc := testCert{slot: slot}
	id, err := r.Broker.Identities(ctx, p, pod)
	if err != nil {
		return tc, err
	}
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "%s\x00%s\x00%s\x00%s\x00%s\x00%s\x00%s\x00%v", p.UID, slot, ref.Name, ref.Kind, ref.Group, alg, id.URI, id.DNS)
	name := "valence-preflight-" + hex.EncodeToString(h.Sum(nil))[:20]
	cr := &unstructured.Unstructured{}
	cr.SetGroupVersionKind(agentsync.CertificateRequestGVK)
	err = r.Client.Get(ctx, client.ObjectKey{Namespace: p.Namespace, Name: name}, cr)
	if client.IgnoreNotFound(err) != nil {
		return tc, fmt.Errorf("get test CertificateRequest: %w", err)
	}
	if err != nil {
		key, err := testKey(alg)
		if err != nil {
			tc.state = unknown("UnsupportedAlgorithm", err.Error())
			return tc, nil
		}
		u, _ := url.Parse(id.URI)
		tmpl := &x509.CertificateRequest{URIs: []*url.URL{u}, DNSNames: id.DNS}
		var der []byte
		if k, ok := key.(*composite.PrivateKey); ok {
			der, err = composite.CreateRequest(k, tmpl)
		} else {
			der, err = x509.CreateCertificateRequest(rand.Reader, tmpl, key)
		}
		if err != nil {
			return tc, fmt.Errorf("create test CSR: %w", err)
		}
		cr = &unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{
			"request":   base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})),
			"issuerRef": agentsync.IssuerRefObject(ref),
			"duration":  "1h",
			"usages":    []any{"digital signature", "server auth", "client auth"},
		}}}
		cr.SetGroupVersionKind(agentsync.CertificateRequestGVK)
		cr.SetNamespace(p.Namespace)
		cr.SetName(name)
		cr.SetAnnotations(map[string]string{"valence.isochore.github.io/policy": p.Namespace + "/" + p.Name, "valence.isochore.github.io/slot": slot})
		cr.SetOwnerReferences([]metav1.OwnerReference{ownerRef(p)})
		err = r.Client.Create(ctx, cr)
		switch {
		case err != nil && strings.Contains(err.Error(), "algorithm unimplemented"):
			// The cert-manager v1.22 webhook checks every CSR with crypto/x509, whatever the issuer.
			tc.state = fail("CompositeRequestRejected", "the cert-manager webhook cannot verify the "+alg+" CSR and rejects it: "+err.Error()+
				"; until cert-manager supports RFC 10073, turn its validation off for this namespace: kubectl label namespace "+p.Namespace+" cert-manager.io/disable-validation=true")
			return tc, nil
		case apierrors.IsInvalid(err) || apierrors.IsForbidden(err) || apierrors.IsBadRequest(err):
			tc.state = fail("IssuanceFailed", err.Error())
			return tc, nil
		case err != nil:
			return tc, fmt.Errorf("create test CertificateRequest: %w", err)
		}
	}
	done, chainPEM, ca, err := agentsync.CertificateRequestResult(cr)
	switch {
	case !done:
		tc.state = unknown(reasonPending, "test CertificateRequest "+name+" is pending; for an external issuer, the cert-manager approver needs the verb approve on the signer of the issuer")
		return tc, nil
	case err != nil:
		tc.state = fail("IssuanceFailed", err.Error())
		return tc, nil
	}
	if tc.chain, err = parseCertificates(chainPEM); err != nil {
		tc.state = fail("IssuanceFailed", "parse test certificate: "+err.Error())
		return tc, nil
	}
	if len(tc.chain) == 0 {
		tc.state = fail("IssuanceFailed", "the test certificate chain is empty")
		return tc, nil
	}
	tc.ca, tc.state = ca, pass("issued by "+ref.Name)
	return tc, nil
}

func testKey(alg string) (crypto.Signer, error) {
	if alg == "ECDSA-P256" {
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	if params, ok := agentsync.MLDSAParameters(alg); ok {
		return mldsa.GenerateKey(params)
	}
	if a, err := composite.ByName(alg); err == nil {
		return composite.GenerateKey(a)
	}
	return nil, fmt.Errorf("the operator cannot generate a %s test key", alg)
}
