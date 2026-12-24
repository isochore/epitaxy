// SPDX-License-Identifier: Apache-2.0

package rollout

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	certificatesv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/selection"
	"k8s.io/apimachinery/pkg/util/validation"
	certificatesv1ac "k8s.io/client-go/applyconfigurations/certificates/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1alpha1 "github.com/isochore/epitaxy/api/v1alpha1"
)

const (
	// SignerName is the signer of the pod certificates and the ClusterTrustBundles of Epitaxy.
	SignerName = "epitaxy.isochore.github.io/workload"
	// maxUnsynced bounds status.unsyncedTrustCallers.
	maxUnsynced = 100
	// trustPropagation is the time from a new trust bundle to its content in running pods: the
	// kubelet updates a projected volume at the next pod sync, once per minute with a jitter of 50 percent.
	trustPropagation = 2 * time.Minute
)

// TrustBundleName is the signer-linked ClusterTrustBundle that carries the PQC anchors of a policy.
func TrustBundleName(p *v1alpha1.CryptoMigrationPolicy) string {
	return "epitaxy.isochore.github.io:workload:" + p.Namespace + "." + p.Name + ".pqc"
}

// BundleDigest is the value of annotation epitaxy.isochore.github.io/trust-synced for an anchor bundle.
func BundleDigest(anchors []byte) string {
	sum := sha256.Sum256(anchors)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// publishTrust writes the PQC trust anchors into the policy ClusterTrustBundle
// and sets condition TrustBundlePublished: the trust bundle of the issuer, or
// anchors for an issuer without one. Without anchors, it only follows the bundle of the issuer.
func (r *Reconciler) publishTrust(ctx context.Context, p *v1alpha1.CryptoMigrationPolicy, anchors []byte, now time.Time) (check, error) {
	bundle, err := r.issuerBundle(ctx, p)
	c := check{status: metav1.ConditionTrue, reason: "Published"}
	switch {
	case err != nil && needsCredentialList(p):
		c = fail("IssuerTrustBundleUnavailable", err.Error())
	case err != nil && anchors == nil:
		return c, nil
	case err != nil:
		bundle = anchors
	case anchors != nil && !containsAnchors(bundle, anchors):
		c = fail("IssuerTrustBundleMismatch", "status.trustBundle of the PQC issuer lacks the CA of the test certificate")
	}
	if c.status == metav1.ConditionTrue {
		err := r.applyTrustBundle(ctx, p, bundle)
		switch {
		case meta.IsNoMatchError(err):
			c = fail("ClusterTrustBundleUnavailable", "certificates.k8s.io/v1 ClusterTrustBundle needs Kubernetes 1.37")
		case apierrors.IsInvalid(err):
			c = fail("TrustBundleRejected", "the API server rejects the trust bundle: "+err.Error())
		case err != nil:
			return c, err
		default:
			c.msg = fmt.Sprintf("ClusterTrustBundle %s holds %d certificates, %s", TrustBundleName(p), bytes.Count(bundle, []byte("-----BEGIN CERTIFICATE-----")), BundleDigest(bundle))
		}
	}
	setCheck(p, now, CondTrustPublished, c)
	return c, nil
}

func (r *Reconciler) applyTrustBundle(ctx context.Context, p *v1alpha1.CryptoMigrationPolicy, bundle []byte) error {
	ls := map[string]string{}
	if sel := p.Spec.CredentialBindings.TrustBundleSelector; sel != nil {
		maps.Copy(ls, sel.MatchLabels)
	}
	ls[LabelPolicyNamespace] = p.Namespace
	ctb := certificatesv1ac.ClusterTrustBundle(TrustBundleName(p)).WithLabels(ls).
		WithSpec(certificatesv1ac.ClusterTrustBundleSpec().WithSignerName(SignerName).WithTrustBundle(string(bundle)))
	if err := r.Client.Apply(ctx, ctb, fieldOwner, client.ForceOwnership); err != nil {
		return fmt.Errorf("apply ClusterTrustBundle: %w", err)
	}
	return nil
}

// trustCallers returns the in-cluster callers of the workload from the edges of
// its LiveCBOM: properties epitaxy:edge:peer of server components. ok is false
// when the document is not available.
func (r *Reconciler) trustCallers(ctx context.Context, t *target) (callers []string, ok bool, err error) {
	if t.summaryName == "" {
		return nil, false, nil
	}
	lc := &unstructured.Unstructured{}
	lc.SetAPIVersion("agility.epitaxy.isochore.github.io/v1alpha1")
	lc.SetKind("LiveCBOM")
	if err := r.Client.Get(ctx, client.ObjectKey{Namespace: t.summaryNamespace, Name: t.summaryName}, lc); err != nil {
		if client.IgnoreNotFound(err) == nil {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("get LiveCBOM %s/%s: %w", t.summaryNamespace, t.summaryName, err)
	}
	raw, found, _ := unstructured.NestedFieldNoCopy(lc.Object, "bom")
	if !found {
		return nil, false, nil
	}
	b, _ := json.Marshal(raw)
	var bom struct {
		Components []struct {
			Properties []struct{ Name, Value string } `json:"properties"`
		} `json:"components"`
	}
	if err := json.Unmarshal(b, &bom); err != nil {
		return nil, false, fmt.Errorf("decode LiveCBOM %s: %w", t.summaryName, err)
	}
	for _, c := range bom.Components {
		var peer, role string
		for _, pr := range c.Properties {
			switch pr.Name {
			case "epitaxy:edge:peer":
				peer = pr.Value
			case "epitaxy:role":
				role = pr.Value
			}
		}
		if peer != "" && role == "server" && !slices.Contains(callers, peer) {
			callers = append(callers, peer)
		}
	}
	slices.Sort(callers)
	return callers, true, nil
}

// unsynced returns the callers without one of the three kinds of trust evidence.
func (r *Reconciler) unsynced(ctx context.Context, p *v1alpha1.CryptoMigrationPolicy, callers []string, anchors []byte) ([]string, error) {
	// A live read: the cache may not hold the bundle that this reconcile applied.
	var bundles certificatesv1.ClusterTrustBundleList
	if err := r.APIReader.List(ctx, &bundles); err != nil {
		return nil, fmt.Errorf("list ClusterTrustBundles: %w", err)
	}
	external, err := metav1.LabelSelectorAsSelector(p.Spec.CredentialBindings.TrustBundleSelector)
	if err != nil {
		external = labels.Nothing()
	}
	// The bundle of another tenant can hold the same anchors, and its labels are the choice of that tenant.
	items := slices.DeleteFunc(bundles.Items, func(b certificatesv1.ClusterTrustBundle) bool {
		if b.Spec.SignerName == SignerName {
			if b.Labels[LabelPolicyNamespace] != p.Namespace {
				return true
			}
		} else if !external.Matches(labels.Set(b.Labels)) {
			return true
		}
		return !containsAnchors([]byte(b.Spec.TrustBundle), anchors)
	})
	digest := BundleDigest(anchors)
	var out []string
	for _, caller := range callers {
		pods, ok, err := r.callerPods(ctx, caller)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		for i := range pods {
			if !podSynced(&pods[i], items, digest) {
				out = append(out, caller)
				break
			}
		}
		if len(out) == maxUnsynced {
			break
		}
	}
	return out, nil
}

// callerPods maps an edge peer to pods: "<namespace>/<pod>" or a SPIFFE ID of a
// service account. ok is false for peers outside the cluster.
func (r *Reconciler) callerPods(ctx context.Context, peer string) ([]corev1.Pod, bool, error) {
	if rest, ok := strings.CutPrefix(peer, "spiffe://"); ok {
		parts := strings.Split(rest, "/")
		if len(parts) != 5 || parts[1] != "ns" || parts[3] != "sa" {
			return nil, false, nil
		}
		var list corev1.PodList
		if err := r.Client.List(ctx, &list, client.InNamespace(parts[2])); err != nil {
			return nil, false, fmt.Errorf("list caller pods: %w", err)
		}
		pods := slices.DeleteFunc(list.Items, func(pod corev1.Pod) bool { return pod.Spec.ServiceAccountName != parts[4] })
		return pods, len(pods) > 0, nil
	}
	if _, err := netip.ParsePrefix(peer); err == nil {
		return nil, false, nil
	}
	ns, name, ok := strings.Cut(peer, "/")
	if !ok || strings.Contains(name, "/") || len(validation.IsDNS1123Label(ns)) > 0 {
		return nil, false, nil
	}
	var pod corev1.Pod
	if err := r.Client.Get(ctx, client.ObjectKey{Namespace: ns, Name: name}, &pod); err != nil {
		return nil, false, client.IgnoreNotFound(err)
	}
	return []corev1.Pod{pod}, true, nil
}

// podSynced reports whether pod has evidence of the anchors. Each of bundles holds them.
func podSynced(pod *corev1.Pod, bundles []certificatesv1.ClusterTrustBundle, digest string) bool {
	if pod.Annotations[AnnotationTrustSynced] == digest {
		return true
	}
	spire := false
	for _, v := range pod.Spec.Volumes {
		if v.CSI != nil && v.CSI.Driver == "csi.spiffe.io" {
			spire = true
		}
		if v.Projected == nil {
			continue
		}
		for _, src := range v.Projected.Sources {
			ref := src.ClusterTrustBundle
			if ref == nil {
				continue
			}
			if slices.ContainsFunc(bundles, func(b certificatesv1.ClusterTrustBundle) bool { return projects(ref, &b) }) {
				return true
			}
		}
	}
	// A SPIRE workload gets the bundle that the k8s_clustertrustbundle BundlePublisher writes. A bundle of
	// Epitaxy shows only that the operator published the anchors, not that SPIRE has them.
	return spire && slices.ContainsFunc(bundles, func(b certificatesv1.ClusterTrustBundle) bool { return b.Spec.SignerName != SignerName })
}

// projects reports whether ref selects b. For a bundle of Epitaxy, a label selector must also require
// LabelPolicyNamespace: without it, the pod would trust the CA of each tenant that copies the other labels.
func projects(ref *corev1.ClusterTrustBundleProjection, b *certificatesv1.ClusterTrustBundle) bool {
	if ref.Name != nil {
		return *ref.Name == b.Name
	}
	if ref.SignerName == nil || *ref.SignerName != b.Spec.SignerName {
		return false
	}
	s, err := metav1.LabelSelectorAsSelector(ref.LabelSelector)
	if err != nil || !s.Matches(labels.Set(b.Labels)) {
		return false
	}
	reqs, _ := s.Requirements()
	return b.Spec.SignerName != SignerName || slices.ContainsFunc(reqs, func(r labels.Requirement) bool {
		return r.Key() == LabelPolicyNamespace && (r.Operator() == selection.Equals || r.Operator() == selection.In)
	})
}

// containsAnchors reports whether bundle holds every certificate of anchors.
func containsAnchors(bundle, anchors []byte) bool {
	have := map[string]bool{}
	for rest := bundle; ; {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			break
		}
		have[string(b.Bytes)] = true
	}
	n := 0
	for rest := anchors; ; {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			break
		}
		if !have[string(b.Bytes)] {
			return false
		}
		n++
	}
	return n > 0
}

// pqcAnchors are the PQC trust anchors: the CA of the PQC test certificate.
func pqcAnchors(certs []testCert) []byte {
	for _, c := range certs {
		if c.slot == "pqc" && len(bytes.TrimSpace(c.ca)) > 0 {
			return c.ca
		}
	}
	return nil
}
