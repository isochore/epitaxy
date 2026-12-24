// SPDX-License-Identifier: Apache-2.0

package rollout_test

import (
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	certificatesv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1alpha1 "github.com/isochore/epitaxy/api/v1alpha1"
	"github.com/isochore/epitaxy/internal/featuregate"
	"github.com/isochore/epitaxy/internal/rollout"
	"github.com/isochore/epitaxy/internal/testenv"
	agilityv1 "github.com/isochore/epitaxy/proto/epitaxy/agility/v1"
)

// Trust anchor identifiers against an external issuer: the operator reads the trust bundle
// of the issuer, publishes it, follows a new intermediate, and gives each server with a
// PQC certificate a credential list with two paths.
func TestTrustAnchorIDs(t *testing.T) {
	ctx := context.Background()
	must := func(ca *testenv.CA, err error) *testenv.CA {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return ca
	}
	root := must(testenv.NewAnchor("tai root", "32473.21.1"))
	first := must(root.NewIntermediate("tai intermediate 1", "32473.21.2.1"))
	second := must(root.NewIntermediate("tai intermediate 2", "32473.21.2.2"))
	kube.Issuers["tai"] = first

	ns := "tai"
	nss := []string{ns}
	key := deploymentFixture(t, ns, 2, func(p *v1alpha1.CryptoMigrationPolicy) {
		replicaPolicy(p)
		p.Spec.RolloutStrategy.CanaryStepsPercent = []int32{50}
		p.Spec.TargetProfile = v1alpha1.TargetCryptoProfileSpec{CertificateStrategy: "PureMLDSA", TargetSignatureAlgorithm: "ML-DSA-65", EnableTrustAnchorIdElision: true}
		p.Spec.CredentialBindings.PqcIssuerRef = &v1alpha1.ExternalIssuerReference{Name: "tai", Kind: "ReferenceClusterIssuer", Group: "reference-ca.epitaxy.isochore.github.io"}
	})
	for _, name := range []string{"annotated", "spire", "late"} { // their evidence is for another CA
		if err := admin.Delete(ctx, &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name}}, client.GracePeriodSeconds(0)); err != nil {
			t.Fatal(err)
		}
	}
	issuer := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "reference-ca.epitaxy.isochore.github.io/v1alpha1", "kind": "ReferenceClusterIssuer", "metadata": map[string]any{"name": "tai"},
		"spec": map[string]any{"mode": "X509", "algorithm": "ML-DSA-65", "trustAnchorID": "32473.21"},
	}}
	create(t, issuer)
	publish := func(cas ...*testenv.CA) {
		t.Helper()
		var bundle []byte
		for _, ca := range cas {
			bundle = append(bundle, ca.PEM...)
		}
		issuer.Object["status"] = map[string]any{"trustBundle": string(bundle)}
		if err := admin.Status().Update(ctx, issuer); err != nil {
			t.Fatal(err)
		}
	}
	p := startOperator(t, featuregate.Gates{featuregate.TrustAnchorIDs: true})
	connectAgents(t, p)

	const check = "PreFlightTrustAnchors"
	holds(t, p, key, nss, rollout.TrustSync, check, "IssuerTrustBundleUnavailable", "needs the verb get on referenceclusterissuers.reference-ca.epitaxy.isochore.github.io")
	create(t,
		&rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: "issuer-reader"}, Rules: []rbacv1.PolicyRule{{
			APIGroups: []string{"reference-ca.epitaxy.isochore.github.io"}, Resources: []string{"referenceclusterissuers"}, Verbs: []string{"get"},
		}}},
		&rbacv1.ClusterRoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "issuer-reader"}, RoleRef: rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "issuer-reader"},
			Subjects: []rbacv1.Subject{{Kind: rbacv1.UserKind, APIGroup: rbacv1.GroupName, Name: testenv.OperatorUser}},
		},
	)
	holds(t, p, key, nss, rollout.TrustSync, check, "IssuerTrustBundleUnavailable", "has no status.trustBundle")
	publish(first)
	holds(t, p, key, nss, rollout.TrustSync, rollout.CondTrustPublished, "IssuerTrustBundleMismatch", "")
	publish(root, first)
	holdsUntil := func(pol *v1alpha1.CryptoMigrationPolicy) bool {
		c := meta.FindStatusCondition(pol.Status.Conditions, rollout.CondTrustSynced)
		return pol.Status.CurrentStage == rollout.TrustSync && c != nil && c.Reason == "WaitingForKubelet"
	}
	drive(t, p, key, nss, holdsUntil, nil) // the clock stands still, so the kubelets have no time to follow
	pol := reach(t, p, key, nss, rollout.PurePQCCanary, 1)
	for typ, reason := range map[string]string{check: "Passed", rollout.CondTrustPublished: "Published", rollout.CondTrustSynced: "Synced", "PreFlightCredentialDelivery": "Passed"} {
		if c := meta.FindStatusCondition(pol.Status.Conditions, typ); c == nil || c.Status != "True" || c.Reason != reason {
			t.Errorf("%s: %+v, want %s", typ, c, reason)
		}
	}
	published := func(want ...*testenv.CA) func(*v1alpha1.CryptoMigrationPolicy) bool {
		return func(pol *v1alpha1.CryptoMigrationPolicy) bool {
			var ctb certificatesv1.ClusterTrustBundle
			if err := admin.Get(ctx, client.ObjectKey{Name: rollout.TrustBundleName(pol)}, &ctb); err != nil {
				t.Fatal(err)
			}
			return !slices.ContainsFunc(want, func(ca *testenv.CA) bool {
				return !strings.Contains(ctb.Spec.TrustBundle, strings.TrimSpace(string(ca.PEM)))
			})
		}
	}
	drive(t, p, key, nss, published(root, first), nil)

	// The agent of the canary pod gets a certificate; the operator then sends the list for its key.
	var node string
	var canary *agilityv1.PodBinding
	for _, n := range nodes {
		for _, b := range agents[n].Bindings(key).GetPods() {
			if b.GetCohort() == agilityv1.TrafficCohort_TRAFFIC_COHORT_CANARY {
				node, canary = n, b
			}
		}
	}
	if canary == nil || canary.GetPqcCredentialListPem() != "" {
		t.Fatalf("canary binding before the issuance: %v", canary)
	}
	k, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(canary.GetSpiffeId())
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{URIs: []*url.URL{u}, DNSNames: canary.GetDnsNames()}, k)
	if err != nil {
		t.Fatal(err)
	}
	issued := make(chan *agilityv1.IssueResponse, 1)
	go func() {
		ctx, cancel := context.WithTimeout(ctx, time.Minute)
		defer cancel()
		resp, err := agents[node].Issue(ctx, &agilityv1.IssueRequest{
			RequestId: "tai", PodUid: canary.GetPodUid(), PolicyNamespace: key.Namespace, PolicyName: key.Name,
			Slot: agilityv1.CredentialSlot_CREDENTIAL_SLOT_PQC, CsrPem: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})),
		})
		if err != nil {
			resp = &agilityv1.IssueResponse{Error: err.Error()}
		}
		issued <- resp
	}()
	var list string
	drive(t, p, key, nss, func(*v1alpha1.CryptoMigrationPolicy) bool {
		for _, b := range agents[node].Bindings(key).GetPods() {
			if b.GetPodUid() == canary.GetPodUid() {
				list = b.GetPqcCredentialListPem()
			}
		}
		return list != ""
	}, nil)
	if resp := <-issued; resp.GetError() != "" {
		t.Fatal(resp.GetError())
	}
	var got []string
	for rest := []byte(list); ; {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			break
		}
		if b.Type == "CERTIFICATE PROPERTIES" {
			got = append(got, b.Type)
			continue
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, map[bool]string{true: c.Subject.CommonName, false: "leaf"}[c.IsCA])
		if !c.IsCA && !k.PublicKey().Equal(c.PublicKey) {
			t.Error("the list is for another key")
		}
	}
	if want := []string{"CERTIFICATE PROPERTIES", "leaf", "CERTIFICATE PROPERTIES", "leaf", "tai intermediate 1"}; !slices.Equal(got, want) {
		t.Fatalf("credential list %v, want %v", got, want)
	}

	// A new intermediate reaches the callers while the canary runs.
	publish(root, first, second)
	drive(t, p, key, nss, published(root, first, second), nil)
}
