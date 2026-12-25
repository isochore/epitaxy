// SPDX-License-Identifier: Apache-2.0

//go:build !kind

package apiserver

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metainternalversion "k8s.io/apimachinery/pkg/apis/meta/internalversion"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	genericapirequest "k8s.io/apiserver/pkg/endpoints/request"
	restclient "k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	agilityv1alpha1 "github.com/isochore/epitaxy/api/agility/v1alpha1"
	epitaxyv1alpha1 "github.com/isochore/epitaxy/api/v1alpha1"
)

var kubeConfig *restclient.Config

func TestMain(m *testing.M) {
	env := &envtest.Environment{
		CRDDirectoryPaths:     []string{filepath.Join("..", "..", "config", "crd")},
		ErrorIfCRDPathMissing: true,
	}
	cfg, err := env.Start()
	if err != nil {
		fmt.Fprintln(os.Stderr, "start envtest (make test sets KUBEBUILDER_ASSETS):", err)
		os.Exit(1)
	}
	kubeConfig = cfg
	code := m.Run()
	if err := env.Stop(); err != nil {
		fmt.Fprintln(os.Stderr, "stop envtest:", err)
	}
	os.Exit(code)
}

type storageFixture struct {
	t     *testing.T
	c     client.Client
	reg   *testRegistry
	pub   publisher
	docs  map[string][]byte
	store *storage
	down  atomic.Bool // the registry answers 503
}

func newStorageFixture(t *testing.T) *storageFixture {
	t.Helper()
	s := runtime.NewScheme()
	if err := epitaxyv1alpha1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	if err := corev1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	c, err := client.New(kubeConfig, client.Options{Scheme: s})
	if err != nil {
		t.Fatal(err)
	}
	signer := ecdsaKey(t)
	f := &storageFixture{t: t, c: c, docs: map[string][]byte{}}
	reg := newTestRegistry(t, func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if f.down.Load() {
				http.Error(w, "registry under maintenance", http.StatusServiceUnavailable)
				return
			}
			h.ServeHTTP(w, r)
		})
	})
	st, err := newStorage(kubeConfig, reg.loader(t, publicKeyPEM(t, signer)))
	if err != nil {
		t.Fatal(err)
	}
	f.reg, f.pub, f.store = reg, reg.publisher(signer), st
	return f
}

// summary creates the WorkloadCryptoSummary of Deployment workload. With
// publish, it pushes a signed document and references it in the status.
func (f *storageFixture) summary(ns, workload string, lbls map[string]string, publish bool) *epitaxyv1alpha1.WorkloadCryptoSummary {
	f.t.Helper()
	return f.summaryOf(ns, ns, epitaxyv1alpha1.WorkloadReference{Group: "apps", Kind: "Deployment", Name: workload}, lbls, publish)
}

// summaryOf creates the summary of ref in ns, with a document for ref in namespace docNS.
func (f *storageFixture) summaryOf(ns, docNS string, ref epitaxyv1alpha1.WorkloadReference, lbls map[string]string, publish bool) *epitaxyv1alpha1.WorkloadCryptoSummary {
	f.t.Helper()
	object := strings.ToLower(ref.Kind) + "-" + ref.Name
	if err := f.c.Create(f.t.Context(), &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}); err != nil && !apierrors.IsAlreadyExists(err) {
		f.t.Fatal(err)
	}
	w := &epitaxyv1alpha1.WorkloadCryptoSummary{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: object, Labels: lbls},
		Spec:       epitaxyv1alpha1.WorkloadCryptoSummarySpec{WorkloadRef: ref},
	}
	if err := f.c.Create(f.t.Context(), w); err != nil {
		f.t.Fatal(err)
	}
	// Tests share the envtest API server, and cluster-wide lists see every summary.
	f.t.Cleanup(func() {
		if err := f.c.Delete(context.Background(), w); err != nil {
			f.t.Error(err)
		}
	})
	if !publish {
		return w
	}
	digest := posture(ns + "/" + ref.Name)
	doc := testDocument(docNS, ref.Kind, ref.Name, digest)
	repo, err := name.NewRepository("example.com/epitaxy/kind-test/"+ns+"/"+object, name.StrictValidation)
	if err != nil {
		f.t.Fatal(err)
	}
	f.setStatus(w, digest, f.pub.publish(f.t, repo, doc).ref.String())
	f.docs[ns+"/"+w.Name] = doc
	return w
}

func (f *storageFixture) setStatus(w *epitaxyv1alpha1.WorkloadCryptoSummary, digest, uri string) {
	f.t.Helper()
	w.Status.LatestCbomDigest, w.Status.LatestCbomOciUri = digest, uri
	if err := f.c.Status().Update(f.t.Context(), w); err != nil {
		f.t.Fatal(err)
	}
}

func (f *storageFixture) list(ns string, opts *metainternalversion.ListOptions) ([]string, *agilityv1alpha1.LiveCBOMList, error) {
	obj, err := f.store.List(genericapirequest.WithNamespace(f.t.Context(), ns), opts)
	if err != nil {
		return nil, nil, err
	}
	l := obj.(*agilityv1alpha1.LiveCBOMList)
	var names []string
	for _, c := range l.Items {
		if !bytes.Equal(c.Bom.Raw, f.docs[c.Namespace+"/"+c.Name]) {
			f.t.Errorf("%s/%s: bom differs from the published document", c.Namespace, c.Name)
		}
		names = append(names, c.Namespace+"/"+c.Name)
	}
	return names, l, nil
}

func TestStorageGet(t *testing.T) {
	f := newStorageFixture(t)
	w := f.summary("get-a", "api", map[string]string{"tier": "backend"}, true)
	f.summary("get-a", "pending", nil, false)
	ctx := genericapirequest.WithNamespace(t.Context(), "get-a")

	obj, err := f.store.Get(ctx, "deployment-api", &metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	c := obj.(*agilityv1alpha1.LiveCBOM)
	if c.Name != w.Name || c.Namespace != w.Namespace || c.UID != w.UID || c.Labels["tier"] != "backend" {
		t.Errorf("metadata %+v does not come from the summary", c.ObjectMeta)
	}
	if !bytes.Equal(c.Bom.Raw, f.docs["get-a/deployment-api"]) {
		t.Error("bom differs from the published document")
	}
	if c.Status.Digest != w.Status.LatestCbomDigest || c.Status.OciUri != w.Status.LatestCbomOciUri || c.Status.GeneratedAt == nil {
		t.Errorf("status %+v does not match the summary", c.Status)
	}
	if cond := verified(t, c); cond.Status != metav1.ConditionTrue || cond.Reason != "Verified" || !cond.LastTransitionTime.Equal(&w.CreationTimestamp) {
		t.Errorf("condition %+v, want True with the summary time", cond)
	}

	for _, tc := range []struct{ name, message string }{
		{"deployment-pending", "no published CBOM"},
		{"deployment-absent", "not found"},
	} {
		_, err := f.store.Get(ctx, tc.name, &metav1.GetOptions{})
		if !apierrors.IsNotFound(err) || !strings.Contains(err.Error(), tc.message) {
			t.Errorf("get %s: got %v, want NotFound with %q", tc.name, err, tc.message)
		}
		if se, ok := err.(apierrors.APIStatus); ok && se.Status().Details.Group != agilityv1alpha1.SchemeGroupVersion.Group {
			t.Errorf("get %s: NotFound names group %q", tc.name, se.Status().Details.Group)
		}
	}
}

// The document of a node names no namespace. Only the summary in epitaxy-system gives access to it.
func TestStorageHost(t *testing.T) {
	f := newStorageFixture(t)
	for ns, reason := range map[string]string{hostNamespace: "Verified", "get-host": "BindingMismatch"} {
		f.summaryOf(ns, "", epitaxyv1alpha1.WorkloadReference{Kind: "Host", Name: "node-1"}, nil, true)
		obj, err := f.store.Get(genericapirequest.WithNamespace(t.Context(), ns), "host-node-1", &metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		c := obj.(*agilityv1alpha1.LiveCBOM)
		if cond := verified(t, c); cond.Reason != reason || (len(c.Bom.Raw) > 0) != (reason == "Verified") {
			t.Errorf("%s: condition %+v with %d bytes of bom, want %s", ns, cond, len(c.Bom.Raw), reason)
		}
	}
}

func TestStorageList(t *testing.T) {
	f := newStorageFixture(t)
	f.summary("list-a", "api", map[string]string{"tier": "backend"}, true)
	f.summary("list-a", "web", map[string]string{"tier": "frontend"}, true)
	f.summary("list-a", "pending", map[string]string{"tier": "frontend"}, false)
	f.summary("list-b", "api", map[string]string{"tier": "backend"}, true)

	for _, tc := range []struct {
		name string
		ns   string
		opts metainternalversion.ListOptions
		want []string
	}{
		{"namespace", "list-a", metainternalversion.ListOptions{}, []string{"list-a/deployment-api", "list-a/deployment-web"}},
		{
			"label selector", "",
			metainternalversion.ListOptions{LabelSelector: labels.SelectorFromSet(labels.Set{"tier": "backend"})},
			[]string{"list-a/deployment-api", "list-b/deployment-api"},
		},
		{
			"name field selector", "",
			metainternalversion.ListOptions{FieldSelector: fields.OneTermEqualSelector("metadata.name", "deployment-web")},
			[]string{"list-a/deployment-web"},
		},
		{
			"namespace field selector", "",
			metainternalversion.ListOptions{FieldSelector: fields.OneTermEqualSelector("metadata.namespace", "list-b")},
			[]string{"list-b/deployment-api"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, _, err := f.list(tc.ns, &tc.opts)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}

	t.Run("pages", func(t *testing.T) {
		var got []string
		opts := &metainternalversion.ListOptions{Limit: 2}
		for {
			names, l, err := f.list("list-a", opts)
			if err != nil {
				t.Fatal(err)
			}
			if len(names) > 2 || l.RemainingItemCount != nil {
				t.Fatalf("page %v with remainingItemCount %v breaks the limit contract", names, l.RemainingItemCount)
			}
			got = append(got, names...)
			if l.Continue == "" {
				break
			}
			opts = &metainternalversion.ListOptions{Limit: 2, Continue: l.Continue}
		}
		if want := []string{"list-a/deployment-api", "list-a/deployment-web"}; !slices.Equal(got, want) {
			t.Errorf("pages gave %v, want %v", got, want)
		}
	})

	t.Run("table", func(t *testing.T) {
		_, l, err := f.list("list-a", &metainternalversion.ListOptions{})
		if err != nil {
			t.Fatal(err)
		}
		tbl, err := f.store.ConvertToTable(t.Context(), l, nil)
		if err != nil {
			t.Fatal(err)
		}
		row := tbl.Rows[0].Cells
		want := []any{"deployment-api", "True", "Verified", posture("list-a/api")[7:19], 1}
		if len(tbl.Rows) != 2 || len(row) != len(tableColumns) || !slices.Equal(row[:5], want) {
			t.Errorf("got rows %v, want first row to start with %v", tbl.Rows, want)
		}
	})
}

func verified(t *testing.T, c *agilityv1alpha1.LiveCBOM) *metav1.Condition {
	t.Helper()
	cond := meta.FindStatusCondition(c.Status.Conditions, agilityv1alpha1.LiveCBOMConditionVerified)
	if cond == nil || len(c.Status.Conditions) != 1 {
		t.Fatalf("%s/%s has conditions %+v, want one Verified condition", c.Namespace, c.Name, c.Status.Conditions)
	}
	return cond
}

func TestStorageServesUnverifiedItemsWithoutBom(t *testing.T) {
	f := newStorageFixture(t)
	f.summary("bad-a", "api", nil, true)
	w := f.summary("bad-a", "unsigned", nil, false)
	repo, err := name.NewRepository("example.com/epitaxy/kind-test/bad-a/deployment-unsigned", name.StrictValidation)
	if err != nil {
		t.Fatal(err)
	}
	digest := posture("bad-a/unsigned")
	doc := testDocument("bad-a", "Deployment", "unsigned", digest)
	unsigned := f.pub.push(t, repo, doc)
	f.setStatus(w, digest, unsigned.ref.String())
	ctx := genericapirequest.WithNamespace(t.Context(), "bad-a")
	get := func(name string) *agilityv1alpha1.LiveCBOM {
		t.Helper()
		obj, err := f.store.Get(ctx, name, &metav1.GetOptions{})
		if err != nil {
			t.Fatalf("get %s: %v", name, err)
		}
		return obj.(*agilityv1alpha1.LiveCBOM)
	}

	c := get("deployment-unsigned")
	if cond := verified(t, c); cond.Status != metav1.ConditionFalse || cond.Reason != "NoAttestation" || !strings.Contains(cond.Message, "referrer") {
		t.Errorf("unsigned: condition %+v, want False NoAttestation", cond)
	}
	if c.Bom.Raw != nil || c.Status.GeneratedAt != nil || c.Status.Digest != digest {
		t.Errorf("unsigned: got bom %q, status %+v; want no bom and the summary digest", c.Bom.Raw, c.Status)
	}

	names, l, err := f.list("bad-a", &metainternalversion.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"bad-a/deployment-api", "bad-a/deployment-unsigned"}; !slices.Equal(names, want) {
		t.Fatalf("list gave %v, want %v", names, want)
	}
	if cond := verified(t, &l.Items[0]); cond.Status != metav1.ConditionTrue {
		t.Errorf("api: condition %+v, want True", cond)
	}
	tbl, err := f.store.ConvertToTable(t.Context(), l, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := tbl.Rows[1].Cells, []any{"deployment-unsigned", "False", "NoAttestation", digest[7:19], nil, nil}; !slices.Equal(got, want) {
		t.Errorf("table row %v, want %v", got, want)
	}

	// A failure is not cached: an attestation added later verifies.
	f.pub.attest(t, unsigned, statement(unsigned.ref, "https://cyclonedx.org/bom", doc))
	f.docs["bad-a/deployment-unsigned"] = doc
	if cond := verified(t, get("deployment-unsigned")); cond.Status != metav1.ConditionTrue {
		t.Errorf("after the attestation: condition %+v, want True", cond)
	}

	// A registry outage is Unknown, and the next request after it ends verifies.
	f.store.loader.cache.purge()
	f.down.Store(true)
	c = get("deployment-api")
	if cond := verified(t, c); cond.Status != metav1.ConditionUnknown || cond.Reason != "RegistryUnavailable" || c.Bom.Raw != nil {
		t.Errorf("registry down: condition %+v, want Unknown RegistryUnavailable without bom", cond)
	}
	f.down.Store(false)
	if cond := verified(t, get("deployment-api")); cond.Status != metav1.ConditionTrue {
		t.Errorf("registry back: condition %+v, want True", cond)
	}
}
