// SPDX-License-Identifier: Apache-2.0

package apiserver

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metainternalversion "k8s.io/apimachinery/pkg/apis/meta/internalversion"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/duration"
	genericapirequest "k8s.io/apiserver/pkg/endpoints/request"
	"k8s.io/apiserver/pkg/registry/rest"
	restclient "k8s.io/client-go/rest"

	agilityv1alpha1 "github.com/isochore/epitaxy/api/agility/v1alpha1"
	epitaxyv1alpha1 "github.com/isochore/epitaxy/api/v1alpha1"
)

// listConcurrency bounds the document loads of one list request.
const listConcurrency = 8

// hostNamespace is where the engine writes the summaries of nodes. A node has no namespace, and its
// document names none. A summary in another namespace must not give access to the document of a node.
const hostNamespace = "epitaxy-system"

var livecbomResource = agilityv1alpha1.SchemeGroupVersion.WithResource("livecboms").GroupResource()

// storage serves LiveCBOM from the WorkloadCryptoSummary of the same
// namespace and name and the verified document that its status references.
// It reads the summaries from the kube-apiserver on each request, so every
// replica gives the same answer and pagination tokens work on any replica.
type storage struct {
	summaries restclient.Interface
	params    runtime.ParameterCodec
	loader    *Loader
}

var (
	_ rest.Getter               = &storage{}
	_ rest.Lister               = &storage{}
	_ rest.Scoper               = &storage{}
	_ rest.SingularNameProvider = &storage{}
)

func (s *storage) New() runtime.Object     { return &agilityv1alpha1.LiveCBOM{} }
func (s *storage) NewList() runtime.Object { return &agilityv1alpha1.LiveCBOMList{} }
func (s *storage) Destroy()                {}
func (s *storage) NamespaceScoped() bool   { return true }
func (s *storage) GetSingularName() string { return "livecbom" }
func (s *storage) summariesRequest() *restclient.Request {
	return s.summaries.Get().Resource("workloadcryptosummaries")
}

func (s *storage) Get(ctx context.Context, name string, opts *metav1.GetOptions) (runtime.Object, error) {
	ns := genericapirequest.NamespaceValue(ctx)
	var w epitaxyv1alpha1.WorkloadCryptoSummary
	err := s.summariesRequest().Namespace(ns).Name(name).VersionedParams(opts, s.params).Do(ctx).Into(&w)
	if apierrors.IsNotFound(err) {
		return nil, apierrors.NewNotFound(livecbomResource, name)
	}
	if err != nil {
		return nil, summaryError(err)
	}
	if !published(&w) {
		e := apierrors.NewNotFound(livecbomResource, name)
		e.ErrStatus.Message += ": the WorkloadCryptoSummary has no published CBOM yet"
		return nil, e
	}
	return s.build(ctx, &w), nil
}

func (s *storage) List(ctx context.Context, opts *metainternalversion.ListOptions) (runtime.Object, error) {
	lo := metav1.ListOptions{
		Limit:                opts.Limit,
		Continue:             opts.Continue,
		ResourceVersion:      opts.ResourceVersion,
		ResourceVersionMatch: opts.ResourceVersionMatch,
	}
	if opts.LabelSelector != nil {
		lo.LabelSelector = opts.LabelSelector.String()
	}
	// The request handler already rejects field selectors other than
	// metadata.name and metadata.namespace.
	if opts.FieldSelector != nil {
		lo.FieldSelector = opts.FieldSelector.String()
	}
	ns := genericapirequest.NamespaceValue(ctx)
	var wl epitaxyv1alpha1.WorkloadCryptoSummaryList
	err := s.summariesRequest().Namespace(ns).VersionedParams(&lo, s.params).Do(ctx).Into(&wl)
	if err != nil {
		return nil, summaryError(err)
	}
	var ws []*epitaxyv1alpha1.WorkloadCryptoSummary
	for i := range wl.Items {
		if published(&wl.Items[i]) {
			ws = append(ws, &wl.Items[i])
		}
	}
	// ponytail: a list holds every matching document in memory; clients page with limit.
	items := make([]agilityv1alpha1.LiveCBOM, len(ws))
	var wg sync.WaitGroup
	sem := make(chan struct{}, listConcurrency)
	for i, w := range ws {
		sem <- struct{}{}
		wg.Go(func() {
			defer func() { <-sem }()
			items[i] = *s.build(ctx, w)
		})
	}
	wg.Wait()
	// The summary count includes unpublished summaries, so no remainingItemCount.
	return &agilityv1alpha1.LiveCBOMList{
		ListMeta: metav1.ListMeta{ResourceVersion: wl.ResourceVersion, Continue: wl.Continue},
		Items:    items,
	}, nil
}

func published(w *epitaxyv1alpha1.WorkloadCryptoSummary) bool {
	return w.Status.LatestCbomDigest != "" && w.Status.LatestCbomOciUri != ""
}

// build returns the LiveCBOM of w. Each object stands alone: a document that
// fails verification gives an object without bom and with Verified=False,
// so one bad artifact does not hide the others.
func (s *storage) build(ctx context.Context, w *epitaxyv1alpha1.WorkloadCryptoSummary) *agilityv1alpha1.LiveCBOM {
	c := &agilityv1alpha1.LiveCBOM{
		ObjectMeta: metav1.ObjectMeta{
			Name:              w.Name,
			Namespace:         w.Namespace,
			UID:               w.UID,
			CreationTimestamp: w.CreationTimestamp,
			Labels:            w.Labels,
		},
		Status: agilityv1alpha1.LiveCBOMStatus{Digest: w.Status.LatestCbomDigest, OciUri: w.Status.LatestCbomOciUri},
	}
	// The object has no history, so the transition time is the last summary
	// update. It is the same on every replica.
	cond := metav1.Condition{Type: agilityv1alpha1.LiveCBOMConditionVerified, LastTransitionTime: w.CreationTimestamp}
	if w.Status.ObservedAt != nil {
		cond.LastTransitionTime = *w.Status.ObservedAt
	}
	ref, namespace := w.Spec.WorkloadRef, w.Namespace
	if ref.Kind == "Host" && namespace == hostNamespace {
		namespace = ""
	}
	doc, err := s.loader.Load(ctx, w.Status.LatestCbomOciUri,
		"workload/"+namespace+"/"+ref.Kind+"/"+ref.Name, w.Status.LatestCbomDigest)
	switch le := (*LoadError)(nil); {
	case err == nil:
		cond.Status, cond.Reason = metav1.ConditionTrue, "Verified"
		cond.Message = "The artifact matches its digest and has an attestation signed by a CBOM verification key."
		c.Bom = runtime.RawExtension{Raw: doc.Raw}
		c.Status.GeneratedAt = &metav1.Time{Time: doc.GeneratedAt}
	case errors.As(err, &le):
		cond.Status, cond.Reason, cond.Message = metav1.ConditionFalse, le.Reason, err.Error()
	default:
		cond.Status, cond.Reason, cond.Message = metav1.ConditionUnknown, "RegistryUnavailable", err.Error()
	}
	c.Status.Conditions = []metav1.Condition{cond}
	return c
}

// summaryError keeps the errors that describe the client request, such as a
// bad selector or an expired continue token. Other errors are a server fault.
func summaryError(err error) error {
	var se apierrors.APIStatus
	if errors.As(err, &se) {
		switch se.Status().Code {
		case http.StatusBadRequest, http.StatusGone, http.StatusTooManyRequests,
			http.StatusServiceUnavailable, http.StatusGatewayTimeout:
			return err
		}
	}
	return apierrors.NewInternalError(fmt.Errorf("read WorkloadCryptoSummaries: %w", err))
}

var tableColumns = []metav1.TableColumnDefinition{
	{Name: "Name", Type: "string", Format: "name", Description: "Name of the WorkloadCryptoSummary and the LiveCBOM."},
	{Name: "Verified", Type: "string", Description: "Status of condition Verified: True, False or Unknown."},
	{Name: "Reason", Type: "string", Description: "Reason of condition Verified."},
	{Name: "Digest", Type: "string", Description: "First 12 hex digits of the posture digest."},
	{Name: "Components", Type: "integer", Description: "Number of CycloneDX components in a verified document."},
	{Name: "Generated", Type: "string", Description: "Time since the CBOM engine generated a verified document."},
}

func (s *storage) ConvertToTable(_ context.Context, obj, _ runtime.Object) (*metav1.Table, error) {
	t := &metav1.Table{ColumnDefinitions: tableColumns}
	var items []agilityv1alpha1.LiveCBOM
	switch o := obj.(type) {
	case *agilityv1alpha1.LiveCBOM:
		items = []agilityv1alpha1.LiveCBOM{*o}
	case *agilityv1alpha1.LiveCBOMList:
		items = o.Items
		t.ResourceVersion, t.Continue = o.ResourceVersion, o.Continue
	default:
		return nil, fmt.Errorf("cannot convert %T to a table", obj)
	}
	for i := range items {
		c := &items[i]
		var verified, reason string
		if cond := meta.FindStatusCondition(c.Status.Conditions, agilityv1alpha1.LiveCBOMConditionVerified); cond != nil {
			verified, reason = string(cond.Status), cond.Reason
		}
		// nil cells print as <none>.
		var components, generated any
		if c.Bom.Raw != nil {
			d, err := parseDocument(c.Bom.Raw)
			if err != nil {
				return nil, err
			}
			components = d.Components
		}
		if c.Status.GeneratedAt != nil {
			generated = duration.HumanDuration(time.Since(c.Status.GeneratedAt.Time))
		}
		t.Rows = append(t.Rows, metav1.TableRow{
			Cells:  []any{c.Name, verified, reason, shortDigest(c.Status.Digest), components, generated},
			Object: runtime.RawExtension{Object: c},
		})
	}
	return t, nil
}

func shortDigest(d string) string {
	d = strings.TrimPrefix(d, "sha256:")
	return d[:min(12, len(d))]
}
