// SPDX-License-Identifier: Apache-2.0

// Package rollout reconciles CryptoMigrationPolicy objects: the stage machine,
// the breaker states, the execution modes, PreFlight, TrustSync and the STEK
// ring. All rollout state lives in the policy status, so a restart or a new leader continues from it.
package rollout

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/go-logr/logr"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	appsv1 "k8s.io/api/apps/v1"
	certificatesv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/clock"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/controller-runtime/pkg/source"
	gwapiv1 "sigs.k8s.io/gateway-api/apis/v1"

	v1alpha1 "github.com/isochore/epitaxy/api/v1alpha1"
	"github.com/isochore/epitaxy/internal/agentsync"
	"github.com/isochore/epitaxy/internal/cohortfeed"
	"github.com/isochore/epitaxy/internal/featuregate"
	"github.com/isochore/epitaxy/internal/stek"
	agilityv1 "github.com/isochore/epitaxy/proto/epitaxy/agility/v1"
)

const (
	finalizer       = "epitaxy.isochore.github.io/rollout"
	systemNamespace = "epitaxy-system"
	maxRequeue      = 60 * time.Second // also the PreFlight period
)

var tripCounter, _ = otel.Meter("epitaxy-operator").Int64Counter("epitaxy.rollout.circuit_breaker_trips",
	metric.WithDescription("Circuit breaker trips. tier is cluster or local; trigger_reason is a breaker.reason value."))

var rollbackHeld, _ = otel.Meter("epitaxy-operator").Int64Gauge("epitaxy.rollout.rollback_held",
	metric.WithDescription("1 while a finished policy has failures that would roll back an unfinished one."))

func recordHeld(ctx context.Context, p *v1alpha1.CryptoMigrationPolicy) {
	var held int64
	if meta.IsStatusConditionTrue(p.Status.Conditions, CondRollbackHeld) {
		held = 1
	}
	rollbackHeld.Record(ctx, held, metric.WithAttributes(attribute.String("namespace", p.Namespace), attribute.String("policy", p.Name)))
}

// ClusterRole epitaxy-operator is always bound in the whole cluster. ClusterRole epitaxy-operator-workloads
// has the writes of namespaced objects, and Helm value operator.namespaces limits where it is bound.
//
// +kubebuilder:rbac:groups=epitaxy.isochore.github.io,resources=cryptomigrationpolicies,verbs=get;list;watch
// +kubebuilder:rbac:groups=epitaxy.isochore.github.io,resources=cryptomigrationpolicies/status,verbs=update
// +kubebuilder:rbac:groups=epitaxy.isochore.github.io,roleName=epitaxy-operator-workloads,resources=cryptomigrationpolicies;cryptomigrationpolicies/finalizers,verbs=update
// +kubebuilder:rbac:groups=epitaxy.isochore.github.io,resources=workloadcryptosummaries,verbs=get;list;watch
// +kubebuilder:rbac:groups=agility.epitaxy.isochore.github.io,resources=livecboms,verbs=get
// +kubebuilder:rbac:groups="",resources=pods;services,verbs=get;list;watch
// +kubebuilder:rbac:groups="",roleName=epitaxy-operator-workloads,resources=pods,verbs=patch
// +kubebuilder:rbac:groups="",roleName=epitaxy-operator-workloads,resources=services,verbs=create;patch
// +kubebuilder:rbac:groups=discovery.k8s.io,resources=endpointslices,verbs=list;watch
// +kubebuilder:rbac:groups=apps,resources=deployments,verbs=get;list;watch
// +kubebuilder:rbac:groups=apps,roleName=epitaxy-operator-workloads,resources=deployments,verbs=create;patch
// +kubebuilder:rbac:groups=autoscaling,resources=horizontalpodautoscalers,verbs=get;list;watch
// +kubebuilder:rbac:groups=gateway.networking.k8s.io,resources=gateways;httproutes,verbs=get;list;watch
// +kubebuilder:rbac:groups=gateway.networking.k8s.io,roleName=epitaxy-operator-workloads,resources=httproutes,verbs=patch
// +kubebuilder:rbac:groups=gateway.envoyproxy.io,resources=envoypatchpolicies;clienttrafficpolicies,verbs=get;list;watch
// +kubebuilder:rbac:groups=gateway.envoyproxy.io,roleName=epitaxy-operator-workloads,resources=envoypatchpolicies,verbs=create;patch
// +kubebuilder:rbac:groups=cert-manager.io,resources=certificaterequests,verbs=get;list;watch
// +kubebuilder:rbac:groups=cert-manager.io,roleName=epitaxy-operator-workloads,resources=certificaterequests,verbs=create;delete
// +kubebuilder:rbac:groups=cert-manager.io,namespace=epitaxy-system,resources=certificaterequests,verbs=create;delete
// +kubebuilder:rbac:groups=certificates.k8s.io,resources=clustertrustbundles,verbs=get;list;create;patch;delete
// +kubebuilder:rbac:groups=certificates.k8s.io,resources=signers,resourceNames=epitaxy.isochore.github.io/workload,verbs=attest
// +kubebuilder:rbac:groups="",namespace=epitaxy-system,resources=podtemplates,verbs=create
// +kubebuilder:rbac:groups="",namespace=epitaxy-system,resources=secrets,verbs=get;list;watch;create;patch;delete

// Reconciler reconciles CryptoMigrationPolicy objects.
type Reconciler struct {
	Client client.Client
	// APIReader reads without the cache.
	APIReader client.Reader
	Clock     clock.Clock
	Log       logr.Logger
	Agents    *agentsync.Server
	Broker    *agentsync.Broker
	// Feed is nil when no engine address is configured.
	Feed *cohortfeed.Client
	// Events wakes the reconciler for a policy. The agent server shares it.
	Events chan event.GenericEvent

	Gates     featuregate.Gates
	Protected []string
	// Namespaces are the namespaces that the operator may change. An empty list permits all of them.
	Namespaces []string
	MinMSS     int32
	// MaxRetransPerMille is --preflight-max-retrans-ratio times 1,000.
	MaxRetransPerMille int32
	STEKRotation       time.Duration
	SDSURL             string
	// PodKeyType reports whether the API server accepts a podCertificate key type.
	PodKeyType    func(ctx context.Context, keyType string) (bool, error)
	TelemetryHost string
	TelemetryPort int

	base context.Context
	stop context.CancelFunc
	mu   sync.Mutex
	rts  map[types.UID]*policyState
}

func restMapped(mgr ctrl.Manager, gvk schema.GroupVersionKind) bool {
	_, err := mgr.GetRESTMapper().RESTMapping(gvk.GroupKind(), gvk.Version)
	return err == nil
}

// SetupWithManager registers the controller. Watches of optional CRDs start only when the CRD exists.
func (r *Reconciler) SetupWithManager(mgr ctrl.Manager) error {
	r.base, r.stop = context.WithCancel(context.Background())
	r.rts = map[types.UID]*policyState{}
	if err := mgr.Add(manager.RunnableFunc(func(ctx context.Context) error {
		<-ctx.Done()
		r.stop()
		return nil
	})); err != nil {
		return err
	}
	toPolicies := handler.EnqueueRequestsFromMapFunc(r.policiesFor)
	b := ctrl.NewControllerManagedBy(mgr).
		Named("cryptomigrationpolicy").
		For(&v1alpha1.CryptoMigrationPolicy{}).
		Watches(&appsv1.Deployment{}, toPolicies).
		Watches(&discoveryv1.EndpointSlice{}, toPolicies).
		Watches(&corev1.Pod{}, toPolicies, builder.WithPredicates(predicate.Or(predicate.LabelChangedPredicate{}, nodeChanged{}))).
		WatchesRawSource(source.Channel(r.Events, &handler.EnqueueRequestForObject{}))
	if restMapped(mgr, schema.GroupVersionKind{Group: gwapiv1.GroupName, Version: "v1", Kind: "Gateway"}) {
		b = b.Watches(&gwapiv1.Gateway{}, toPolicies).Watches(&gwapiv1.HTTPRoute{}, toPolicies)
	}
	if gvk := (schema.GroupVersionKind{Group: "gateway.envoyproxy.io", Version: "v1alpha1", Kind: "EnvoyPatchPolicy"}); restMapped(mgr, gvk) {
		epp := &unstructured.Unstructured{}
		epp.SetGroupVersionKind(gvk)
		b = b.Owns(epp)
	}
	return b.Complete(r)
}

// nodeChanged passes pod updates that bind a pod to a node or start its deletion.
type nodeChanged struct{ predicate.Funcs }

func (nodeChanged) Update(e event.UpdateEvent) bool {
	o, n := e.ObjectOld.(*corev1.Pod), e.ObjectNew.(*corev1.Pod)
	return o.Spec.NodeName != n.Spec.NodeName || (o.DeletionTimestamp == nil) != (n.DeletionTimestamp == nil)
}

func (r *Reconciler) policiesFor(ctx context.Context, o client.Object) []reconcile.Request {
	var list v1alpha1.CryptoMigrationPolicyList
	opts := []client.ListOption{}
	pod, isPod := o.(*corev1.Pod)
	if !isPod {
		opts = append(opts, client.InNamespace(o.GetNamespace()))
	}
	if err := r.Client.List(ctx, &list, opts...); err != nil {
		r.Log.Error(err, "list policies for a watch event")
		return nil
	}
	var out []reconcile.Request
	for i := range list.Items {
		if !isPod || agentsync.Selects(&list.Items[i], pod, r.Broker.EnvoyGatewayNamespace) {
			out = append(out, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&list.Items[i])})
		}
	}
	return out
}

// Trigger wakes the reconciler for one policy.
func (r *Reconciler) Trigger(ctx context.Context, key types.NamespacedName) {
	ev := event.GenericEvent{Object: &v1alpha1.CryptoMigrationPolicy{}}
	ev.Object.SetNamespace(key.Namespace)
	ev.Object.SetName(key.Name)
	select {
	case r.Events <- ev:
	case <-ctx.Done():
	}
}

func (r *Reconciler) Reconcile(ctx context.Context, req reconcile.Request) (reconcile.Result, error) {
	var p v1alpha1.CryptoMigrationPolicy
	if err := r.Client.Get(ctx, req.NamespacedName, &p); err != nil {
		return reconcile.Result{}, client.IgnoreNotFound(err)
	}
	permitted := r.permitted(p.Namespace)
	if p.DeletionTimestamp != nil && permitted {
		done, err := r.finalize(ctx, &p)
		if err == nil && !done {
			return reconcile.Result{RequeueAfter: 2 * time.Second}, nil
		}
		return reconcile.Result{}, err
	}
	if permitted && controllerutil.AddFinalizer(&p, finalizer) {
		if err := r.Client.Update(ctx, &p); err != nil {
			return reconcile.Result{}, fmt.Errorf("add finalizer: %w", err)
		}
	}
	now := r.Clock.Now()
	orig := p.Status.DeepCopy()
	st := &p.Status
	if st.CurrentStage == "" {
		if err := initStatus(&p, now); err != nil {
			return reconcile.Result{}, err
		}
	}
	st.ObservedGeneration = p.Generation
	if !permitted {
		st.TargetPodSelector = nil // an earlier list can have had this namespace; the certificate broker reads the selector
	}

	t, err := r.resolve(ctx, &p)
	if res, done, err := r.blocked(ctx, &p, orig, t, err, now); done {
		return res, err
	}
	st.TargetPodSelector = t.selector

	rt := r.runtimeFor(&p)
	rt.sync(&p, now)
	wcs := r.summary(ctx, t, st)
	ring, err := r.stekRing(ctx, &p, now)
	if err != nil {
		return reconcile.Result{}, err
	}

	// Publish the directive of the persisted generation. A content change needs
	// a new generation first, and the generation persists before it is sent.
	key := req.NamespacedName
	pl := PlanFor(&p, now, r.Gates)
	d, hash := directive(&p, pl, ring)
	podsByNode, err := r.bindings(ctx, &p, t)
	if err != nil {
		return reconcile.Result{}, err
	}
	// Bindings are outside the generation: a pod change sends new bindings and no new directive.
	r.Agents.SetBindings(key, podsByNode)
	nodes := map[string]*agilityv1.StageDirective{}
	for node := range podsByNode {
		nodes[node] = d
	}
	rt.mu.Lock()
	gen := st.RolloutGeneration
	bump := gen == orig.RolloutGeneration && rt.hashGen == gen && rt.hash != hash
	if rt.hashGen < gen {
		rt.hashGen, rt.hash = gen, hash
	}
	rt.mu.Unlock()
	if _, conflict := r.Agents.Progress(key); conflict {
		bump = true
	}
	// The status update event of the policy starts the next reconcile.
	if bump {
		st.RolloutGeneration++
		pendingGeneration(&p, now)
		return r.writeStatus(ctx, &p, orig, reconcile.Result{})
	}
	if gen != orig.RolloutGeneration {
		return r.writeStatus(ctx, &p, orig, reconcile.Result{})
	}
	r.Agents.Publish(key, uint64(gen), nodes)
	if err := r.collect(ctx, &p); err != nil {
		return reconcile.Result{}, err
	}

	dp, dpMsg, err := r.applyDataPlane(ctx, &p, t, pl)
	if err != nil {
		var u *unresolved
		if errors.As(err, &u) {
			meta.SetStatusCondition(&st.Conditions, cond(&p, now, CondTargetResolved, metav1.ConditionFalse, u.reason, u.msg))
			return r.writeStatus(ctx, &p, orig, reconcile.Result{RequeueAfter: maxRequeue})
		}
		return reconcile.Result{}, err
	}
	pending, _ := r.Agents.Progress(key)
	o := Observation{
		Now: now, Programmed: dp && len(pending) == 0, BaselineInWindow: rt.baselineInWindow(),
		STEKDrainDone: !pl.STEK || stek.DrainDone(ring, now), Evidence: rt.lastEvidence(), ProxyProtocol: t.proxyProtocol,
	}
	if o.Callers, err = r.classicalCallers(ctx, &p, t, wcs, now); err != nil {
		return reconcile.Result{}, err
	}
	setCheck(&p, now, CondClassicalCallers, callersCondition(&p, o.Callers))
	for i := range t.pods {
		if pod := &t.pods[i]; pod.Labels[LabelCanaryOf] != "" && pod.Annotations[AnnotationInjected] == "" {
			o.UninjectedCanary = append(o.UninjectedCanary, pod.Name)
		}
	}
	if p.Spec.DowngradeProtection.Mode == "SocketReset" && slices.Contains(guardStages, st.CurrentStage) {
		o.Unguarded = unguarded(t.pods)
		setCheck(&p, now, CondPodsGuarded, podsGuarded(st, o.Unguarded))
	} else {
		meta.RemoveStatusCondition(&st.Conditions, CondPodsGuarded)
	}
	switch {
	case !dp:
		meta.SetStatusCondition(&st.Conditions, cond(&p, now, CondDataPlaneProgrammed, metav1.ConditionFalse, "DataPlanePending", dpMsg))
	case len(pending) > 0:
		meta.SetStatusCondition(&st.Conditions, cond(&p, now, CondDataPlaneProgrammed, metav1.ConditionFalse, "AgentsPending", fmt.Sprintf("agents on %v have not acknowledged generation %d", pending, gen)))
	default:
		meta.SetStatusCondition(&st.Conditions, cond(&p, now, CondDataPlaneProgrammed, metav1.ConditionTrue, "Programmed", fmt.Sprintf("generation %d is programmed", gen)))
	}

	switch st.CurrentStage {
	case PreFlight:
		res, _, err := r.preflight(ctx, &p, st, t, wcs, dp, dpMsg, now, nil)
		if err != nil {
			return reconcile.Result{}, err
		}
		o.PreFlightPassed = allTrue(res, preflightChecks)
		if rq := p.Spec.RolloutStrategy.RequirePreFlightChecks; rq != nil && !*rq {
			o.PreFlightPassed = !slices.ContainsFunc(slices.Collect(maps.Values(res)), func(c check) bool { return c.hard })
		}
	case TrustSync:
		res, certs, err := r.preflight(ctx, &p, st, t, wcs, dp, dpMsg, now, pqcChecks)
		if err != nil {
			return reconcile.Result{}, err
		}
		o.PQCChecksPassed = allTrue(res, pqcChecks)
		o.TrustSynced, err = r.trustSync(ctx, &p, t, certs, now)
		if err != nil {
			return reconcile.Result{}, err
		}
	}
	// The intermediates and landmarks of an issuer change while callers use them.
	if st.CurrentStage == PurePQCCanary || st.CurrentStage == PurePQCEnforced {
		if _, err := r.publishTrust(ctx, &p, nil, now); err != nil {
			return reconcile.Result{}, err
		}
	}
	o.Trip = r.acceptTrip(key, st, rt)

	tr := Advance(&p, st, o)
	if st.RolloutGeneration != gen {
		pendingGeneration(&p, now)
	}
	recordHeld(ctx, &p)
	st.CohortHash.WeightBps = PlanFor(&p, now, r.Gates).WeightBps
	res, err := r.writeStatus(ctx, &p, orig, reconcile.Result{RequeueAfter: r.requeueAfter(&p, now)})
	if err == nil && tr.TripStage != "" {
		// Counted after the write, so a conflict retry does not count the trip twice.
		tier := "cluster"
		if st.Breaker.Reason == "LocalFuse" {
			tier = "local"
		}
		tripCounter.Add(ctx, 1, metric.WithAttributes(attribute.String("namespace", p.Namespace), attribute.String("policy", p.Name),
			attribute.String("stage", tr.TripStage), attribute.String("tier", tier), attribute.String("trigger_reason", st.Breaker.Reason)))
		r.Log.Info("breaker tripped", "policy", key, "stage", tr.TripStage, "reason", st.Breaker.Reason, "trippedGeneration", st.Breaker.TrippedGeneration)
	}
	return res, err
}

// collect removes brokered CertificateRequests without an owner whose pod is
// gone: those of Envoy pods in the policy namespace and the telemetry client
// certificates in epitaxy-system.
func (r *Reconciler) collect(ctx context.Context, p *v1alpha1.CryptoMigrationPolicy) error {
	if p.Spec.RolloutStrategy.ExecutionMode != Downstream {
		return nil
	}
	for _, ns := range []string{p.Namespace, agentsync.SystemNamespace} {
		if err := r.Broker.Collect(ctx, ns); err != nil {
			return err
		}
	}
	return nil
}

func setCheck(p *v1alpha1.CryptoMigrationPolicy, now time.Time, condition string, c check) {
	meta.SetStatusCondition(&p.Status.Conditions, cond(p, now, condition, c.status, c.reason, c.msg))
}

// pendingGeneration marks a new generation as not programmed yet.
func pendingGeneration(p *v1alpha1.CryptoMigrationPolicy, now time.Time) {
	meta.SetStatusCondition(&p.Status.Conditions, cond(p, now, CondDataPlaneProgrammed, metav1.ConditionFalse, "Pending",
		fmt.Sprintf("generation %d is not programmed yet", p.Status.RolloutGeneration)))
}

func initStatus(p *v1alpha1.CryptoMigrationPolicy, now time.Time) error {
	seed := make([]byte, 8)
	if _, err := rand.Read(seed); err != nil {
		return fmt.Errorf("generate cohort hash seed: %w", err)
	}
	st := &p.Status
	st.CurrentStage, st.RolloutGeneration, st.StageGeneration = Observe, 1, 1
	st.StageEnteredAt = &metav1.Time{Time: now}
	st.CohortHash = &v1alpha1.CohortHashStatus{Seed: hex.EncodeToString(seed)}
	st.Breaker = v1alpha1.BreakerStatus{State: Closed}
	setProgressing(p, st, now, metav1.ConditionFalse, ReasonProgramming, "the data plane of the stage is not programmed yet")
	return nil
}

// blocked handles a policy without a usable target: unresolved, or in conflict with an older policy.
func (r *Reconciler) blocked(ctx context.Context, p *v1alpha1.CryptoMigrationPolicy, orig *v1alpha1.CryptoMigrationPolicyStatus, t *target, err error, now time.Time) (reconcile.Result, bool, error) {
	st := &p.Status
	var u *unresolved
	switch {
	case errors.As(err, &u):
		meta.SetStatusCondition(&st.Conditions, cond(p, now, CondTargetResolved, metav1.ConditionFalse, u.reason, u.msg))
		res, err := r.writeStatus(ctx, p, orig, reconcile.Result{RequeueAfter: maxRequeue})
		return res, true, err
	case err != nil:
		return reconcile.Result{}, true, err
	}
	meta.SetStatusCondition(&st.Conditions, cond(p, now, CondTargetResolved, metav1.ConditionTrue, "Resolved", t.key))
	older, err := r.olderPolicy(ctx, p, t.key)
	if err != nil {
		return reconcile.Result{}, true, err
	}
	if older != "" {
		st.TargetPodSelector = nil // the certificate broker accepts exactly one policy for a pod
		meta.SetStatusCondition(&st.Conditions, cond(p, now, CondConflict, metav1.ConditionTrue, "SelectedByOlderPolicy", "policy "+older+" selects "+t.key))
		res, err := r.writeStatus(ctx, p, orig, reconcile.Result{RequeueAfter: maxRequeue})
		return res, true, err
	}
	meta.SetStatusCondition(&st.Conditions, cond(p, now, CondConflict, metav1.ConditionFalse, "NoConflict", "no other policy selects "+t.key))
	return reconcile.Result{}, false, nil
}

func (r *Reconciler) olderPolicy(ctx context.Context, p *v1alpha1.CryptoMigrationPolicy, key string) (string, error) {
	var list v1alpha1.CryptoMigrationPolicyList
	if err := r.Client.List(ctx, &list); err != nil {
		return "", fmt.Errorf("list policies: %w", err)
	}
	for i := range list.Items {
		o := &list.Items[i]
		if o.UID == p.UID || o.DeletionTimestamp != nil {
			continue
		}
		tie := o.CreationTimestamp.Equal(&p.CreationTimestamp) && o.Namespace+"/"+o.Name < p.Namespace+"/"+p.Name
		if !o.CreationTimestamp.Before(&p.CreationTimestamp) && !tie {
			continue
		}
		if k, err := r.workloadKey(ctx, o); err == nil && k == key {
			return o.Namespace + "/" + o.Name, nil
		}
	}
	return "", nil
}

// summary copies the engine observations of the WorkloadCryptoSummary into the status.
func (r *Reconciler) summary(ctx context.Context, t *target, st *v1alpha1.CryptoMigrationPolicyStatus) *v1alpha1.WorkloadCryptoSummary {
	if t.summaryName == "" {
		return nil
	}
	var wcs v1alpha1.WorkloadCryptoSummary
	if err := r.Client.Get(ctx, client.ObjectKey{Namespace: t.summaryNamespace, Name: t.summaryName}, &wcs); err != nil {
		if client.IgnoreNotFound(err) != nil {
			r.Log.Error(err, "get WorkloadCryptoSummary", "name", t.summaryName)
		}
		return nil
	}
	st.WorkloadSummaryRef = t.summaryNamespace + "/" + t.summaryName
	st.MinObservedPathMssBytes = wcs.Status.MinObservedPathMssBytes
	st.ObservedPqcHandshakeRatio = ObservedPqcRatio(wcs.Status.HandshakesByGroupClass)
	st.LatestCbomDigest, st.LatestCbomOciUri = wcs.Status.LatestCbomDigest, wcs.Status.LatestCbomOciUri
	st.BlockingLegacyPeers = nil
	for _, c := range wcs.Status.TopBlockingLegacyCallers {
		st.BlockingLegacyPeers = append(st.BlockingLegacyPeers, c.Identity)
	}
	return &wcs
}

// stekRing rotates the ring at entry to HybridEnforced and every rotation
// interval after that, and removes drained epochs.
func (r *Reconciler) stekRing(ctx context.Context, p *v1alpha1.CryptoMigrationPolicy, now time.Time) (*agilityv1.EpochStekRing, error) {
	st := &p.Status
	if p.Spec.CredentialBindings.DeliveryMode != EnvoySds {
		meta.SetStatusCondition(&st.Conditions, cond(p, now, CondSessionTickets, metav1.ConditionTrue, "DeliveryModeWithoutSds",
			"session ticket keys are managed only for EnvoySds; the CBOM still counts PSK resumptions"))
		return nil, nil
	}
	meta.RemoveStatusCondition(&st.Conditions, CondSessionTickets)
	if !PlanFor(p, now, r.Gates).STEK {
		return nil, nil
	}
	name, err := stek.SecretName(p.Namespace, p.Name)
	if err != nil {
		return nil, err
	}
	// A live read: the cache may not hold the ring that the last reconcile stored.
	ring, err := stek.Load(ctx, r.APIReader, systemNamespace, name)
	if err != nil {
		return nil, err
	}
	next := stek.Prune(ring, now)
	if ring == nil || !now.Before(ring.GetDrainStart().AsTime().Add(r.STEKRotation)) {
		if next, err = stek.Rotate(next, now, p.Spec.CredentialBindings.StekDrainDuration.Duration); err != nil {
			return nil, err
		}
	}
	if next != ring {
		if err := stek.Store(ctx, r.Client, systemNamespace, name, next); err != nil {
			return nil, err
		}
	}
	st.ActiveStekEpoch = int64(next.GetActive().GetEpoch())
	return next, nil
}

func (r *Reconciler) applyDataPlane(ctx context.Context, p *v1alpha1.CryptoMigrationPolicy, t *target, pl Plan) (bool, string, error) {
	if p.Spec.RolloutStrategy.ExecutionMode == Downstream {
		return r.applyEnvoy(ctx, p, t, pl)
	}
	return r.applyReplicas(ctx, p, t, pl)
}

// acceptTrip returns the trip evidence that the breaker accepts: a cluster
// verdict on the current generation, or a fuse report with a generation at or
// above the first generation of the current stage.
func (r *Reconciler) acceptTrip(key types.NamespacedName, st *v1alpha1.CryptoMigrationPolicyStatus, rt *policyState) *Trip {
	if st.Breaker.State != Closed || !breakerArmed(st.CurrentStage) {
		return nil
	}
	cluster := rt.clusterTrip(st.RolloutGeneration)
	if cluster != nil && cluster.Generation >= st.StageGeneration {
		return cluster
	}
	if f := r.Agents.FuseTrip(key); f != nil {
		g := int64(f.GetGeneration())
		if g >= st.StageGeneration && g > st.Breaker.TrippedGeneration && g <= st.RolloutGeneration {
			return &Trip{Generation: g, Reason: "LocalFuse"}
		}
	}
	return nil
}

func (r *Reconciler) trustSync(ctx context.Context, p *v1alpha1.CryptoMigrationPolicy, t *target, certs []testCert, now time.Time) (bool, error) {
	st := &p.Status
	set := func(s metav1.ConditionStatus, reason, msg string) {
		meta.SetStatusCondition(&st.Conditions, cond(p, now, CondTrustSynced, s, reason, msg))
	}
	anchors := pqcAnchors(certs)
	if anchors == nil {
		set(metav1.ConditionUnknown, "AnchorUnavailable", "the PQC test certificate has no CA yet")
		return false, nil
	}
	if c, err := r.publishTrust(ctx, p, anchors, now); err != nil {
		return false, err
	} else if c.status != metav1.ConditionTrue {
		set(c.status, c.reason, c.msg)
		return false, nil
	}
	callers, ok, err := r.trustCallers(ctx, t)
	if err != nil {
		return false, err
	}
	if !ok {
		set(metav1.ConditionUnknown, "CallersUnknown", "the LiveCBOM of the workload is not available")
		return false, nil
	}
	st.UnsyncedTrustCallers, err = r.unsynced(ctx, p, callers, anchors)
	if err != nil {
		return false, err
	}
	if len(st.UnsyncedTrustCallers) > 0 {
		set(metav1.ConditionFalse, "CallersUnsynced", fmt.Sprintf("%d callers lack the PQC trust anchors; "+
			"project ClusterTrustBundle %s by name, or by signerName with the label %s: %s", len(st.UnsyncedTrustCallers), TrustBundleName(p), LabelPolicyNamespace, p.Namespace))
		return false, nil
	}
	if c := meta.FindStatusCondition(st.Conditions, CondTrustPublished); now.Sub(c.LastTransitionTime.Time) < trustPropagation {
		set(metav1.ConditionUnknown, "WaitingForKubelet", fmt.Sprintf("the callers select the trust anchors; the kubelets write them into running pods within %s of the publication", trustPropagation))
		return false, nil
	}
	set(metav1.ConditionTrue, "Synced", fmt.Sprintf("all %d in-cluster callers have the PQC trust anchors", len(callers)))
	return true, nil
}

func (r *Reconciler) requeueAfter(p *v1alpha1.CryptoMigrationPolicy, now time.Time) time.Duration {
	d := maxRequeue
	soak := p.Spec.RolloutStrategy.StepSoakDuration.Duration
	start := time.Time{}
	if c := meta.FindStatusCondition(p.Status.Conditions, CondProgressing); c != nil && c.Reason == ReasonSoaking {
		start = c.LastTransitionTime.Time
	}
	if p.Status.CurrentStage == Observe && p.Status.StageEnteredAt != nil {
		start = p.Status.StageEnteredAt.Time
	}
	if !start.IsZero() {
		if left := start.Add(soak).Sub(now); left > 0 && left < d {
			d = left
		}
	}
	return d
}

func (r *Reconciler) writeStatus(ctx context.Context, p *v1alpha1.CryptoMigrationPolicy, orig *v1alpha1.CryptoMigrationPolicyStatus, res reconcile.Result) (reconcile.Result, error) {
	if equalJSON(orig, &p.Status) {
		return res, nil
	}
	if err := r.Client.Status().Update(ctx, p); err != nil {
		return reconcile.Result{}, fmt.Errorf("update status: %w", err)
	}
	return res, nil
}

// finalize reverts what the operator changed outside owned objects, then removes the finalizer.
// It reports false while the workload is not restored yet.
func (r *Reconciler) finalize(ctx context.Context, p *v1alpha1.CryptoMigrationPolicy) (bool, error) {
	if !controllerutil.ContainsFinalizer(p, finalizer) {
		return true, nil
	}
	key := client.ObjectKeyFromObject(p)
	if t, err := r.resolve(ctx, p); err == nil && t.deployment != nil {
		// The Observe configuration: no canary backendRefs, no canary pods, wide baseline Services, all replicas on the target.
		restore := p.DeepCopy()
		restore.Status.CurrentStage, restore.Status.Breaker.State = Observe, Closed
		done, _, err := r.applyReplicas(ctx, restore, t, Plan{})
		if err != nil || !done {
			return false, err
		}
		// The webhook marks pods of an enforced stage as canary. With that label they would stay the canary
		// of the next policy, which then never sees a baseline.
		if n, err := r.setCohort(ctx, t.deployment, nil); err != nil || n > 0 {
			return false, err
		}
	}
	if name, err := stek.SecretName(p.Namespace, p.Name); err == nil {
		s := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: systemNamespace, Name: name}}
		if err := r.Client.Delete(ctx, s); client.IgnoreNotFound(err) != nil {
			return false, fmt.Errorf("delete STEK Secret: %w", err)
		}
	}
	ctb := &certificatesv1.ClusterTrustBundle{ObjectMeta: metav1.ObjectMeta{Name: TrustBundleName(p)}}
	if err := r.Client.Delete(ctx, ctb); client.IgnoreNotFound(err) != nil && !meta.IsNoMatchError(err) {
		return false, fmt.Errorf("delete ClusterTrustBundle: %w", err)
	}
	r.Agents.Forget(key)
	r.forget(p.UID)
	meta.RemoveStatusCondition(&p.Status.Conditions, CondRollbackHeld)
	recordHeld(ctx, p)
	controllerutil.RemoveFinalizer(p, finalizer)
	if err := r.Client.Update(ctx, p); err != nil && !apierrors.IsNotFound(err) {
		return false, fmt.Errorf("remove finalizer: %w", err)
	}
	return true, nil
}
