// SPDX-License-Identifier: Apache-2.0

package rollout

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	appsv1ac "k8s.io/client-go/applyconfigurations/apps/v1"
	corev1ac "k8s.io/client-go/applyconfigurations/core/v1"
	metav1ac "k8s.io/client-go/applyconfigurations/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gwapiv1 "sigs.k8s.io/gateway-api/apis/v1"

	v1alpha1 "github.com/isochore/valence/api/v1alpha1"
	"github.com/isochore/valence/internal/agentsync"
	"github.com/isochore/valence/internal/xds"
)

const fieldOwner = client.FieldOwner("valence-operator")

func ownerRef(p *v1alpha1.CryptoMigrationPolicy) metav1.OwnerReference {
	return *metav1.NewControllerRef(p, v1alpha1.SchemeGroupVersion.WithKind("CryptoMigrationPolicy"))
}

// applyEnvoy programs DownstreamListenerWeighted. The step counts as applied
// only when the policy reports Accepted=True and Programmed=True for the
// Gateway at its current generation.
func (r *Reconciler) applyEnvoy(ctx context.Context, p *v1alpha1.CryptoMigrationPolicy, t *target, pl Plan) (bool, string, error) {
	seed, err := strconv.ParseUint(p.Status.CohortHash.Seed, 16, 64)
	if err != nil {
		return false, "", fmt.Errorf("cohort hash seed: %w", err)
	}
	c := xds.Config{
		Namespace: p.Namespace, Policy: p.Name, Gateway: t.gateway.Name, Listeners: t.listeners,
		KeepCertificate: p.Spec.CredentialBindings.DeliveryMode == ExistingCertificate,
		BaselineSecret:  xds.SecretName(p.Namespace, p.Name, "baseline"),
		WeightBps:       pl.WeightBps, Seed: seed,
		CanaryCurves: pl.CanaryCurves, BaselineCurves: pl.BaselineCurves,
		MinTLS13: pl.ProxyReject, STEK: pl.STEK,
		SDSURL: r.SDSURL, TelemetryHost: r.TelemetryHost, TelemetryPort: r.TelemetryPort,
	}
	if pl.ExemptionCurves != nil {
		c.ExemptionCurves = pl.ExemptionCurves
		for _, e := range p.Spec.DowngradeProtection.Exemptions {
			c.Exemptions = append(c.Exemptions, xds.Exemption{SourceCIDRs: e.SourceCIDRs, ServerNames: e.ServerNames})
		}
	}
	u, err := xds.EnvoyPatchPolicy(c)
	if err != nil {
		return false, "", err
	}
	u.SetOwnerReferences([]metav1.OwnerReference{ownerRef(p)})
	if err := r.Client.Apply(ctx, client.ApplyConfigurationFromUnstructured(u), fieldOwner, client.ForceOwnership); err != nil {
		return false, "", fmt.Errorf("apply EnvoyPatchPolicy: %w", err)
	}
	// Apply stored the live object in u. The cache can still hold the last generation, which is programmed.
	ok, msg := envoyPatchProgrammed(u, t.gateway.Name)
	for _, l := range t.targets {
		// The patch leaves such a listener out, so the other listeners keep their rollback.
		if !listenerCondition(t.gateway, l.Name, gwapiv1.ListenerConditionProgrammed) {
			ok, msg = false, "listener "+string(l.Name)+" does not report Programmed=True"
		}
	}
	return ok, msg, nil
}

func envoyPatchProgrammed(epp *unstructured.Unstructured, gateway string) (bool, string) {
	ancestors, _, _ := unstructured.NestedSlice(epp.Object, "status", "ancestors")
	for _, a := range ancestors {
		var as gwapiv1.PolicyAncestorStatus
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(a.(map[string]any), &as); err != nil {
			continue
		}
		if as.AncestorRef.Kind == nil || *as.AncestorRef.Kind != "Gateway" || string(as.AncestorRef.Name) != gateway {
			continue
		}
		for _, t := range []string{string(gwapiv1.PolicyConditionAccepted), "Programmed"} {
			c := meta.FindStatusCondition(as.Conditions, t)
			if c == nil || c.Status != metav1.ConditionTrue || c.ObservedGeneration != epp.GetGeneration() {
				msg := "EnvoyPatchPolicy is not " + t
				if c != nil {
					msg += ": " + c.Message
				}
				return false, msg
			}
		}
		return true, ""
	}
	return false, "EnvoyPatchPolicy has no status for Gateway " + gateway
}

// canaryName is the canary Deployment of a target.
func canaryName(target string) string { return target + canarySuffix }

// applyReplicas programs ReplicaCanary and UpstreamBackendWeighted: the canary
// Deployment runs c = ceil(R * s / 100) pods and the target R - c, where R is
// the sum of both, which equals the target replica count at stage entry.
func (r *Reconciler) applyReplicas(ctx context.Context, p *v1alpha1.CryptoMigrationPolicy, t *target, pl Plan) (bool, string, error) {
	d := t.deployment
	var canary appsv1.Deployment
	err := r.Client.Get(ctx, client.ObjectKey{Namespace: d.Namespace, Name: canaryName(d.Name)}, &canary)
	exists := err == nil
	if err := client.IgnoreNotFound(err); err != nil {
		return false, "", fmt.Errorf("get canary Deployment: %w", err)
	}
	upstream := p.Spec.RolloutStrategy.ExecutionMode == Upstream
	// ReplicaCanary moves replicas from the target to the canary. Upstream
	// routes by weight, so the target keeps all its replicas and the baseline
	// Services never lose endpoints; the canary adds ceil(R * s / 100) pods.
	total := replicas(d)
	if exists && !upstream {
		total = totalReplicas(d, &canary)
	}
	c := CanaryReplicas(total, pl.ReplicaPercent)
	if !upstream && total > 1 {
		// ceil gives all pods to the last step of a small workload. One target pod must stay: it serves
		// while the canary pods start and after a rollback, and it is the baseline of the breaker.
		c = min(c, total-1)
	}
	manage := (exists || c > 0) && !upstream
	// In UpstreamBackendWeighted the baseline Services select only baseline
	// pods, so the route weight is the canary share. The canary starts only
	// after every baseline Service is narrowed.
	narrowed := false
	if upstream {
		var msg string
		if narrowed, msg, err = r.baselineSplit(ctx, d, c > 0, exists); err != nil {
			return false, "", err
		}
		if c > 0 && !narrowed {
			if err := r.applyTarget(ctx, d, false, 0, pl.RestartKey, true); err != nil {
				return false, "", err
			}
			return false, msg, nil
		}
	}
	if pl.LabelRollback && exists && !upstream {
		if err := r.unlabelCanaryPods(ctx, d); err != nil {
			return false, "", err
		}
	}
	if upstream && exists && c == 0 {
		// The traffic leaves the canary before its pods stop.
		if ok, msg, err := r.applyRoutes(ctx, p, t, pl); err != nil || !ok {
			return false, msg, err
		}
	}
	if exists || c > 0 {
		if err := r.applyCanaryDeployment(ctx, p, d, c, total); err != nil {
			return false, "", err
		}
	}
	if err := r.applyTarget(ctx, d, manage, total-c, pl.RestartKey, upstream && narrowed); err != nil {
		return false, "", err
	}
	if upstream {
		if c > 0 {
			// A route weight on pods that are not ready gives errors to users, and the breaker does not see
			// them: the gateway answers without a handshake.
			if err := r.APIReader.Get(ctx, client.ObjectKey{Namespace: d.Namespace, Name: canaryName(d.Name)}, &canary); err != nil {
				return false, "", fmt.Errorf("get canary Deployment: %w", err)
			}
			if replicas(&canary) != c || !rolledOut(&canary) {
				return false, "Deployment " + canaryName(d.Name) + " has not rolled out; the route keeps its weights", nil
			}
		}
		ok, msg, err := r.applyRoutes(ctx, p, t, pl)
		if err != nil || !ok {
			return false, msg, err
		}
		if c == 0 && narrowed {
			return false, "the baseline Services still select only baseline pods", nil
		}
	}
	return r.replicasProgrammed(ctx, d, pl)
}

// baselineSplit narrows the baseline Services to valence.isochore.github.io/cohort=baseline
// when split is true, and widens them back when the canary pods are gone. A
// Service narrows only when every target pod that it selects carries the
// label, so it never loses all endpoints. It reports whether the Services are narrowed.
func (r *Reconciler) baselineSplit(ctx context.Context, d *appsv1.Deployment, split, canaryExists bool) (bool, string, error) {
	var svcs corev1.ServiceList
	if err := r.Client.List(ctx, &svcs, client.InNamespace(d.Namespace)); err != nil {
		return false, "", fmt.Errorf("list services: %w", err)
	}
	baselines := baselineServices(svcs.Items, d)
	narrowedNow := func(s *corev1.Service) bool { return s.Spec.Selector[LabelCohort] == "baseline" }
	if !split {
		if canaryExists {
			pods, _, err := r.canaryPodsAndServices(ctx, d)
			if err != nil {
				return false, "", err
			}
			if len(pods) > 0 {
				return slices.ContainsFunc(baselines, func(s corev1.Service) bool { return narrowedNow(&s) }), "waiting for the canary pods to stop before the baseline Services widen", nil
			}
		}
		for i := range baselines {
			if narrowedNow(&baselines[i]) {
				if err := r.patchSelector(ctx, &baselines[i], nil); err != nil {
					return false, "", err
				}
			}
		}
		return false, "", nil
	}
	// Every target pod gets the label now; the template change keeps it on new pods.
	if n, err := r.setCohort(ctx, d, ptr.To("baseline")); err != nil {
		return false, "", err
	} else if n > 0 {
		return false, fmt.Sprintf("labeled %d target pods with %s=baseline", n, LabelCohort), nil
	}
	for i := range baselines {
		if narrowedNow(&baselines[i]) {
			continue
		}
		if err := r.patchSelector(ctx, &baselines[i], ptr.To("baseline")); err != nil {
			return false, "", err
		}
	}
	return true, "", nil
}

// setCohort sets or removes label valence.isochore.github.io/cohort of the target pods and returns the number of pods that it changed.
func (r *Reconciler) setCohort(ctx context.Context, d *appsv1.Deployment, value *string) (int, error) {
	sel, err := metav1.LabelSelectorAsSelector(d.Spec.Selector)
	if err != nil {
		return 0, fmt.Errorf("target selector: %w", err)
	}
	var pods corev1.PodList
	if err := r.Client.List(ctx, &pods, client.InNamespace(d.Namespace), client.MatchingLabelsSelector{Selector: sel}); err != nil {
		return 0, fmt.Errorf("list target pods: %w", err)
	}
	patch, _ := json.Marshal(map[string]any{"metadata": map[string]any{"labels": map[string]any{LabelCohort: value}}})
	changed := 0
	for i := range pods.Items {
		pod := &pods.Items[i]
		if pod.Labels[LabelCanaryOf] != "" || pod.DeletionTimestamp != nil || pod.Labels[LabelCohort] == ptr.Deref(value, "") {
			continue
		}
		changed++
		if err := r.Client.Patch(ctx, pod, client.RawPatch(types.MergePatchType, patch)); client.IgnoreNotFound(err) != nil {
			return 0, fmt.Errorf("set the cohort of pod %s: %w", pod.Name, err)
		}
	}
	return changed, nil
}

// CanaryReplicas is ceil(total * percent / 100).
func CanaryReplicas(total, percent int32) int32 {
	if percent <= 0 || total <= 0 {
		return 0
	}
	return int32((int64(total)*int64(percent) + 99) / 100)
}

func replicas(d *appsv1.Deployment) int32 {
	if d.Spec.Replicas == nil {
		return 1
	}
	return *d.Spec.Replicas
}

// totalReplicas is the sum of the target and the canary. The operator writes the canary first, so after a
// failure between the two writes the target still has the replicas that annotation AnnotationReplicaMove
// records, and the recorded total counts. Any other count of the target is one that a user or an autoscaler set.
func totalReplicas(target, canary *appsv1.Deployment) int32 {
	var from, total int32
	if _, err := fmt.Sscanf(canary.Annotations[AnnotationReplicaMove], "%d/%d", &from, &total); err == nil && from == replicas(target) {
		return total
	}
	return replicas(target) + replicas(canary)
}

func (r *Reconciler) applyCanaryDeployment(ctx context.Context, p *v1alpha1.CryptoMigrationPolicy, target *appsv1.Deployment, n, total int32) error {
	tpl := target.Spec.Template.DeepCopy()
	tpl.Labels = maps.Clone(tpl.Labels)
	if tpl.Labels == nil {
		tpl.Labels = map[string]string{}
	}
	tpl.Labels[LabelCohort], tpl.Labels[LabelCanaryOf] = "canary", target.Name
	d := &appsv1.Deployment{
		TypeMeta: metav1.TypeMeta{APIVersion: "apps/v1", Kind: "Deployment"},
		ObjectMeta: metav1.ObjectMeta{
			Name: canaryName(target.Name), Namespace: target.Namespace, OwnerReferences: []metav1.OwnerReference{ownerRef(p)},
			Annotations: map[string]string{AnnotationReplicaMove: fmt.Sprintf("%d/%d", replicas(target), total)},
		},
		Spec: appsv1.DeploymentSpec{
			Replicas: &n,
			Selector: &metav1.LabelSelector{MatchLabels: map[string]string{LabelCohort: "canary", LabelCanaryOf: target.Name}},
			Template: *tpl,
		},
	}
	obj, err := runtime.DefaultUnstructuredConverter.ToUnstructured(d)
	if err != nil {
		return fmt.Errorf("convert canary Deployment: %w", err)
	}
	unstructured.RemoveNestedField(obj, "status")
	unstructured.RemoveNestedField(obj, "metadata", "creationTimestamp")
	unstructured.RemoveNestedField(obj, "spec", "template", "metadata", "creationTimestamp")
	if err := r.Client.Apply(ctx, client.ApplyConfigurationFromUnstructured(&unstructured.Unstructured{Object: obj}), fieldOwner, client.ForceOwnership); err != nil {
		return fmt.Errorf("apply canary Deployment: %w", err)
	}
	return nil
}

// patchSelector sets or removes the valence.isochore.github.io/cohort entry of a Service
// selector. The selector is an atomic map for server-side apply, so a merge
// patch changes the one entry and keeps every other entry of the owner.
func (r *Reconciler) patchSelector(ctx context.Context, svc *corev1.Service, value *string) error {
	patch, _ := json.Marshal(map[string]any{"spec": map[string]any{"selector": map[string]any{LabelCohort: value}}})
	if err := r.Client.Patch(ctx, svc, client.RawPatch(types.MergePatchType, patch), fieldOwner); err != nil {
		return fmt.Errorf("patch the selector of Service %s: %w", svc.Name, err)
	}
	return nil
}

// applyTarget owns only spec.replicas, the restart annotation and the baseline
// cohort label of the target template. Every apply repeats all of them,
// because an apply that leaves out an owned field removes it.
func (r *Reconciler) applyTarget(ctx context.Context, d *appsv1.Deployment, manageReplicas bool, n int32, restartKey string, baselineLabel bool) error {
	if restartKey == "" {
		restartKey = d.Spec.Template.Annotations[AnnotationRestartedAt]
	}
	labeled := d.Spec.Template.Labels[LabelCohort] == "baseline"
	if !manageReplicas && restartKey == "" && !baselineLabel && !labeled {
		return nil
	}
	spec := appsv1ac.DeploymentSpec()
	if !manageReplicas && ownsReplicas(d) {
		manageReplicas, n = true, replicas(d)
	}
	if manageReplicas {
		spec.WithReplicas(n)
	}
	tpl := corev1ac.PodTemplateSpec()
	if restartKey != "" {
		tpl.WithAnnotations(map[string]string{AnnotationRestartedAt: restartKey})
	}
	if baselineLabel {
		tpl.WithLabels(map[string]string{LabelCohort: "baseline"})
	}
	if restartKey != "" || baselineLabel {
		spec.WithTemplate(tpl)
	}
	ac := appsv1ac.Deployment(d.Name, d.Namespace).WithSpec(spec)
	if err := r.Client.Apply(ctx, ac, fieldOwner, client.ForceOwnership); err != nil {
		return fmt.Errorf("apply target Deployment: %w", err)
	}
	return nil
}

// ownsReplicas reports whether an earlier canary, also one of a deleted policy, gave spec.replicas to the
// operator. An apply without the field would then remove it, and the API server sets 1. A change by an
// autoscaler or a user takes the ownership away.
func ownsReplicas(d *appsv1.Deployment) bool {
	return slices.ContainsFunc(d.ManagedFields, func(f metav1.ManagedFieldsEntry) bool {
		return f.Manager == string(fieldOwner) && f.Operation == metav1.ManagedFieldsOperationApply &&
			f.FieldsV1 != nil && strings.Contains(f.FieldsV1.GetRawString(), `"f:replicas"`)
	})
}

func rolledOut(d *appsv1.Deployment) bool {
	n := replicas(d)
	return d.Status.ObservedGeneration >= d.Generation && d.Status.UpdatedReplicas == n &&
		d.Status.AvailableReplicas == n && d.Status.Replicas == n
}

// replicasProgrammed reads the Deployments without the cache, which can still hold them as they were
// before the last apply.
func (r *Reconciler) replicasProgrammed(ctx context.Context, target *appsv1.Deployment, pl Plan) (bool, string, error) {
	for _, name := range []string{target.Name, canaryName(target.Name)} {
		var d appsv1.Deployment
		if err := r.APIReader.Get(ctx, client.ObjectKey{Namespace: target.Namespace, Name: name}, &d); err != nil {
			if client.IgnoreNotFound(err) == nil && name != target.Name {
				continue
			}
			return false, "", fmt.Errorf("get Deployment %s: %w", name, err)
		}
		if !rolledOut(&d) {
			return false, "Deployment " + name + " has not rolled out", nil
		}
	}
	if pl.LabelRollback {
		pods, svcs, err := r.canaryPodsAndServices(ctx, target)
		if err != nil {
			return false, "", err
		}
		for _, pod := range pods {
			if len(serviceLabels(pod, svcs)) > 0 {
				return false, "canary pod " + pod.Name + " still has Service labels", nil
			}
		}
	}
	return true, "", nil
}

func (r *Reconciler) canaryPodsAndServices(ctx context.Context, target *appsv1.Deployment) ([]corev1.Pod, []corev1.Service, error) {
	var pods corev1.PodList
	if err := r.Client.List(ctx, &pods, client.InNamespace(target.Namespace), client.MatchingLabels{LabelCohort: "canary", LabelCanaryOf: target.Name}); err != nil {
		return nil, nil, fmt.Errorf("list canary pods: %w", err)
	}
	var svcs corev1.ServiceList
	if err := r.Client.List(ctx, &svcs, client.InNamespace(target.Namespace)); err != nil {
		return nil, nil, fmt.Errorf("list services: %w", err)
	}
	return slices.DeleteFunc(pods.Items, func(pod corev1.Pod) bool { return agentsync.IsMirror(&pod) }), svcs.Items, nil
}

// serviceLabels are the label keys of pod that a Service other than a canary Service selects on.
func serviceLabels(pod corev1.Pod, svcs []corev1.Service) []string {
	var keys []string
	for _, s := range svcs {
		if len(s.Spec.Selector) == 0 || isCanaryService(&s) || !labels.SelectorFromSet(s.Spec.Selector).Matches(labels.Set(pod.Labels)) {
			continue
		}
		for k := range s.Spec.Selector {
			if k != LabelCohort && k != LabelCanaryOf && !slices.Contains(keys, k) {
				keys = append(keys, k)
			}
		}
	}
	slices.Sort(keys)
	return keys
}

func isCanaryService(s *corev1.Service) bool { return strings.HasSuffix(s.Name, canarySuffix) }

// unlabelCanaryPods removes the Service selector labels from each canary pod,
// so the EndpointSlice controller takes the pods out of the Services.
func (r *Reconciler) unlabelCanaryPods(ctx context.Context, target *appsv1.Deployment) error {
	pods, svcs, err := r.canaryPodsAndServices(ctx, target)
	if err != nil {
		return err
	}
	for _, pod := range pods {
		keys := serviceLabels(pod, svcs)
		if len(keys) == 0 {
			continue
		}
		drop := map[string]any{}
		for _, k := range keys {
			drop[k] = nil
		}
		patch, _ := json.Marshal(map[string]any{"metadata": map[string]any{"labels": drop}})
		if err := r.Client.Patch(ctx, &pod, client.RawPatch(types.MergePatchType, patch)); err != nil {
			return fmt.Errorf("remove Service labels from pod %s: %w", pod.Name, err)
		}
	}
	return nil
}

// baselineServices are the Services that select the target pods, also while
// they carry the valence.isochore.github.io/cohort=baseline entry of a split.
func baselineServices(svcs []corev1.Service, d *appsv1.Deployment) []corev1.Service {
	tpl := labels.Set(maps.Clone(d.Spec.Template.Labels))
	if tpl == nil {
		tpl = labels.Set{}
	}
	tpl[LabelCohort] = "baseline"
	var out []corev1.Service
	for _, s := range svcs {
		if len(s.Spec.Selector) > 0 && !isCanaryService(&s) && labels.SelectorFromSet(s.Spec.Selector).Matches(tpl) {
			out = append(out, s)
		}
	}
	return out
}

// applyRoutes sets the canary backendRefs of UpstreamBackendWeighted. HTTPRoute
// rules and backendRefs are atomic lists, so the server-side apply owns spec.rules.
func (r *Reconciler) applyRoutes(ctx context.Context, p *v1alpha1.CryptoMigrationPolicy, t *target, pl Plan) (bool, string, error) {
	var svcs corev1.ServiceList
	if err := r.Client.List(ctx, &svcs, client.InNamespace(p.Namespace)); err != nil {
		return false, "", fmt.Errorf("list services: %w", err)
	}
	baselines := baselineServices(svcs.Items, t.deployment)
	inCanary := isCanary(configStage(&p.Status))
	if inCanary {
		for i := range baselines {
			if err := r.applyCanaryService(ctx, p, &baselines[i], t.deployment.Name); err != nil {
				return false, "", err
			}
			// Envoy Gateway replaces the cluster of the whole route while one backend has no endpoints, and
			// Envoy then answers 503 for all traffic of the route, up to its fetch timeout of 15 s. A backend
			// with weight 0 does not count, and a rollback must not wait for the canary.
			if pl.WeightBps == 0 {
				continue
			}
			name := baselines[i].Name + canarySuffix
			if ok, err := r.hasReadyEndpoint(ctx, p.Namespace, name); err != nil {
				return false, "", err
			} else if !ok {
				return false, "Service " + name + " has no ready endpoint; the route keeps its weights", nil
			}
		}
	}
	var routes gwapiv1.HTTPRouteList
	if err := r.Client.List(ctx, &routes, client.InNamespace(p.Namespace)); err != nil {
		return false, "", fmt.Errorf("list HTTPRoutes: %w", err)
	}
	names := map[string]bool{}
	for _, s := range baselines {
		names[s.Name] = true
	}
	weight := pl.WeightBps / 100
	for i := range routes.Items {
		rt := &routes.Items[i]
		rules, changed, err := routeRules(rt, names, inCanary, weight)
		if err != nil {
			return false, "", notResolved("HTTPRouteRuleUnsupported", "HTTPRoute %s: %v", rt.Name, err)
		}
		if changed {
			obj := map[string]any{
				"apiVersion": gwapiv1.GroupVersion.String(), "kind": "HTTPRoute",
				"metadata": map[string]any{"name": rt.Name, "namespace": rt.Namespace}, "spec": map[string]any{"rules": rules},
			}
			if err := r.Client.Apply(ctx, client.ApplyConfigurationFromUnstructured(&unstructured.Unstructured{Object: obj}), fieldOwner, client.ForceOwnership); err != nil {
				return false, "", fmt.Errorf("apply HTTPRoute %s: %w", rt.Name, err)
			}
			return false, "HTTPRoute " + rt.Name + " updated", nil
		}
		if len(rules) > 0 && !routeAccepted(rt) {
			return false, "HTTPRoute " + rt.Name + " is not accepted at its generation", nil
		}
	}
	return true, "", nil
}

// routeRules returns the rules of rt with the canary entries for the baseline
// Services in names. rules is nil when rt does not reference them.
func routeRules(rt *gwapiv1.HTTPRoute, names map[string]bool, inCanary bool, weight int32) ([]any, bool, error) {
	desired := rt.Spec.Rules
	touched := false
	out := make([]gwapiv1.HTTPRouteRule, len(desired))
	for i, rule := range desired {
		out[i] = *rule.DeepCopy()
		var base *gwapiv1.HTTPBackendRef
		canary := -1
		for j := range out[i].BackendRefs {
			ref := &out[i].BackendRefs[j]
			if !serviceRef(ref.BackendObjectReference, rt.Namespace) {
				continue
			}
			switch n := string(ref.Name); {
			case names[n]:
				if base != nil {
					return nil, false, fmt.Errorf("rule %d references two baseline Services", i)
				}
				base = ref
			case strings.HasSuffix(n, canarySuffix) && names[strings.TrimSuffix(n, canarySuffix)]:
				canary = j
			}
		}
		if base == nil {
			continue
		}
		touched = true
		if len(out[i].BackendRefs)-btoi(canary >= 0) != 1 {
			return nil, false, fmt.Errorf("rule %d has other backends besides the baseline Service", i)
		}
		if inCanary {
			bw, cw := 100-weight, weight
			base.Weight = &bw
			cref := gwapiv1.HTTPBackendRef{BackendRef: gwapiv1.BackendRef{BackendObjectReference: base.BackendObjectReference, Weight: &cw}}
			cref.Name = gwapiv1.ObjectName(string(base.Name) + canarySuffix)
			if canary >= 0 {
				out[i].BackendRefs[canary] = cref
			} else {
				out[i].BackendRefs = append(out[i].BackendRefs, cref)
			}
		} else if canary >= 0 {
			base.Weight = ptr.To[int32](1) // the Gateway API default
			out[i].BackendRefs = slices.Delete(out[i].BackendRefs, canary, canary+1)
		}
	}
	if !touched {
		return nil, false, nil
	}
	changed := !equalJSON(desired, out)
	b, _ := json.Marshal(out)
	var rules []any
	_ = json.Unmarshal(b, &rules)
	return rules, changed, nil
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

func equalJSON(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

func serviceRef(ref gwapiv1.BackendObjectReference, ns string) bool {
	return (ref.Group == nil || *ref.Group == "") && (ref.Kind == nil || *ref.Kind == "Service") &&
		(ref.Namespace == nil || string(*ref.Namespace) == ns)
}

func routeAccepted(rt *gwapiv1.HTTPRoute) bool {
	if len(rt.Status.Parents) == 0 {
		return false
	}
	for _, ps := range rt.Status.Parents {
		c := meta.FindStatusCondition(ps.Conditions, string(gwapiv1.RouteConditionAccepted))
		if c == nil || c.Status != metav1.ConditionTrue || c.ObservedGeneration != rt.Generation {
			return false
		}
	}
	return true
}

func (r *Reconciler) applyCanaryService(ctx context.Context, p *v1alpha1.CryptoMigrationPolicy, base *corev1.Service, target string) error {
	ports := []*corev1ac.ServicePortApplyConfiguration{}
	for _, sp := range base.Spec.Ports {
		pa := corev1ac.ServicePort().WithPort(sp.Port).WithTargetPort(sp.TargetPort).WithProtocol(sp.Protocol)
		if sp.Name != "" {
			pa.WithName(sp.Name)
		}
		if sp.AppProtocol != nil {
			pa.WithAppProtocol(*sp.AppProtocol)
		}
		ports = append(ports, pa)
	}
	o := ownerRef(p)
	svc := corev1ac.Service(base.Name+canarySuffix, base.Namespace).
		// The EndpointSlice controller copies the label to the slices, and the operator watches only those.
		WithLabels(map[string]string{LabelCanaryOf: target}).
		WithOwnerReferences(metav1ac.OwnerReference().WithAPIVersion(o.APIVersion).WithKind(o.Kind).WithName(o.Name).
			WithUID(o.UID).WithController(true).WithBlockOwnerDeletion(true)).
		WithSpec(corev1ac.ServiceSpec().WithPorts(ports...).WithSelector(map[string]string{LabelCohort: "canary", LabelCanaryOf: target}))
	if err := r.Client.Apply(ctx, svc, fieldOwner, client.ForceOwnership); err != nil {
		return fmt.Errorf("apply canary Service: %w", err)
	}
	return nil
}

func (r *Reconciler) hasReadyEndpoint(ctx context.Context, namespace, service string) (bool, error) {
	var list discoveryv1.EndpointSliceList
	if err := r.Client.List(ctx, &list, client.InNamespace(namespace), client.MatchingLabels{discoveryv1.LabelServiceName: service}); err != nil {
		return false, fmt.Errorf("list EndpointSlices of Service %s: %w", service, err)
	}
	return slices.ContainsFunc(list.Items, func(s discoveryv1.EndpointSlice) bool {
		return slices.ContainsFunc(s.Endpoints, func(e discoveryv1.Endpoint) bool { return ptr.Deref(e.Conditions.Ready, true) })
	}), nil
}
