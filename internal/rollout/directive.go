// SPDX-License-Identifier: Apache-2.0

package rollout

import (
	"context"
	"encoding/hex"
	"slices"
	"strconv"
	"strings"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"google.golang.org/protobuf/types/known/durationpb"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1alpha1 "github.com/isochore/valence/api/v1alpha1"
	"github.com/isochore/valence/internal/agentsync"
	"github.com/isochore/valence/internal/xds"
	agilityv1 "github.com/isochore/valence/proto/valence/agility/v1"
)

var uninjectedPods, _ = otel.Meter("valence-operator").Int64Gauge("valence.admission.uninjected_pods",
	metric.WithDescription("Pods of a policy without the valence.isochore.github.io/injected annotation. The operator counts them as baseline."))

// directive builds the StageDirective of the plan and the hex digest of its content.
// Every node with pods of the policy gets the same directive.
func directive(p *v1alpha1.CryptoMigrationPolicy, pl Plan, ring *agilityv1.EpochStekRing) (*agilityv1.StageDirective, string) {
	rs := p.Spec.RolloutStrategy
	seed, _ := strconv.ParseUint(p.Status.CohortHash.Seed, 16, 64)
	d := &agilityv1.StageDirective{
		PolicyUid:                  string(p.UID),
		Stage:                      pl.Stage,
		CohortHash:                 &agilityv1.DownstreamCohortHashConfig{Seed: seed, CanaryWeightBps: uint32(pl.WeightBps)},
		AcknowledgedTripGeneration: pl.AckTrip,
		ElideIntermediateCa:        pl.Elide,
	}
	if pl.Fuse {
		d.Fuse = &agilityv1.FuseParameters{
			DistinctPrefixes:   uint32(rs.LocalEmergencyFuseDistinctPrefixes),
			Window:             durationpb.New(rs.LocalEmergencyFuseWindow.Duration),
			MinFailureRatioBps: uint32(rs.LocalEmergencyFuseMinFailureRatioBps),
		}
	}
	if p.Spec.TargetProfile.CertificateStrategy != classicalStrategy {
		d.PqcSignatureAlgorithm = p.Spec.TargetProfile.TargetSignatureAlgorithm
	}
	if m := p.Spec.CredentialBindings.DeliveryMode; m == EnvoySds || m == CSI {
		classical := agilityv1.CredentialSlot_CREDENTIAL_SLOT_CLASSICAL
		d.SdsPlan = &agilityv1.SdsResourcePlan{Resources: []*agilityv1.SdsResource{
			{Name: xds.SecretName(p.Namespace, p.Name, "baseline"), Slot: classical, FallbackSlot: classical},
			{Name: xds.SecretName(p.Namespace, p.Name, "canary"), Slot: pl.CanarySlot, FallbackSlot: classical},
		}}
	}
	if pl.STEK {
		d.StekRing = ring
	}
	return d, hex.EncodeToString(agentsync.Digest(d))
}

// bindings computes the PodBindings of each node: the cohort of every pod of
// the policy and the identities that its CSRs must carry.
// A pod that the webhook did not change is baseline: it has no canary configuration.
func (r *Reconciler) bindings(ctx context.Context, p *v1alpha1.CryptoMigrationPolicy, t *target) (map[string][]*agilityv1.PodBinding, error) {
	out := map[string][]*agilityv1.PodBinding{}
	lists, err := r.credentialLists(ctx, p)
	if err != nil {
		return nil, err
	}
	listBytes := map[string]int{} // by node
	var uninjected int64
	for i := range t.pods {
		pod := &t.pods[i]
		injected := pod.Annotations[AnnotationInjected] != ""
		if !injected {
			uninjected++
		}
		if pod.Spec.NodeName == "" {
			continue
		}
		id, err := r.Broker.Identities(ctx, p, pod)
		if err != nil {
			return nil, err
		}
		cohort := agilityv1.TrafficCohort_TRAFFIC_COHORT_BASELINE
		if pod.Labels[LabelCohort] == "canary" && injected {
			cohort = agilityv1.TrafficCohort_TRAFFIC_COHORT_CANARY
		}
		b := &agilityv1.PodBinding{PodUid: string(pod.UID), Cohort: cohort, SpiffeId: id.URI, DnsNames: id.DNS}
		if l := lists[b.PodUid]; listBytes[pod.Spec.NodeName]+len(l) <= maxNodeLists {
			b.PqcCredentialListPem = l
			listBytes[pod.Spec.NodeName] += len(l)
		} else {
			r.Log.Info("the credential lists of a node exceed the message limit; the pod serves its full chain", "policy", client.ObjectKeyFromObject(p), "pod", pod.Name)
		}
		out[pod.Spec.NodeName] = append(out[pod.Spec.NodeName], b)
	}
	// The Envoy pods of a Gateway usually run in a protected namespace, which the webhook never changes.
	if p.Spec.RolloutStrategy.ExecutionMode != Downstream {
		uninjectedPods.Record(ctx, uninjected, metric.WithAttributes(attribute.String("namespace", p.Namespace), attribute.String("policy", p.Name)))
	}
	for _, b := range out {
		slices.SortFunc(b, func(x, y *agilityv1.PodBinding) int { return strings.Compare(x.GetPodUid(), y.GetPodUid()) })
	}
	return out, nil
}
