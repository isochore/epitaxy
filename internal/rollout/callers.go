// SPDX-License-Identifier: Apache-2.0

package rollout

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1alpha1 "github.com/isoyuki/valence/api/v1alpha1"
)

const maxNames = 5 // names in one condition message

func someNames(names []string) string {
	if len(names) > maxNames {
		return strings.Join(names[:maxNames], ", ") + fmt.Sprintf(" and %d more", len(names)-maxNames)
	}
	return strings.Join(names, ", ")
}

// enforces reports whether the downgrade mode cuts off callers without a post-quantum group.
func enforces(p *v1alpha1.CryptoMigrationPolicy) bool {
	return p.Spec.DowngradeProtection.Mode == "ProxyReject" || p.Spec.DowngradeProtection.Mode == "SocketReset"
}

// acceptsClassical reports whether a person accepted, for the current stage,
// that the workload has callers without a hybrid group.
func acceptsClassical(p *v1alpha1.CryptoMigrationPolicy, st *v1alpha1.CryptoMigrationPolicyStatus) bool {
	return p.Annotations[AnnotationAcceptClassical] == strconv.FormatInt(st.StageGeneration, 10)
}

func acceptHint(st *v1alpha1.CryptoMigrationPolicyStatus) string {
	return fmt.Sprintf("%s: %q", AnnotationAcceptClassical, strconv.FormatInt(st.StageGeneration, 10))
}

// hybridEvidence reports whether the canary window proves that the canary
// negotiates the hybrid groups. A classical handshake of a caller that offered
// a hybrid group is a failed migration step. A caller without an offer proves
// nothing. For DownstreamListenerWeighted, the proxy log counts the hybrid
// handshakes, because the Envoy pod also serves listeners outside the policy.
func hybridEvidence(p *v1alpha1.CryptoMigrationPolicy, st *v1alpha1.CryptoMigrationPolicyStatus, e Evidence) (ok bool, reason, msg string) {
	proxy := p.Spec.RolloutStrategy.ExecutionMode == Downstream
	switch {
	case proxy && e.ProxyHybrid > 0:
		return true, "", ""
	case e.HybridOffered == 0 && !enforces(p) && acceptsClassical(p, st):
		return true, "", ""
	case e.HybridOffered == 0:
		msg = fmt.Sprintf("none of %d canary handshakes came from a caller that offers a hybrid group, so the step does not show that the workload negotiates one; "+
			"send at least one hybrid handshake to a canary, for example with openssl s_client -groups %s", e.CanaryHandshakes, strings.Join(p.Spec.TargetProfile.PreferredTlsGroups, ":"))
		if enforces(p) {
			return false, ReasonNoHybridCallers, msg + ", or set downgradeProtection.mode AuditAndAlert: mode " + p.Spec.DowngradeProtection.Mode + " would cut off every caller"
		}
		return false, ReasonNoHybridCallers, msg + ", or accept the classical callers with annotation " + acceptHint(st)
	case proxy:
		return false, ReasonHybridNotNegotiated, fmt.Sprintf("callers offered a hybrid group, but none of %d handshakes on the Envoy canary chain negotiated one", e.ProxyCanaryHandshakes)
	case e.HybridNegotiated == 0 || (e.HybridOffered-e.HybridNegotiated)*10000 > e.HybridOffered*uint64(p.Spec.RolloutStrategy.MaxAbsoluteFailureBps):
		return false, ReasonHybridNotNegotiated, fmt.Sprintf("only %d of %d canary handshakes of callers that offered a hybrid group negotiated one; "+
			"the workload does not use the groups that the pod webhook injects, so configure its TLS library", e.HybridNegotiated, e.HybridOffered)
	}
	return true, "", ""
}

// classicalCallers are the callers that offered no hybrid and no pure ML-KEM
// group in the summary window of the engine.
type classicalCallers struct {
	known      bool
	handshakes int64
	names      []string
}

// classicalCallers reads the summaries of the target and of its canary
// Deployment, which the engine reports as a workload of its own. A caller in an
// exempted source range does not count: ProxyReject keeps classical groups for it.
func (r *Reconciler) classicalCallers(ctx context.Context, p *v1alpha1.CryptoMigrationPolicy, t *target, wcs *v1alpha1.WorkloadCryptoSummary, now time.Time) (classicalCallers, error) {
	var c classicalCallers
	exempt := p.Spec.DowngradeProtection.Mode == "ProxyReject" && !PastSunset(p, now)
	summaries := []*v1alpha1.WorkloadCryptoSummary{wcs}
	if t.deployment != nil {
		var canary v1alpha1.WorkloadCryptoSummary
		err := r.Client.Get(ctx, client.ObjectKey{Namespace: t.summaryNamespace, Name: canaryName(t.summaryName)}, &canary)
		if client.IgnoreNotFound(err) != nil {
			return c, fmt.Errorf("get the WorkloadCryptoSummary of the canary: %w", err)
		}
		if err == nil {
			summaries = append(summaries, &canary)
		}
	}
	for _, s := range summaries {
		if s == nil || s.Status.HandshakesWithoutHybridOffer == nil {
			continue
		}
		c.known = true
		c.handshakes += *s.Status.HandshakesWithoutHybridOffer
		for _, l := range s.Status.TopBlockingLegacyCallers {
			switch {
			case l.WithoutHybridOffer == 0:
			case exempt && exempted(p, l.Identity):
				c.handshakes -= l.WithoutHybridOffer
			case !slices.Contains(c.names, l.Identity):
				c.names = append(c.names, l.Identity)
			}
		}
	}
	c.handshakes = max(c.handshakes, 0)
	return c, nil
}

func exempted(p *v1alpha1.CryptoMigrationPolicy, identity string) bool {
	caller, err := netip.ParsePrefix(identity)
	if err != nil {
		return false
	}
	for _, e := range p.Spec.DowngradeProtection.Exemptions {
		for _, cidr := range e.SourceCIDRs {
			if c, err := netip.ParsePrefix(cidr); err == nil && c.Bits() <= caller.Bits() && c.Contains(caller.Addr()) {
				return true
			}
		}
	}
	return false
}

// callersCondition makes the callers without a hybrid group visible in every stage.
func callersCondition(p *v1alpha1.CryptoMigrationPolicy, c classicalCallers) check {
	switch {
	case !c.known:
		return unknown("NoTelemetry", "the WorkloadCryptoSummary reports no server handshakes yet")
	case c.handshakes == 0:
		return fail("None", "every observed caller offers a hybrid group")
	}
	msg := fmt.Sprintf("%d handshakes came from callers that offer no hybrid group", c.handshakes)
	if len(c.names) > 0 {
		msg += ": " + someNames(c.names)
	}
	if enforces(p) {
		return check{status: metav1.ConditionTrue, reason: "CutOffByEnforcement", msg: msg + "; mode " + p.Spec.DowngradeProtection.Mode + " cuts them off in the enforced stages"}
	}
	return check{status: metav1.ConditionTrue, reason: "Observed", msg: msg + "; mode AuditAndAlert keeps serving them"}
}

// enforceable reports whether the policy may enter an enforced stage: no
// observed caller loses its connection, or a person accepted that.
func enforceable(p *v1alpha1.CryptoMigrationPolicy, st *v1alpha1.CryptoMigrationPolicyStatus, c classicalCallers) (bool, string) {
	if !enforces(p) || acceptsClassical(p, st) || (c.known && c.handshakes == 0) {
		return true, ""
	}
	cond := callersCondition(p, c)
	remedy := "upgrade these callers"
	if p.Spec.DowngradeProtection.Mode == "ProxyReject" {
		remedy += ", add downgradeProtection.exemptions"
	}
	return false, cond.msg + "; " + remedy + ", or accept the loss with annotation " + acceptHint(st)
}

// podsGuarded is condition PodsGuarded.
func podsGuarded(st *v1alpha1.CryptoMigrationPolicyStatus, unguarded []string) check {
	switch {
	case len(unguarded) == 0:
		return check{status: metav1.ConditionTrue, reason: "AllGuarded", msg: "the kernel guard covers every running pod of the policy"}
	case st.CurrentStage == PurePQCCanary:
		return fail(ReasonPodsNotGuarded, "the kernel guard does not cover the baseline cohort of "+PurePQCCanary+": "+someNames(unguarded))
	}
	return fail(ReasonPodsNotGuarded, fmt.Sprintf("the kernel guard skips pods without label %s=canary and annotation %s, because their TLS configuration is not known: %s; "+
		"restart the workload, so that the pod webhook configures them", LabelCohort, AnnotationInjected, someNames(unguarded)))
}

// guardStages are the stages in which the probe guards pods in mode SocketReset.
var guardStages = append(slices.Clone(enforcedStages), PurePQCCanary)

// unguarded returns the running pods of the policy that the kernel guard of the
// probe leaves out: it guards a pod only with the canary label and the injected annotation.
func unguarded(pods []corev1.Pod) []string {
	var out []string
	for i := range pods {
		pod := &pods[i]
		if pod.Status.Phase == corev1.PodSucceeded || pod.Status.Phase == corev1.PodFailed {
			continue
		}
		if pod.Labels[LabelCohort] != "canary" || pod.Annotations[AnnotationInjected] == "" {
			out = append(out, pod.Name)
		}
	}
	return out
}
