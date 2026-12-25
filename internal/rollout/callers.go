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
	"k8s.io/apimachinery/pkg/util/duration"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1alpha1 "github.com/isochore/epitaxy/api/v1alpha1"
)

const maxNames = 5 // names in one condition message

// maxEvidenceAge is three times the interval in which the engine updates the end of the evidence.
const maxEvidenceAge = 30 * time.Minute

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
// group. The engine names each of them for a period after its last handshake.
type classicalCallers struct {
	known bool
	names []string
	// more is true when the summary does not name every caller.
	more bool
	// unobserved are the nodes whose callers the engine does not see now.
	unobserved []string
	period     time.Duration
	// The evidence covers the time from since to seen.
	since, seen, latest time.Time
}

// stale reports whether the engine stopped its updates.
func (c *classicalCallers) stale(now time.Time) bool {
	return now.Sub(c.seen) > maxEvidenceAge
}

// until is the earliest time at which the evidence covers a full period
// without such a caller.
func (c *classicalCallers) until() time.Time {
	if c.latest.After(c.since) {
		return c.latest.Add(c.period)
	}
	return c.since.Add(c.period)
}

func (c *classicalCallers) saw(t metav1.Time) {
	if t.After(c.latest) {
		c.latest = t.Time
	}
}

// classicalCallers reads the summaries of the target and of its canary
// Deployment, which the engine reports as a workload of its own. A caller in an
// exempted source range does not count: ProxyReject keeps classical groups for it.
func (r *Reconciler) classicalCallers(ctx context.Context, p *v1alpha1.CryptoMigrationPolicy, t *target, wcs *v1alpha1.WorkloadCryptoSummary, now time.Time) (classicalCallers, error) {
	var c classicalCallers
	if wcs == nil || wcs.Status.CallerEvidence == nil {
		return c, nil
	}
	e := wcs.Status.CallerEvidence
	c.known, c.since, c.period = true, e.Since.Time, time.Duration(e.PeriodSeconds)*time.Second
	if e.Until != nil {
		c.seen = e.Until.Time
	}
	evidence := []*v1alpha1.CallerEvidence{e}
	exempt := p.Spec.DowngradeProtection.Mode == "ProxyReject" && !PastSunset(p, now)
	if t.deployment != nil {
		var canary v1alpha1.WorkloadCryptoSummary
		err := r.Client.Get(ctx, client.ObjectKey{Namespace: t.summaryNamespace, Name: canaryName(t.summaryName)}, &canary)
		if client.IgnoreNotFound(err) != nil {
			return c, fmt.Errorf("get the WorkloadCryptoSummary of the canary: %w", err)
		}
		if canary.Status.CallerEvidence != nil {
			evidence = append(evidence, canary.Status.CallerEvidence)
		}
	}
	for _, e := range evidence {
		for _, l := range e.Callers {
			if exempt && exempted(p, l.Identity) {
				continue
			}
			c.saw(l.LastSeen)
			if !slices.Contains(c.names, l.Identity) {
				c.names = append(c.names, l.Identity)
			}
		}
		if e.OmittedLastSeen != nil {
			c.more = true
			c.saw(*e.OmittedLastSeen)
		}
		// The canary has no evidence before its first pod, so only its gaps count and not its start.
		if e.LastGap != nil && e.LastGap.After(c.since) {
			c.since = e.LastGap.Time
		}
		for _, n := range e.UnobservedNodes {
			if !slices.Contains(c.unobserved, n) {
				c.unobserved = append(c.unobserved, n)
			}
		}
	}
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
	case len(c.names) == 0 && !c.more && len(c.unobserved) > 0:
		return unknown("NodesNotObserved", "no probe reports from these nodes of the workload, so their callers are not known: "+someNames(c.unobserved))
	case len(c.names) == 0 && !c.more:
		return fail("None", "every caller since "+c.since.UTC().Format(time.RFC3339)+" offers a hybrid group")
	}
	msg := "in the last " + duration.HumanDuration(c.period) + ", these callers offered no hybrid group: " + someNames(c.names)
	if c.more {
		msg += " and others that the WorkloadCryptoSummary does not name"
	}
	if enforces(p) {
		return check{status: metav1.ConditionTrue, reason: "CutOffByEnforcement", msg: msg + "; mode " + p.Spec.DowngradeProtection.Mode + " cuts them off in the enforced stages"}
	}
	return check{status: metav1.ConditionTrue, reason: "Observed", msg: msg + "; mode AuditAndAlert keeps serving them"}
}

// enforceable reports whether the policy may enter an enforced stage: for a
// full period, no caller would have lost its connection, or a person accepted that.
func enforceable(p *v1alpha1.CryptoMigrationPolicy, st *v1alpha1.CryptoMigrationPolicyStatus, c classicalCallers, now time.Time) (bool, string) {
	none := c.known && len(c.names) == 0 && !c.more
	if !enforces(p) || acceptsClassical(p, st) || (none && len(c.unobserved) == 0 && !c.stale(now) && !c.seen.Before(c.until())) {
		return true, ""
	}
	msg := callersCondition(p, c).msg
	switch {
	case c.known && c.stale(now):
		msg += "; epitaxy-cbom-engine does not update the WorkloadCryptoSummary, so callers can be missing"
	case none && len(c.unobserved) > 0:
		msg += fmt.Sprintf("; enforcement needs %s of telemetry from every node, so make sure that epitaxy-probe runs on them", duration.HumanDuration(c.period))
	case c.known:
		msg += fmt.Sprintf("; enforcement needs %s without a caller that offers no hybrid group, so the rollout waits until %s or later",
			duration.HumanDuration(c.period), c.until().UTC().Format(time.RFC3339))
	}
	if c.known && !none {
		msg += "; upgrade these callers"
		if p.Spec.DowngradeProtection.Mode == "ProxyReject" {
			msg += ", add downgradeProtection.exemptions"
		}
	}
	return false, msg + ", or accept the loss with annotation " + acceptHint(st)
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
