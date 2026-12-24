// SPDX-License-Identifier: Apache-2.0

package rollout

import (
	"fmt"
	"slices"
	"strconv"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/isochore/valence/api/registry"
	v1alpha1 "github.com/isochore/valence/api/v1alpha1"
	"github.com/isochore/valence/internal/breaker"
	agilityv1 "github.com/isochore/valence/proto/valence/agility/v1"
)

const (
	Observe         = "Observe"
	PreFlight       = "PreFlight"
	HybridCanary    = "HybridCanary"
	HybridEnforced  = "HybridEnforced"
	TrustSync       = "TrustSync"
	PurePQCCanary   = "PurePQCCanary"
	PurePQCEnforced = "PurePQCEnforced"
	RolledBack      = "RolledBack"
)

const (
	Closed        = "Closed"
	Tripped       = "Tripped"
	HoldForReview = "HoldForReview"
)

// Execution and delivery modes.
const (
	Downstream = "DownstreamListenerWeighted"
	Upstream   = "UpstreamBackendWeighted"
	Replica    = "ReplicaCanary"

	EnvoySds = "EnvoySds"
	CSI      = "ValenceCsiEphemeral"
	PCR      = "ControlPlanePodCertificateRequest"
	// ExistingCertificate leaves the certificate and its renewal to the user.
	ExistingCertificate = "ExistingCertificate"

	// CSIDriver is the driver of the credential agent.
	CSIDriver = "csi.valence.isochore.github.io"

	classicalStrategy = "ClassicalCertWithHybridKEM"
)

const (
	AnnotationAcknowledgeTrip = "valence.isochore.github.io/acknowledge-trip"
	AnnotationRestartedAt     = "valence.isochore.github.io/restartedAt"
	AnnotationTrustSynced     = "valence.isochore.github.io/trust-synced"
	// AnnotationAcceptClassical accepts callers without a hybrid group. The value is status.stageGeneration.
	AnnotationAcceptClassical = "valence.isochore.github.io/accept-classical-callers"
	// AnnotationInjected carries the rollout generation at which the pod webhook changed the pod.
	AnnotationInjected = "valence.isochore.github.io/injected"
	// AnnotationReplicaMove is "<from>/<total>" on a canary Deployment: the replicas of the target before the
	// last move of replicas, and the sum of both Deployments.
	AnnotationReplicaMove = "valence.isochore.github.io/replica-move"
	LabelCohort           = "valence.isochore.github.io/cohort"
	LabelCanaryOf         = "valence.isochore.github.io/canary-of"
	// LabelPolicyNamespace is the namespace of the policy on each ClusterTrustBundle of SignerName. All tenants
	// share this signer, so only this label separates the CAs that a pod trusts. The CRD reserves the key.
	LabelPolicyNamespace = "valence.isochore.github.io/policy-namespace"
)

// Condition types other than the PreFlight<Name> checks.
const (
	CondTargetResolved      = "TargetResolved"
	CondConflict            = "Conflict"
	CondProgressing         = "Progressing"
	CondDataPlaneProgrammed = "DataPlaneProgrammed"
	CondRolledBack          = "RolledBack"
	CondTrustSynced         = "TrustSynced"
	CondTrustPublished      = "TrustBundlePublished"
	CondSessionTickets      = "SessionTicketsNotManaged"
	CondClassicalCallers    = "ClassicalCallers"
	CondPodsGuarded         = "PodsGuarded"
	// CondRollbackHeld is True while the breaker sees failures that do not roll back. See holdsRollback.
	CondRollbackHeld = "RollbackHeld"
)

// Progressing reasons.
const (
	ReasonProgramming = "Programming"
	ReasonSoaking     = "Soaking"
	ReasonComplete    = "Complete"
	ReasonBreakerOpen = "BreakerOpen"
	// ReasonInsufficientSamples holds a soaked step until the breaker has evidence.
	ReasonInsufficientSamples = "InsufficientCanarySamples"
	// ReasonNoHybridCallers holds a canary step whose callers offer no hybrid group.
	ReasonNoHybridCallers = "NoHybridCallers"
	// ReasonHybridNotNegotiated holds a canary step that answers a hybrid offer with a classical group.
	ReasonHybridNotNegotiated = "HybridNotNegotiated"
	// ReasonClassicalCallers holds the last canary step while enforcement would cut off callers.
	ReasonClassicalCallers = "ClassicalCallersBlockEnforcement"
	// ReasonCanaryNotInjected holds a canary step while a canary pod runs without the canary configuration.
	ReasonCanaryNotInjected = "CanaryPodsNotInjected"
	// ReasonPodsNotGuarded holds an enforced stage while the kernel guard leaves pods out.
	ReasonPodsNotGuarded = "PodsNotGuarded"
	// ReasonProxyProtocol holds a step whose cohorts the probe cannot tell apart.
	ReasonProxyProtocol = "ProxyProtocolListener"
)

// waiting are the reasons of a soaked step that waits for evidence.
var waiting = []string{
	ReasonInsufficientSamples, ReasonNoHybridCallers, ReasonHybridNotNegotiated, ReasonClassicalCallers,
	ReasonCanaryNotInjected, ReasonPodsNotGuarded, ReasonProxyProtocol,
}

var enforcedStages = []string{HybridEnforced, TrustSync, PurePQCEnforced}

func isCanary(stage string) bool { return stage == HybridCanary || stage == PurePQCCanary }

// breakerArmed reports whether a trip verdict in the stage acts. Observe and
// PreFlight keep the breaker idle: no canary traffic exists yet.
func breakerArmed(stage string) bool {
	return isCanary(stage) || slices.Contains(enforcedStages, stage)
}

// holdsRollback reports whether a trip leaves the data plane as it is. A rollback from these stages
// restores the groups before the migration, which can be classical. Any client can cause failures, so
// an automatic rollback would be a remote downgrade of a finished migration.
func holdsRollback(p *v1alpha1.CryptoMigrationPolicy, now time.Time) bool {
	st := &p.Status
	if st.CurrentStage != HybridEnforced && st.CurrentStage != TrustSync {
		return false
	}
	c := meta.FindStatusCondition(st.Conditions, CondProgressing)
	return PastSunset(p, now) || (c != nil && c.Reason == ReasonComplete)
}

func terminal(p *v1alpha1.CryptoMigrationPolicy) string {
	if p.Spec.TargetProfile.CertificateStrategy == classicalStrategy {
		return HybridEnforced
	}
	return PurePQCEnforced
}

// configStage is the stage whose data plane configuration applies. RolledBack
// uses the configuration of the stage before the rolled-back one.
func configStage(st *v1alpha1.CryptoMigrationPolicyStatus) string {
	if st.CurrentStage != RolledBack {
		return st.CurrentStage
	}
	if c := meta.FindStatusCondition(st.Conditions, CondRolledBack); c != nil && c.Reason == "TripIn"+PurePQCEnforced {
		return HybridEnforced
	}
	return Observe
}

var stageEnum = map[string]agilityv1.MigrationStage{
	Observe: agilityv1.MigrationStage_MIGRATION_STAGE_OBSERVE, PreFlight: agilityv1.MigrationStage_MIGRATION_STAGE_PREFLIGHT,
	HybridCanary: agilityv1.MigrationStage_MIGRATION_STAGE_HYBRID_CANARY, HybridEnforced: agilityv1.MigrationStage_MIGRATION_STAGE_HYBRID_ENFORCED,
	TrustSync: agilityv1.MigrationStage_MIGRATION_STAGE_TRUST_SYNC, PurePQCCanary: agilityv1.MigrationStage_MIGRATION_STAGE_PURE_PQC_CANARY,
	PurePQCEnforced: agilityv1.MigrationStage_MIGRATION_STAGE_PURE_PQC_ENFORCED, RolledBack: agilityv1.MigrationStage_MIGRATION_STAGE_ROLLED_BACK,
}

// Plan is the data plane and directive configuration of the current status.
type Plan struct {
	Stage      agilityv1.MigrationStage
	WeightBps  int32
	CanarySlot agilityv1.CredentialSlot
	// Envoy ecdh_curves for DownstreamListenerWeighted. Nil keeps the generated value.
	CanaryCurves, BaselineCurves, ExemptionCurves []string
	ProxyReject                                   bool
	STEK                                          bool
	// ReplicaPercent is the canary replica share of ReplicaCanary and UpstreamBackendWeighted.
	ReplicaPercent int32
	// LabelRollback removes the Service selector labels from canary pods before they scale to 0.
	LabelRollback bool
	// RestartKey is the valence.isochore.github.io/restartedAt value of the target pod template. Empty keeps the current value.
	RestartKey string
	AckTrip    uint64
	// Fuse arms the local fuse of the agents.
	Fuse  bool
	Elide bool
}

// PlanFor derives the plan from the policy status. It is a pure function of the
// status, so a restart or a new leader computes the same plan.
func PlanFor(p *v1alpha1.CryptoMigrationPolicy, now time.Time, gates map[string]bool) Plan {
	st := &p.Status
	cfg := configStage(st)
	pl := Plan{Stage: stageEnum[st.CurrentStage], CanarySlot: agilityv1.CredentialSlot_CREDENTIAL_SLOT_CLASSICAL}
	open := st.Breaker.State != Closed
	switch {
	case isCanary(cfg) && !open && st.StepIndex >= 1 && int(st.StepIndex) <= len(p.Spec.RolloutStrategy.CanaryStepsPercent):
		step := p.Spec.RolloutStrategy.CanaryStepsPercent[st.StepIndex-1]
		pl.WeightBps, pl.ReplicaPercent = step*100, step
	case slices.Contains(enforcedStages, cfg):
		pl.WeightBps = 10000
	}
	if isCanary(st.CurrentStage) && open {
		pl.LabelRollback = true
	}
	pqcCerts := p.Spec.TargetProfile.CertificateStrategy != classicalStrategy
	// A rollback serves the classical certificate under the canary name at once, also on the nodes whose
	// fuse did not trip: canary pods keep connections until their endpoints are gone.
	if pqcCerts && ((cfg == PurePQCCanary && !open) || cfg == PurePQCEnforced) {
		pl.CanarySlot = agilityv1.CredentialSlot_CREDENTIAL_SLOT_PQC
	}

	dg := p.Spec.DowngradeProtection
	pastSunset := PastSunset(p, now)
	hybrid, pq := envoyGroups(p.Spec.TargetProfile.PreferredTlsGroups)
	withClassical := hybrid
	if !pastSunset {
		withClassical = append(slices.Clone(hybrid), "X25519", "P-256")
	}
	enforced := slices.Contains(enforcedStages, cfg)
	if cfg != Observe && cfg != PreFlight {
		pl.CanaryCurves = withClassical
		if enforced && dg.Mode == "ProxyReject" {
			pl.CanaryCurves, pl.ProxyReject = pq, true
			if !pastSunset {
				pl.ExemptionCurves = withClassical
			}
		}
		if pastSunset {
			pl.CanaryCurves = pq
		}
	}
	if cfg == PurePQCCanary {
		pl.BaselineCurves = withClassical
	}
	pl.STEK = p.Spec.CredentialBindings.DeliveryMode == EnvoySds && rotateOnEnforce(p) && (enforced || cfg == PurePQCCanary)

	switch st.CurrentStage {
	case HybridEnforced, PurePQCCanary, PurePQCEnforced, RolledBack:
		if p.Spec.RolloutStrategy.ExecutionMode != Downstream && st.StageEnteredAt != nil {
			pl.RestartKey = st.StageEnteredAt.UTC().Format(time.RFC3339)
		}
	}
	pl.Fuse = !holdsRollback(p, now)
	switch {
	case !pl.Fuse:
		// No person acknowledges a trip that does not roll back. A node whose fuse tripped before would
		// refuse each later directive, also new session ticket keys.
		pl.AckTrip = uint64(st.RolloutGeneration)
	case st.Breaker.State == Closed:
		pl.AckTrip = uint64(st.Breaker.AcknowledgedGeneration)
	}
	pl.Elide = gates["TrustAnchorIDs"] && elides(p) &&
		(cfg == TrustSync || cfg == PurePQCCanary || cfg == PurePQCEnforced)
	return pl
}

// PastSunset reports whether classicalSunsetDeadline has passed.
func PastSunset(p *v1alpha1.CryptoMigrationPolicy, now time.Time) bool {
	d := p.Spec.DowngradeProtection.ClassicalSunsetDeadline
	return d != nil && !now.Before(d.Time)
}

func rotateOnEnforce(p *v1alpha1.CryptoMigrationPolicy) bool {
	r := p.Spec.CredentialBindings.RotateSessionTicketsOnEnforce
	return r == nil || *r
}

// envoyGroups returns the preferred groups that Envoy offers, in preference
// order, and the subset with a post-quantum component (the ProxyReject list).
func envoyGroups(preferred []string) (all, pq []string) {
	for _, name := range preferred {
		g, ok := registry.GroupByName(name)
		if !ok || g.EnvoyName == "" {
			continue
		}
		all = append(all, g.EnvoyName)
		if g.Class == registry.HybridMLKEM || g.Class == registry.PureMLKEM {
			pq = append(pq, g.EnvoyName)
		}
	}
	return all, pq
}

// Observation is what the reconciler measured for the current generation.
type Observation struct {
	Now time.Time
	// Programmed is true when the data plane of the current generation is
	// programmed and every connected agent of the affected nodes acknowledged it.
	Programmed       bool
	BaselineInWindow uint64
	PreFlightPassed  bool
	// PQCChecksPassed covers CertificateIssuance, KeyUsage and QuicAmplification.
	PQCChecksPassed bool
	TrustSynced     bool
	STEKDrainDone   bool
	// Trip is a breaker trip that the reconciler accepted, or nil.
	Trip *Trip
	// Evidence is the last breaker verdict. A step and an enforced soak complete only on a real Hold.
	Evidence Evidence
	// Callers are the observed callers that offer no hybrid group.
	Callers classicalCallers
	// UninjectedCanary are the canary pods that the pod webhook did not configure.
	UninjectedCanary []string
	// Unguarded are the pods that the kernel guard of mode SocketReset leaves out.
	Unguarded []string
	// ProxyProtocol names the ClientTrafficPolicy that hides the client addresses from the probe.
	ProxyProtocol string
}

// Evidence is the breaker verdict on the window of one generation.
type Evidence struct {
	Generation int64
	Verdict    breaker.Verdict
	// Reason names the bound that decided Verdict.
	Reason                string
	CanaryHandshakes      uint64
	ProxyCanaryHandshakes uint64
	// HybridOffered and HybridNegotiated count canary handshakes whose caller offered a hybrid group,
	// and those that negotiated one. ProxyHybrid is the hybrid part of ProxyCanaryHandshakes.
	HybridOffered, HybridNegotiated, ProxyHybrid uint64
	// At is the end of the newest slice.
	At time.Time
}

// evidenced reports whether a soaked step may complete, or the reason to wait.
func evidenced(p *v1alpha1.CryptoMigrationPolicy, st *v1alpha1.CryptoMigrationPolicyStatus, o Observation) (ok bool, reason, msg string) {
	if o.ProxyProtocol != "" {
		c := clientAddress(o.ProxyProtocol)
		return false, ReasonProxyProtocol, c.msg
	}
	if ok, msg := breakerEvidence(p, st, o); !ok {
		return false, ReasonInsufficientSamples, "the soak passed; waiting for breaker evidence: " + msg
	}
	if !isCanary(st.CurrentStage) {
		if len(o.Unguarded) > 0 {
			return false, ReasonPodsNotGuarded, podsGuarded(st, o.Unguarded).msg
		}
		return true, "", ""
	}
	if len(o.UninjectedCanary) > 0 {
		return false, ReasonCanaryNotInjected, "the canary pods " + someNames(o.UninjectedCanary) + " run without the canary groups and certificate, because the pod webhook did not configure them; " +
			"delete these pods while the operator is available"
	}
	if ok, reason, msg := hybridEvidence(p, st, o.Evidence); !ok {
		return false, reason, msg
	}
	if int(st.StepIndex) == len(p.Spec.RolloutStrategy.CanaryStepsPercent) {
		if ok, msg := enforceable(p, st, o.Callers, o.Now); !ok {
			return false, ReasonClassicalCallers, msg
		}
	}
	return true, "", ""
}

// breakerEvidence reports whether the window of the current generation holds a
// real Hold verdict: a slice that is not older than the breaker window, enough
// canary handshakes and, for DownstreamListenerWeighted, enough handshakes that
// Envoy served on a canary filter chain.
func breakerEvidence(p *v1alpha1.CryptoMigrationPolicy, st *v1alpha1.CryptoMigrationPolicyStatus, o Observation) (bool, string) {
	e := o.Evidence
	minCanary := uint64(max(p.Spec.RolloutStrategy.MinCanarySampleHandshakes, 1))
	proxy := p.Spec.RolloutStrategy.ExecutionMode == Downstream
	stale := o.Now.Sub(e.At) > p.Spec.RolloutStrategy.BreakerWindow.Duration
	ok := e.Generation == st.RolloutGeneration && !stale && e.Verdict == breaker.Hold && e.CanaryHandshakes >= minCanary &&
		(!proxy || e.ProxyCanaryHandshakes >= minCanary)
	if ok {
		return true, ""
	}
	verdict := map[breaker.Verdict]string{breaker.Hold: "Hold", breaker.Trip: "Trip", breaker.NotEnoughData: "NotEnoughData"}[e.Verdict]
	if e.Generation != st.RolloutGeneration || stale {
		verdict, e = "none", Evidence{}
	}
	msg := fmt.Sprintf("generation %d: %d of %d canary handshakes, verdict %s", st.RolloutGeneration, e.CanaryHandshakes, minCanary, verdict)
	if proxy {
		msg += fmt.Sprintf(", %d of %d on the Envoy canary chain", e.ProxyCanaryHandshakes, minCanary)
	}
	return false, msg
}

// Trip is the evidence of a breaker trip.
type Trip struct {
	Generation int64
	Reason     string
}

// Transition is the result of Advance.
type Transition struct {
	Changed bool
	// TripStage is the stage in which a trip was recorded, for the trip metric.
	TripStage string
}

// Advance runs one step of the stage and breaker state machines on st. Every
// change of the directive increments rolloutGeneration.
func Advance(p *v1alpha1.CryptoMigrationPolicy, st *v1alpha1.CryptoMigrationPolicyStatus, o Observation) Transition {
	rs := p.Spec.RolloutStrategy
	soak := rs.StepSoakDuration.Duration
	var tr Transition
	enter := func(stage string, step int32) {
		st.CurrentStage, st.StepIndex = stage, step
		st.StageEnteredAt = &metav1.Time{Time: o.Now}
		st.RolloutGeneration++
		st.StageGeneration = st.RolloutGeneration
		setProgressing(p, st, o.Now, metav1.ConditionFalse, ReasonProgramming, "the data plane of the stage is not programmed yet")
		tr.Changed = true
	}

	switch st.Breaker.State {
	case Tripped:
		if o.Programmed {
			st.Breaker.State = HoldForReview
			tr.Changed = true
		}
		return tr
	case HoldForReview:
		if p.Annotations[AnnotationAcknowledgeTrip] != strconv.FormatInt(st.Breaker.TrippedGeneration, 10) {
			return tr
		}
		st.Breaker.State = Closed
		st.Breaker.AcknowledgedGeneration = st.RolloutGeneration
		switch {
		case st.CurrentStage == RolledBack && configStage(st) == HybridEnforced:
			meta.SetStatusCondition(&st.Conditions, cond(p, o.Now, CondRolledBack, metav1.ConditionFalse, "Resumed", "the trip was acknowledged"))
			enter(PurePQCCanary, 1)
		case st.CurrentStage == RolledBack:
			meta.SetStatusCondition(&st.Conditions, cond(p, o.Now, CondRolledBack, metav1.ConditionFalse, "Resumed", "the trip was acknowledged"))
			enter(HybridCanary, 1)
		default:
			enter(st.CurrentStage, 1)
		}
		return tr
	}

	held := holdsRollback(p, o.Now)
	if e := o.Evidence; held && e.Verdict == breaker.Trip && e.Generation == st.RolloutGeneration && o.Now.Sub(e.At) <= rs.BreakerWindow.Duration {
		meta.SetStatusCondition(&st.Conditions, cond(p, o.Now, CondRollbackHeld, metav1.ConditionTrue, e.Reason,
			"more handshakes fail than the policy permits; the data plane does not change, because a rollback would restore the groups before the migration"))
		return tr
	}
	meta.RemoveStatusCondition(&st.Conditions, CondRollbackHeld)
	if o.Trip != nil && !held && breakerArmed(st.CurrentStage) {
		tr.TripStage = st.CurrentStage
		st.Breaker = v1alpha1.BreakerStatus{State: Tripped, TrippedGeneration: o.Trip.Generation, Reason: o.Trip.Reason, TrippedAt: &metav1.Time{Time: o.Now}}
		setProgressing(p, st, o.Now, metav1.ConditionFalse, ReasonBreakerOpen, "the breaker tripped; acknowledge with "+AnnotationAcknowledgeTrip)
		if isCanary(st.CurrentStage) {
			st.RolloutGeneration++
		} else {
			meta.SetStatusCondition(&st.Conditions, cond(p, o.Now, CondRolledBack, metav1.ConditionTrue, "TripIn"+st.CurrentStage, "the breaker tripped in "+st.CurrentStage))
			enter(RolledBack, 0)
			setProgressing(p, st, o.Now, metav1.ConditionFalse, ReasonBreakerOpen, "the breaker tripped; acknowledge with "+AnnotationAcknowledgeTrip)
		}
		tr.Changed = true
		return tr
	}

	soaked := soakedFor(st, o, soak)
	if c := meta.FindStatusCondition(st.Conditions, CondProgressing); soaked && c.Reason != ReasonComplete &&
		(isCanary(st.CurrentStage) || st.CurrentStage == HybridEnforced || st.CurrentStage == PurePQCEnforced) {
		if ok, reason, msg := evidenced(p, st, o); !ok {
			tr.Changed = setProgressing(p, st, o.Now, metav1.ConditionTrue, reason, msg)
			return tr
		}
	}
	switch st.CurrentStage {
	case Observe:
		if o.Now.Sub(st.StageEnteredAt.Time) >= soak && o.BaselineInWindow >= uint64(rs.MinBaselineSampleHandshakes) {
			enter(PreFlight, 0)
		}
	case PreFlight:
		if o.PreFlightPassed {
			enter(HybridCanary, 1)
		}
	case HybridCanary, PurePQCCanary:
		if !soaked {
			break
		}
		switch {
		case int(st.StepIndex) < len(rs.CanaryStepsPercent):
			st.StepIndex++
			st.RolloutGeneration++
			setProgressing(p, st, o.Now, metav1.ConditionFalse, ReasonProgramming, "the data plane of the step is not programmed yet")
			tr.Changed = true
		case st.CurrentStage == HybridCanary:
			enter(HybridEnforced, 0)
		default:
			enter(PurePQCEnforced, 0)
		}
	case HybridEnforced:
		if soaked && o.STEKDrainDone && terminal(p) != HybridEnforced {
			enter(TrustSync, 0)
		}
	case TrustSync:
		if o.Programmed && o.TrustSynced && o.PQCChecksPassed {
			enter(PurePQCCanary, 1)
		}
	}
	if !tr.Changed && o.Programmed {
		c := meta.FindStatusCondition(st.Conditions, CondProgressing)
		switch {
		case st.CurrentStage == terminal(p) && soaked && (st.CurrentStage != HybridEnforced || o.STEKDrainDone):
			tr.Changed = setProgressing(p, st, o.Now, metav1.ConditionFalse, ReasonComplete, "the terminal stage is reached")
		case c == nil || c.Reason == ReasonProgramming:
			tr.Changed = setProgressing(p, st, o.Now, metav1.ConditionTrue, ReasonSoaking, "the data plane is programmed")
		}
	}
	return tr
}

// soakedFor reports whether the current step soaked for soak with the breaker
// Closed. The soak starts when the step is programmed, recorded as the
// transition time of condition Progressing, so it survives a restart.
func soakedFor(st *v1alpha1.CryptoMigrationPolicyStatus, o Observation, soak time.Duration) bool {
	c := meta.FindStatusCondition(st.Conditions, CondProgressing)
	if c == nil || !o.Programmed || st.Breaker.State != Closed {
		return false
	}
	if c.Reason != ReasonSoaking && c.Reason != ReasonComplete && !slices.Contains(waiting, c.Reason) {
		return false
	}
	return o.Now.Sub(c.LastTransitionTime.Time) >= soak
}

func setProgressing(p *v1alpha1.CryptoMigrationPolicy, st *v1alpha1.CryptoMigrationPolicyStatus, now time.Time, s metav1.ConditionStatus, reason, msg string) bool {
	return meta.SetStatusCondition(&st.Conditions, cond(p, now, CondProgressing, s, reason, msg))
}

// cond builds a condition whose transition time comes from the reconciler clock.
func cond(p *v1alpha1.CryptoMigrationPolicy, now time.Time, t string, s metav1.ConditionStatus, reason, msg string) metav1.Condition {
	return metav1.Condition{Type: t, Status: s, Reason: reason, Message: msg, ObservedGeneration: p.Generation, LastTransitionTime: metav1.Time{Time: now}}
}
