// SPDX-License-Identifier: Apache-2.0

package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	gwapiv1 "sigs.k8s.io/gateway-api/apis/v1"
)

// CryptoMigrationPolicy moves one workload to post-quantum TLS in stages, with a circuit breaker that rolls back.
// Short name: cmp.
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Namespaced,shortName=cmp
// +kubebuilder:printcolumn:name="Stage",type="string",JSONPath=".status.currentStage"
// +kubebuilder:printcolumn:name="PQC-Share",type="string",JSONPath=".status.observedPqcHandshakeRatio"
// +kubebuilder:printcolumn:name="Breaker",type="string",JSONPath=".status.breaker.state"
type CryptoMigrationPolicy struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	// The workload, the target cryptography and the rollout settings.
	Spec CryptoMigrationPolicySpec `json:"spec"`
	// The progress of the rollout. The operator writes it.
	// +optional
	Status CryptoMigrationPolicyStatus `json:"status,omitzero"`
}

// CryptoMigrationPolicyList is a list of CryptoMigrationPolicy objects.
// +kubebuilder:object:root=true
type CryptoMigrationPolicyList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []CryptoMigrationPolicy `json:"items"`
}

// +kubebuilder:validation:XValidation:rule="has(self.workloadSelector) || (has(self.targetRefs) && size(self.targetRefs) > 0)",message="set workloadSelector or at least one targetRef"
// +kubebuilder:validation:XValidation:rule="self.credentialBindings.deliveryMode != 'ControlPlanePodCertificateRequest' || self.rolloutStrategy.executionMode == 'ReplicaCanary'",message="ControlPlanePodCertificateRequest requires ReplicaCanary"
// +kubebuilder:validation:XValidation:rule="!has(self.targetRefs) || size(self.targetRefs) == 0 || self.rolloutStrategy.executionMode == 'DownstreamListenerWeighted'",message="only DownstreamListenerWeighted uses targetRefs"
// +kubebuilder:validation:XValidation:rule="self.credentialBindings.deliveryMode != 'ExistingCertificate' || self.targetProfile.certificateStrategy == 'ClassicalCertWithHybridKEM'",message="ExistingCertificate requires certificateStrategy ClassicalCertWithHybridKEM"
// +kubebuilder:validation:XValidation:rule="self.credentialBindings.deliveryMode == oldSelf.credentialBindings.deliveryMode || (self.credentialBindings.deliveryMode != 'ExistingCertificate' && (oldSelf.credentialBindings.deliveryMode != 'ExistingCertificate' || self.rolloutStrategy.executionMode == 'DownstreamListenerWeighted'))",message="a policy cannot change to ExistingCertificate, and only a policy of a Gateway can change from it; delete the policy and create a new one"
type CryptoMigrationPolicySpec struct {
	// Selects the Deployment for ReplicaCanary and UpstreamBackendWeighted. It must match exactly one
	// Deployment in the namespace of the policy.
	// +optional
	WorkloadSelector *metav1.LabelSelector `json:"workloadSelector,omitempty"`
	// The listeners (sectionName) for DownstreamListenerWeighted, all of one Gateway in the namespace of
	// the policy. A Gateway has at most one policy.
	// +optional
	// +kubebuilder:validation:MaxItems=64
	TargetRefs []gwapiv1.LocalPolicyTargetReferenceWithSectionName `json:"targetRefs,omitempty"`
	// The cryptography that the workload must reach.
	// Required, because the default certificateStrategy needs targetSignatureAlgorithm.
	TargetProfile TargetCryptoProfileSpec `json:"targetProfile"`
	// How the workload gets certificates and session ticket keys, and which issuers sign them.
	// +optional
	// +kubebuilder:default={}
	CredentialBindings CredentialBindingsSpec `json:"credentialBindings,omitzero"`
	// The execution mode, the canary steps and the circuit breaker settings.
	// +optional
	// +kubebuilder:default={}
	RolloutStrategy CanaryRolloutSpec `json:"rolloutStrategy,omitzero"`
	// What happens to callers that do not use post-quantum key exchange after enforcement.
	// +optional
	// +kubebuilder:default={}
	DowngradeProtection DowngradeProtectionSpec `json:"downgradeProtection,omitzero"`
}

// TargetCryptoProfileSpec is the cryptography that a workload must reach.
// +kubebuilder:validation:XValidation:rule="self.minKeyExchangeQuantumLevel in [0, 1, 3, 5]",message="minKeyExchangeQuantumLevel must be 0, 1, 3 or 5"
// +kubebuilder:validation:XValidation:rule="self.certificateStrategy == 'ClassicalCertWithHybridKEM' || has(self.targetSignatureAlgorithm)",message="this certificateStrategy requires targetSignatureAlgorithm"
// +kubebuilder:validation:XValidation:rule="!(self.certificateStrategy in ['DualStackECDSAAndMLDSA', 'PureMLDSA']) || (has(self.targetSignatureAlgorithm) && self.targetSignatureAlgorithm in ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'])",message="this certificateStrategy requires an ML-DSA targetSignatureAlgorithm"
// +kubebuilder:validation:XValidation:rule="self.certificateStrategy != 'CompositeMLDSA' || (has(self.targetSignatureAlgorithm) && self.targetSignatureAlgorithm.matches('^id-MLDSA(44|65|87)-'))",message="CompositeMLDSA requires an RFC 10073 targetSignatureAlgorithm"
// +kubebuilder:validation:XValidation:rule="self.fips140ComplianceMode != 'StrictSp80056C' || self.preferredTlsGroups.exists(g, g in ['SecP256r1MLKEM768', 'SecP384r1MLKEM1024'])",message="StrictSp80056C requires SecP256r1MLKEM768 or SecP384r1MLKEM1024"
type TargetCryptoProfileSpec struct {
	// A pointer, because 0 is a valid level that differs from the default.

	// NIST quantum security level of the key exchange: 0, 1, 3 or 5. The default is 3.
	// The kernel guard of mode SocketReset requires a hybrid or pure ML-KEM group when the value is above 0.
	// +optional
	// +kubebuilder:default=3
	MinKeyExchangeQuantumLevel *int32 `json:"minKeyExchangeQuantumLevel,omitempty"`
	// Standard (default) or StrictSp80056C. StrictSp80056C needs SecP256r1MLKEM768 or SecP384r1MLKEM1024.
	// +optional
	// +kubebuilder:validation:Enum=Standard;StrictSp80056C
	// +kubebuilder:default=Standard
	Fips140ComplianceMode string `json:"fips140ComplianceMode,omitempty"`
	// Ordered preference of TLS named groups. The operator programs the subset that the data plane supports.
	// +optional
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=5
	// +kubebuilder:validation:items:Enum=X25519MLKEM768;SecP256r1MLKEM768;SecP384r1MLKEM1024;MLKEM768;MLKEM1024
	// +kubebuilder:validation:XValidation:rule="self.all(g, self.filter(x, x == g).size() == 1)",message="groups must be unique"
	// +kubebuilder:default={"X25519MLKEM768","SecP256r1MLKEM768"}
	PreferredTlsGroups []string `json:"preferredTlsGroups,omitempty"`
	// Kind of certificates that the workload serves. The default is DualStackECDSAAndMLDSA.
	// ClassicalCertWithHybridKEM stops the rollout at HybridEnforced.
	// +optional
	// +kubebuilder:validation:Enum=ClassicalCertWithHybridKEM;DualStackECDSAAndMLDSA;CompositeMLDSA;PureMLDSA;CompactMerkleTreeCertExperimental
	// +kubebuilder:default=DualStackECDSAAndMLDSA
	CertificateStrategy string `json:"certificateStrategy,omitempty"`
	// Signature algorithm of the post-quantum certificate: ML-DSA-44, ML-DSA-65, ML-DSA-87 (RFC 9881) or an
	// RFC 10073 name such as id-MLDSA65-ECDSA-P256-SHA512. Required unless certificateStrategy is
	// ClassicalCertWithHybridKEM.
	// +optional
	// +kubebuilder:validation:MaxLength=64
	TargetSignatureAlgorithm string `json:"targetSignatureAlgorithm,omitempty"`
	// Leaves the intermediate certificates out of the handshake for callers that name their trust anchor.
	// It needs the feature gate TrustAnchorIDs. The default is false.
	// +optional
	// +kubebuilder:default=false
	EnableTrustAnchorIdElision bool `json:"enableTrustAnchorIdElision,omitempty"`
}

// ExternalIssuerReference names a cert-manager issuer. Any issuer that implements the CertificateRequest
// contract works.
type ExternalIssuerReference struct {
	// Name of the issuer.
	Name string `json:"name"`
	// Kind of the issuer, for example Issuer or ClusterIssuer. Empty means the cert-manager default, Issuer.
	// +optional
	Kind string `json:"kind,omitempty"`
	// API group of the issuer. Empty means cert-manager.io.
	// +optional
	Group string `json:"group,omitempty"`
}

// CredentialBindingsSpec selects the delivery of certificates and keys to the workload.
// +kubebuilder:validation:XValidation:rule="self.deliveryMode != 'ExistingCertificate' || !(has(self.pqcIssuerRef) || has(self.classicalFallbackIssuerRef) || has(self.trustBundleSelector))",message="ExistingCertificate uses no issuer and no trustBundleSelector"
type CredentialBindingsSpec struct {
	// EnvoySds (default) serves Envoy Gateway proxies over SDS. EpitaxyCsiEphemeral mounts a csi.epitaxy.isochore.github.io
	// volume. ControlPlanePodCertificateRequest uses Kubernetes pod certificates and needs ReplicaCanary.
	// ExistingCertificate changes only the key exchange: the workload keeps its certificate, and you renew it.
	// It needs certificateStrategy ClassicalCertWithHybridKEM and no issuer.
	// +optional
	// +kubebuilder:validation:Enum=EnvoySds;EpitaxyCsiEphemeral;ControlPlanePodCertificateRequest;ExistingCertificate
	// +kubebuilder:default=EnvoySds
	DeliveryMode string `json:"deliveryMode,omitempty"`
	// Issuer of the post-quantum certificate. Required unless certificateStrategy is ClassicalCertWithHybridKEM.
	// +optional
	PqcIssuerRef *ExternalIssuerReference `json:"pqcIssuerRef,omitempty"`
	// Issuer of the classical certificate (ECDSA P-256).
	// +optional
	ClassicalFallbackIssuerRef *ExternalIssuerReference `json:"classicalFallbackIssuerRef,omitempty"`
	// Signer of pod certificates. The Epitaxy signer only issues for the default, epitaxy.isochore.github.io/workload.
	// +optional
	// +kubebuilder:default="epitaxy.isochore.github.io/workload"
	PodCertificateSignerName string `json:"podCertificateSignerName,omitempty"`
	// Labels of the bundles of other publishers, for example SPIRE. TrustSync accepts a caller of such a bundle when
	// it contains the post-quantum CA. The operator also copies matchLabels to the ClusterTrustBundle of the policy.
	// Callers must select that bundle by the label epitaxy.isochore.github.io/policy-namespace, which only the operator sets.
	// +optional
	// +kubebuilder:validation:XValidation:rule="!(has(self.matchLabels) && 'epitaxy.isochore.github.io/policy-namespace' in self.matchLabels) && !(has(self.matchExpressions) && self.matchExpressions.exists(e, e.key == 'epitaxy.isochore.github.io/policy-namespace'))",message="only the operator sets the label epitaxy.isochore.github.io/policy-namespace"
	TrustBundleSelector *metav1.LabelSelector `json:"trustBundleSelector,omitempty"`
	// A pointer, because false is valid and differs from the default.

	// Manages the session ticket keys from the start of enforcement, for EnvoySds only. All proxies share one
	// key ring, and a new key comes every 24 hours. The default is true.
	// +optional
	// +kubebuilder:default=true
	RotateSessionTicketsOnEnforce *bool `json:"rotateSessionTicketsOnEnforce,omitempty"`
	// Time over which the proxies drop the old session ticket keys. The default is 20m.
	// +optional
	// +kubebuilder:default="20m"
	StekDrainDuration metav1.Duration `json:"stekDrainDuration,omitzero"`
}

// The has() guards let the API server accept the {} default, which it validates before nested defaults apply.

// CanaryRolloutSpec sets how the canary grows and when the circuit breaker trips.
// +kubebuilder:validation:XValidation:rule="!has(self.callerPrefixAlertCap) || !has(self.callerPrefixHandshakeCap) || self.callerPrefixAlertCap <= self.callerPrefixHandshakeCap",message="callerPrefixAlertCap must not exceed callerPrefixHandshakeCap"
type CanaryRolloutSpec struct {
	// Where the canary split happens: DownstreamListenerWeighted (default, Envoy Gateway listener),
	// UpstreamBackendWeighted (route backends) or ReplicaCanary (replicas of a Deployment).
	// +optional
	// +kubebuilder:validation:Enum=DownstreamListenerWeighted;UpstreamBackendWeighted;ReplicaCanary
	// +kubebuilder:default=DownstreamListenerWeighted
	ExecutionMode string `json:"executionMode,omitempty"`
	// A pointer, because false is valid and differs from the default.

	// Holds PreFlight until every check passes. With false, only the checks that the policy cannot work
	// without stop it. The default is true.
	// +optional
	// +kubebuilder:default=true
	RequirePreFlightChecks *bool `json:"requirePreFlightChecks,omitempty"`
	// Canary shares in percent, strictly ascending, 1 to 99. The default is 5, 25, 50, 98.
	// +optional
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=10
	// +kubebuilder:validation:items:Minimum=1
	// +kubebuilder:validation:items:Maximum=99
	// +kubebuilder:validation:XValidation:rule="self.isSorted() && self.all(s, self.filter(x, x == s).size() == 1)",message="steps must be strictly ascending"
	// +kubebuilder:default={5,25,50,98}
	CanaryStepsPercent []int32 `json:"canaryStepsPercent,omitempty"`
	// Minimum time of each step and of Observe before the policy advances. The default is 30m.
	// +optional
	// +kubebuilder:default="30m"
	StepSoakDuration metav1.Duration `json:"stepSoakDuration,omitzero"`
	// Canary handshakes in the breaker window that a step needs before it can pass. With fewer handshakes,
	// the breaker trips only on clear evidence of failure. The default is 500.
	// +optional
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:default=500
	MinCanarySampleHandshakes int64 `json:"minCanarySampleHandshakes,omitempty"`
	// Baseline handshakes that Observe needs, and that the breaker needs to compare with the baseline.
	// The default is 500.
	// +optional
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:default=500
	MinBaselineSampleHandshakes int64 `json:"minBaselineSampleHandshakes,omitempty"`
	// Maximum canary failure rate above the baseline, in basis points, before the breaker trips.
	// The default is 30.
	// +optional
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=5000
	// +kubebuilder:default=30
	MaxExcessAlertBps int32 `json:"maxExcessAlertBps,omitempty"`
	// Maximum canary failure rate in basis points when there is no baseline. It also bounds the share of
	// hybrid offers that may get a classical group. The default is 500.
	// +optional
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=10000
	// +kubebuilder:default=500
	MaxAbsoluteFailureBps int32 `json:"maxAbsoluteFailureBps,omitempty"`
	// Length of the sliding window of the breaker. The default is 5m.
	// +optional
	// +kubebuilder:default="5m"
	BreakerWindow metav1.Duration `json:"breakerWindow,omitzero"`
	// Maximum age of the baseline average that the breaker uses when the window has too few baseline
	// handshakes. The default is 30m.
	// +optional
	// +kubebuilder:default="30m"
	BaselineEwmaMaxAge metav1.Duration `json:"baselineEwmaMaxAge,omitzero"`
	// Maximum handshakes of one caller address prefix (/24 or /48) that count in one second, so that one caller
	// cannot decide the verdict. The default is 50.
	// +optional
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:default=50
	CallerPrefixHandshakeCap int32 `json:"callerPrefixHandshakeCap,omitempty"`
	// Maximum failures of one caller address prefix that count in one second. The default is 5.
	// +optional
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:default=5
	CallerPrefixAlertCap int32 `json:"callerPrefixAlertCap,omitempty"`
	// Distinct caller prefixes with failures on one node that trip the local fuse. The default is 8.
	// A trip in the ML-DSA stages restores the classical certificate on the node; in the hybrid stages it is
	// only a report to the operator.
	// +optional
	// +kubebuilder:validation:Minimum=3
	// +kubebuilder:default=8
	LocalEmergencyFuseDistinctPrefixes int32 `json:"localEmergencyFuseDistinctPrefixes,omitempty"`
	// Window in which the local fuse counts failures. The default is 10s.
	// +optional
	// +kubebuilder:default="10s"
	LocalEmergencyFuseWindow metav1.Duration `json:"localEmergencyFuseWindow,omitzero"`
	// Minimum failure ratio on a node, in basis points, that the local fuse needs to trip. The default is 2000.
	// +optional
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=10000
	// +kubebuilder:default=2000
	LocalEmergencyFuseMinFailureRatioBps int32 `json:"localEmergencyFuseMinFailureRatioBps,omitempty"`
}

// DowngradeProtectionSpec sets what happens to classical callers after enforcement.
type DowngradeProtectionSpec struct {
	// AuditAndAlert (default) keeps serving classical callers and records them. ProxyReject makes Envoy
	// refuse them. SocketReset makes the kernel reset their connections.
	// +optional
	// +kubebuilder:validation:Enum=AuditAndAlert;ProxyReject;SocketReset
	// +kubebuilder:default=AuditAndAlert
	Mode string `json:"mode,omitempty"`
	// After this time the data plane offers no classical group, and exemptions end.
	// +optional
	ClassicalSunsetDeadline *metav1.Time `json:"classicalSunsetDeadline,omitempty"`
	// Callers that keep classical groups under ProxyReject until the sunset deadline.
	// +optional
	// +kubebuilder:validation:MaxItems=32
	Exemptions []DowngradeExemption `json:"exemptions,omitempty"`
}

// DowngradeExemption names callers by source address or TLS server name.
// +kubebuilder:validation:XValidation:rule="size(self.sourceCIDRs) + size(self.serverNames) > 0",message="set sourceCIDRs or serverNames"
type DowngradeExemption struct {
	// Caller source address ranges in CIDR notation.
	// +optional
	// +kubebuilder:default={}
	SourceCIDRs []string `json:"sourceCIDRs,omitempty"`
	// TLS server names (SNI) that the caller asks for.
	// +optional
	// +kubebuilder:default={}
	ServerNames []string `json:"serverNames,omitempty"`
}

// CryptoMigrationPolicyStatus is the state of the rollout. All rollout state is here, so a new operator
// leader continues from it.
type CryptoMigrationPolicyStatus struct {
	// metadata.generation that the operator processed last.
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
	// Number of the configuration that the data plane must run. It grows with every change. 0 is never used.
	RolloutGeneration int64 `json:"rolloutGeneration,omitempty"`
	// First rollout generation of the current stage. A FuseTripped report of an older generation is stale.
	StageGeneration int64 `json:"stageGeneration,omitempty"`
	// Stage of the rollout.
	// +kubebuilder:validation:Enum=Observe;PreFlight;HybridCanary;HybridEnforced;TrustSync;PurePQCCanary;PurePQCEnforced;RolledBack
	CurrentStage string `json:"currentStage,omitempty"`
	// 1-based canary step. 0 outside the canary stages.
	StepIndex int32 `json:"stepIndex,omitempty"`
	// Time at which the policy entered the current stage.
	StageEnteredAt *metav1.Time `json:"stageEnteredAt,omitempty"`
	// Seed and weight of the split between canary and baseline callers.
	CohortHash *CohortHashStatus `json:"cohortHash,omitempty"`
	// Selector of the pods of the policy. For DownstreamListenerWeighted it selects the Envoy pods.
	TargetPodSelector *metav1.LabelSelector `json:"targetPodSelector,omitempty"`
	// State of the circuit breaker.
	Breaker BreakerStatus `json:"breaker,omitzero"`
	// Share of server handshakes with a hybrid or pure ML-KEM group, from 0.000 to 1.000.
	ObservedPqcHandshakeRatio string `json:"observedPqcHandshakeRatio,omitempty"`
	// Smallest maximum segment size that the workload saw from its callers.
	MinObservedPathMssBytes int32 `json:"minObservedPathMssBytes,omitempty"`
	// Number of the active session ticket key.
	ActiveStekEpoch int64 `json:"activeStekEpoch,omitempty"`
	// namespace/name of the WorkloadCryptoSummary of the workload.
	WorkloadSummaryRef string `json:"workloadSummaryRef,omitempty"`
	// Digest of the last published CBOM of the workload.
	LatestCbomDigest string `json:"latestCbomDigest,omitempty"`
	// OCI reference of the last published CBOM of the workload.
	LatestCbomOciUri string `json:"latestCbomOciUri,omitempty"`
	// In-cluster callers that do not yet trust the post-quantum CA. TrustSync waits for them. At most 100.
	UnsyncedTrustCallers []string `json:"unsyncedTrustCallers,omitempty"`
	// Callers that do not use post-quantum key exchange.
	BlockingLegacyPeers []string `json:"blockingLegacyPeers,omitempty"`
	// Checks and states of the rollout.
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// CohortHashStatus is the deterministic split of callers into canary and baseline.
type CohortHashStatus struct {
	// Hash seed, 16 hex digits. Fixed for the life of the policy.
	// +kubebuilder:validation:Pattern=`^[0-9a-f]{16}$`
	Seed string `json:"seed"`
	// Canary share in basis points.
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=10000
	WeightBps int32 `json:"weightBps"`
}

// BreakerStatus is the state of the circuit breaker of one policy.
type BreakerStatus struct {
	// Closed, Tripped (the rollback is not programmed yet) or HoldForReview (waits for an acknowledgement).
	// +kubebuilder:validation:Enum=Closed;Tripped;HoldForReview
	State string `json:"state,omitempty"`
	// Rollout generation that tripped. Acknowledge this value with the annotation epitaxy.isochore.github.io/acknowledge-trip.
	TrippedGeneration int64 `json:"trippedGeneration,omitempty"`
	// Bound that tripped: ClusterBound, EwmaBound, AbsoluteCeiling or LocalFuse.
	// +kubebuilder:validation:Enum=ClusterBound;EwmaBound;AbsoluteCeiling;LocalFuse
	Reason string `json:"reason,omitempty"`
	// Time of the trip.
	TrippedAt *metav1.Time `json:"trippedAt,omitempty"`
	// Rollback generation that the last acknowledgement reviewed. It covers every trip up to it: another
	// node can trip at the rollback generation, before its canary connections end.
	AcknowledgedGeneration int64 `json:"acknowledgedGeneration,omitempty"`
}
