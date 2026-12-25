// SPDX-License-Identifier: Apache-2.0

package v1alpha1

import metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

// WorkloadCryptoSummary holds the observed cryptography of one workload. epitaxy-cbom-engine writes it.
// Short name: wcs.
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Namespaced,shortName=wcs
// +kubebuilder:printcolumn:name="KEM-Level",type="integer",JSONPath=".status.minObservedKemQuantumLevel"
// +kubebuilder:printcolumn:name="Outbound-KEM-Level",type="integer",JSONPath=".status.minOutboundKemQuantumLevel"
// +kubebuilder:printcolumn:name="Signature-Level",type="integer",JSONPath=".status.minObservedSignatureQuantumLevel"
// +kubebuilder:printcolumn:name="QUIC",type="boolean",JSONPath=".status.hasQuicListener"
// +kubebuilder:printcolumn:name="Tunnels",type="string",JSONPath=".status.tunnels[*].type"
// +kubebuilder:printcolumn:name="Observed",type="date",JSONPath=".status.observedAt"
type WorkloadCryptoSummary struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	// The workload.
	Spec WorkloadCryptoSummarySpec `json:"spec"`
	// The observations.
	// +optional
	Status WorkloadCryptoSummaryStatus `json:"status,omitzero"`
}

// WorkloadCryptoSummaryList is a list of WorkloadCryptoSummary objects.
// +kubebuilder:object:root=true
type WorkloadCryptoSummaryList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []WorkloadCryptoSummary `json:"items"`
}

// WorkloadCryptoSummarySpec names the workload of a summary.
type WorkloadCryptoSummarySpec struct {
	// The workload that the summary describes.
	WorkloadRef WorkloadReference `json:"workloadRef"`
}

// WorkloadReference names a workload.
type WorkloadReference struct {
	// API group of the workload. Empty for the core group.
	// +optional
	Group string `json:"group,omitempty"`
	// Kind of the workload, for example Deployment.
	Kind string `json:"kind"`
	// Name of the workload.
	Name string `json:"name"`
}

// WorkloadCryptoSummaryStatus is what the engine observed in its summary window.
type WorkloadCryptoSummaryStatus struct {
	// Lowest NIST quantum level of the key exchanges inside the cluster and of the accepted ones. For a verified caller, only its newest connection counts. 0 means classical or unknown.
	MinObservedKemQuantumLevel int32 `json:"minObservedKemQuantumLevel"`
	// Lowest NIST quantum level of the key exchanges of connections that the workload opened to a
	// destination outside the cluster. Unset when the engine knows no such connection.
	// +optional
	// +kubebuilder:validation:Minimum=0
	MinOutboundKemQuantumLevel *int32 `json:"minOutboundKemQuantumLevel,omitempty"`
	// Lowest NIST quantum level of the certificates, the SSH host keys and the tokens of the workload.
	// 0 means classical or unknown.
	MinObservedSignatureQuantumLevel int32 `json:"minObservedSignatureQuantumLevel"`
	// Smallest maximum segment size of the caller connections.
	MinObservedPathMssBytes int32 `json:"minObservedPathMssBytes,omitempty"`
	// Share of resumed handshakes, in basis points.
	PskResumptionRatioBps int32 `json:"pskResumptionRatioBps,omitempty"`
	// Share of resumed handshakes without a new key exchange (psk_ke), in basis points.
	PskKeResumptionRatioBps int32 `json:"pskKeResumptionRatioBps,omitempty"`
	// True when a connection used an obsolete draft group.
	ObsoleteDraftGroupsObserved bool `json:"obsoleteDraftGroupsObserved,omitempty"`
	// True when the workload serves QUIC.
	HasQuicListener bool `json:"hasQuicListener,omitempty"`
	// PreFlight evidence: 1st percentile of the caller maximum segment size, weighted by handshakes.
	// 0 means no data.
	// +kubebuilder:validation:Minimum=0
	PathMssP1Bytes int32 `json:"pathMssP1Bytes,omitempty"`
	// PreFlight evidence: retransmitted segments per 1,000 handshakes.
	// +kubebuilder:validation:Minimum=0
	HandshakeRetransPerMille int32 `json:"handshakeRetransPerMille,omitempty"`
	// QUIC handshakes that the workload served.
	// +kubebuilder:validation:Minimum=0
	QuicServerHandshakes int64 `json:"quicServerHandshakes,omitempty"`
	// QUIC Retry packets that the workload sent.
	// +kubebuilder:validation:Minimum=0
	QuicRetries int64 `json:"quicRetries,omitempty"`
	// Server handshakes by class of the negotiated group.
	// +optional
	HandshakesByGroupClass *GroupClassCounts `json:"handshakesByGroupClass,omitempty"`
	// Server handshakes of callers that offered no hybrid and no pure ML-KEM group in the summary
	// window. Unset when the window has no server handshake. See callerEvidence for a longer time.
	// +optional
	// +kubebuilder:validation:Minimum=0
	HandshakesWithoutHybridOffer *int64 `json:"handshakesWithoutHybridOffer,omitempty"`
	// Kernel guard self-test results of the nodes that run pods of the workload.
	// +optional
	KernelGuard *KernelGuardStatus `json:"kernelGuard,omitempty"`
	// Tunnels that protect connections of the workload.
	// +kubebuilder:validation:MaxItems=2
	Tunnels []TunnelCoverage `json:"tunnels,omitempty"`
	// Callers that block enforcement, at most 10.
	// +kubebuilder:validation:MaxItems=10
	TopBlockingLegacyCallers []LegacyCaller `json:"topBlockingLegacyCallers,omitempty"`
	// Callers that enforcement would cut off. Unset before the first server handshake.
	// +optional
	CallerEvidence *CallerEvidence `json:"callerEvidence,omitempty"`
	// Destinations outside the cluster that got a classical key exchange, at most 10, the most used first.
	// +kubebuilder:validation:MaxItems=10
	TopClassicalDestinations []ClassicalPeer `json:"topClassicalDestinations,omitempty"`
	// Highest levels of authenticated edges that latestCbomOciUri does not hold yet. A new engine leader
	// restores them, so a crash between two publications does not lose a mark.
	// +kubebuilder:validation:MaxItems=16
	PendingRatchetMarks []RatchetMark `json:"pendingRatchetMarks,omitempty"`
	// Age of the postures in the CBOM. A new engine leader restores it, so a posture ends 24 hours after
	// its last handshake.
	// +optional
	PostureLastSeen *PostureLastSeen `json:"postureLastSeen,omitempty"`
	// Posture digest of the last published CBOM.
	// +kubebuilder:validation:Pattern=`^sha256:[0-9a-f]{64}$`
	LatestCbomDigest string `json:"latestCbomDigest,omitempty"`
	// OCI reference of the last published CBOM.
	LatestCbomOciUri string `json:"latestCbomOciUri,omitempty"`
	// Time of the observation.
	ObservedAt *metav1.Time `json:"observedAt,omitempty"`
	// Conditions of the summary.
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// PostureLastSeen has the time of the last handshake of each posture in a compact form for the engine.
type PostureLastSeen struct {
	// Identifies the sorted list of postures.
	Postures string `json:"postures"`
	// Start of step A.
	Since metav1.Time `json:"since"`
	// Length of a step.
	StepSeconds int64 `json:"stepSeconds"`
	// One character for each posture: the step of its last handshake, from A.
	// +kubebuilder:validation:MaxLength=2048
	Steps string `json:"steps"`
}

// GroupClassCounts counts handshakes by class of the negotiated group.
type GroupClassCounts struct {
	// Classical groups.
	// +kubebuilder:validation:Minimum=0
	Classical int64 `json:"classical,omitempty"`
	// Obsolete draft post-quantum groups.
	// +kubebuilder:validation:Minimum=0
	ObsoleteDraft int64 `json:"obsoleteDraft,omitempty"`
	// Hybrid ML-KEM groups.
	// +kubebuilder:validation:Minimum=0
	HybridMLKEM int64 `json:"hybridMLKEM,omitempty"`
	// Pure ML-KEM groups.
	// +kubebuilder:validation:Minimum=0
	PureMLKEM int64 `json:"pureMLKEM,omitempty"`
}

// KernelGuardStatus lists the self-test results of the nodes.
type KernelGuardStatus struct {
	// Nodes whose latest report passes the self-test.
	// +kubebuilder:validation:Minimum=0
	PassedNodes int32 `json:"passedNodes"`
	// Nodes that fail the self-test.
	// +kubebuilder:validation:MaxItems=64
	FailedNodes []string `json:"failedNodes,omitempty"`
	// Nodes without a report.
	// +kubebuilder:validation:MaxItems=64
	UnreportedNodes []string `json:"unreportedNodes,omitempty"`
}

// TunnelCoverage is the protection that a tunnel gives.
type TunnelCoverage struct {
	// HBONE or WireGuard.
	// +kubebuilder:validation:Enum=HBONE;WireGuard
	Type string `json:"type"`
	// NIST quantum level of the tunnel key exchange.
	KemQuantumLevel int32 `json:"kemQuantumLevel"`
	// Number of connections that use the tunnel.
	Edges int32 `json:"edges"`
}

// RatchetMark is the highest level that one authenticated edge has reached.
type RatchetMark struct {
	// SPIFFE ID of the peer.
	// +kubebuilder:validation:MaxLength=512
	Peer string `json:"peer"`
	// Role of the workload on the edge.
	// +kubebuilder:validation:Enum=server;client
	Role string `json:"role"`
	// Highest key exchange level.
	KemQuantumLevel int32 `json:"kemQuantumLevel"`
	// Highest certificate signature level. Unset when the engine has no certificate of the callee.
	SignatureQuantumLevel *int32 `json:"signatureQuantumLevel,omitempty"`
	// Highest TLS version as a wire value, for example 772 (TLS 1.3).
	TlsVersion int32 `json:"tlsVersion"`
}

// LegacyCaller is a caller without post-quantum key exchange.
type LegacyCaller struct {
	// SPIFFE ID, or the address prefix of a caller without one.
	Identity string `json:"identity"`
	// Negotiated TLS group.
	NamedGroup int32 `json:"namedGroup"`
	// TLS version as a wire value.
	TlsVersion int32 `json:"tlsVersion"`
	// Handshakes of this caller.
	Handshakes int64 `json:"handshakes"`
	// Part of the handshakes in which the caller offered no hybrid and no pure ML-KEM group.
	WithoutHybridOffer int64 `json:"withoutHybridOffer,omitempty"`
}

// CallerEvidence names the callers that offered no hybrid and no pure ML-KEM group. The rollout enters
// an enforced stage of mode ProxyReject or SocketReset after a full period without such a caller.
type CallerEvidence struct {
	// The engine knows every such caller since this time. It starts again at each gap: no engine ran
	// for more than two minutes, more than two minutes of telemetry from a node of the workload are
	// missing in one period, or the probe of such a node lost events.
	Since metav1.Time `json:"since"`
	// The list is complete until this time. The engine updates it about every ten minutes, and only
	// for the workload of a policy.
	// +optional
	Until *metav1.Time `json:"until,omitempty"`
	// How long a caller counts after its last handshake.
	// +kubebuilder:validation:Minimum=1
	PeriodSeconds int64 `json:"periodSeconds"`
	// The callers, at most 10, the most used first.
	// +kubebuilder:validation:MaxItems=10
	Callers []ClassicalPeer `json:"callers,omitempty"`
	// Last handshake of a caller that is not in the full list. Unset when the list is complete.
	// +optional
	OmittedLastSeen *metav1.Time `json:"omittedLastSeen,omitempty"`
	// Time of the last gap. Unset when there was none.
	// +optional
	LastGap *metav1.Time `json:"lastGap,omitempty"`
	// Nodes of the workload that send no telemetry now.
	// +kubebuilder:validation:MaxItems=64
	UnobservedNodes []string `json:"unobservedNodes,omitempty"`
}

// ClassicalPeer is a peer of classical handshakes.
type ClassicalPeer struct {
	// SPIFFE ID, or the address prefix of a peer without one.
	Identity string `json:"identity"`
	// Negotiated TLS group. 0 for SSH.
	NamedGroup int32 `json:"namedGroup"`
	// TLS version as a wire value. 0 for SSH.
	TlsVersion int32 `json:"tlsVersion"`
	// Handshakes with this peer since the engine knows it.
	Handshakes int64 `json:"handshakes"`
	// Time of the last handshake.
	LastSeen metav1.Time `json:"lastSeen"`
}
