// SPDX-License-Identifier: Apache-2.0

package v1alpha1

import metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

// CryptoSunsetRule warns or denies algorithms from a date. Cluster scoped. Short name: sunset.
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Cluster,shortName=sunset
// +kubebuilder:printcolumn:name="NotAfter",type="string",JSONPath=".spec.notAfter"
// +kubebuilder:printcolumn:name="Action",type="string",JSONPath=".spec.action"
// +kubebuilder:printcolumn:name="Confirmed",type="boolean",JSONPath=".spec.confirmed"
type CryptoSunsetRule struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	// The algorithms, the date and the action.
	Spec CryptoSunsetRuleSpec `json:"spec"`
	// Confirmation and matches. The operator writes it.
	// +optional
	Status CryptoSunsetRuleStatus `json:"status,omitzero"`
}

// CryptoSunsetRuleList is a list of CryptoSunsetRule objects.
// +kubebuilder:object:root=true
type CryptoSunsetRuleList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []CryptoSunsetRule `json:"items"`
}

type CryptoSunsetRuleSpec struct {
	// Algorithms that the rule covers. A request matches when any entry matches.
	// +kubebuilder:validation:MinItems=1
	Match []SunsetMatch `json:"match"`
	// The rule applies at and after this time. When it is unset, the rule applies as soon as it is confirmed.
	// +optional
	NotAfter *metav1.Time `json:"notAfter,omitempty"`
	// Warn returns an admission warning. Deny rejects the request.
	// +kubebuilder:validation:Enum=Warn;Deny
	Action string `json:"action"`
	// Limits the rule to matching namespaces. Unset matches all namespaces.
	// +optional
	NamespaceSelector *metav1.LabelSelector `json:"namespaceSelector,omitempty"`
	// Framework and section that set the date.
	// +kubebuilder:validation:MinLength=1
	Source string `json:"source"`
	// The controller ignores the rule until a person confirms the date. The default is false.
	// +optional
	// +kubebuilder:default=false
	Confirmed bool `json:"confirmed,omitempty"`
}

// SunsetMatch selects algorithms by class, key size or TLS group.
// +kubebuilder:validation:XValidation:rule="size(self.algorithmClasses) + size(self.groupCodepoints) > 0",message="set algorithmClasses or groupCodepoints"
type SunsetMatch struct {
	// Classes of algorithms.
	// +kubebuilder:validation:items:Enum=RSA;ECDSA;EdDSA;ECDH;FFDH;ObsoleteDraftKEM;MLKEM;MLDSA;SLHDSA;CompositeMLDSA
	// +optional
	// +kubebuilder:default={}
	AlgorithmClasses []string `json:"algorithmClasses,omitempty"`
	// Matches keys at or below this size. Unset matches all sizes.
	// +optional
	MaxKeySizeBits *int32 `json:"maxKeySizeBits,omitempty"`
	// TLS NamedGroup values, for example 25497 (0x6399).
	// +optional
	// +kubebuilder:validation:items:Minimum=0
	// +kubebuilder:validation:items:Maximum=65535
	// +kubebuilder:default={}
	GroupCodepoints []int32 `json:"groupCodepoints,omitempty"`
}

// CryptoSunsetRuleStatus is the result of a rule.
type CryptoSunsetRuleStatus struct {
	// WorkloadCryptoSummaries outside the protected namespaces whose observed key exchange groups match a
	// confirmed rule, also before notAfter. 0 for an unconfirmed rule. A summary names no certificate or token
	// algorithms, so a rule for signature algorithms alone counts no workload; admission applies such a rule.
	MatchedWorkloads int32 `json:"matchedWorkloads,omitempty"`
	// Condition Confirmed.
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}
