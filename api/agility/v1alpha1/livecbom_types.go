// SPDX-License-Identifier: Apache-2.0

package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

// LiveCBOM serves the signed CycloneDX bill of materials of one workload. epitaxy-apiserver serves it.
// The name is the name of the WorkloadCryptoSummary.
// +kubebuilder:object:root=true
type LiveCBOM struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	// Always empty.
	Spec LiveCBOMSpec `json:"spec"`
	// CycloneDX 1.7 JSON from the OCI registry. Absent unless condition Verified is True.
	Bom runtime.RawExtension `json:"bom,omitzero"`
	// Source of the document and the verification result.
	Status LiveCBOMStatus `json:"status"`
}

// LiveCBOMSpec is empty.
type LiveCBOMSpec struct{}

// LiveCBOMStatus describes the document.
type LiveCBOMStatus struct {
	// Posture digest, sha256:<64 hex digits>.
	Digest string `json:"digest"`
	// OCI reference of the document.
	OciUri string `json:"ociUri"`
	// metadata.timestamp of a verified document.
	GeneratedAt *metav1.Time `json:"generatedAt,omitempty"`
	// Condition Verified: True when bom is served, False with the verification failure, Unknown when
	// the registry is unavailable.
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// LiveCBOMConditionVerified is the condition type of the verification result.
const LiveCBOMConditionVerified = "Verified"

// LiveCBOMList is a list of LiveCBOM objects.
// +kubebuilder:object:root=true
type LiveCBOMList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []LiveCBOM `json:"items"`
}
