// SPDX-License-Identifier: Apache-2.0

// Package v1alpha1 holds the valence.yukiku.me/v1alpha1 API types.
// +kubebuilder:object:generate=true
// +groupName=valence.yukiku.me
package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

var (
	SchemeGroupVersion = schema.GroupVersion{Group: "valence.yukiku.me", Version: "v1alpha1"}
	SchemeBuilder      = runtime.NewSchemeBuilder(addKnownTypes)
	AddToScheme        = SchemeBuilder.AddToScheme
)

func addKnownTypes(s *runtime.Scheme) error {
	s.AddKnownTypes(SchemeGroupVersion,
		&CryptoMigrationPolicy{}, &CryptoMigrationPolicyList{},
		&WorkloadCryptoSummary{}, &WorkloadCryptoSummaryList{},
		&CryptoSunsetRule{}, &CryptoSunsetRuleList{},
	)
	metav1.AddToGroupVersion(s, SchemeGroupVersion)
	return nil
}
