// SPDX-License-Identifier: Apache-2.0

// Package v1alpha1 holds the agility.valence.isochore.github.io/v1alpha1 API types that
// valence-apiserver serves.
// +k8s:deepcopy-gen=package
// +groupName=agility.valence.isochore.github.io
package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

var (
	SchemeGroupVersion = schema.GroupVersion{Group: "agility.valence.isochore.github.io", Version: "v1alpha1"}
	SchemeBuilder      = runtime.NewSchemeBuilder(addKnownTypes)
	AddToScheme        = SchemeBuilder.AddToScheme
)

func addKnownTypes(s *runtime.Scheme) error {
	s.AddKnownTypes(SchemeGroupVersion, &LiveCBOM{}, &LiveCBOMList{})
	metav1.AddToGroupVersion(s, SchemeGroupVersion)
	return nil
}
