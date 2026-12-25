// SPDX-License-Identifier: Apache-2.0

package v1alpha1

// The OpenAPI model names let the API server match the OpenAPI definitions
// to the scheme kinds, which kubectl explain needs.

const modelPrefix = "com.github.isochore.epitaxy.api.agility.v1alpha1."

func (LiveCBOM) OpenAPIModelName() string       { return modelPrefix + "LiveCBOM" }
func (LiveCBOMList) OpenAPIModelName() string   { return modelPrefix + "LiveCBOMList" }
func (LiveCBOMSpec) OpenAPIModelName() string   { return modelPrefix + "LiveCBOMSpec" }
func (LiveCBOMStatus) OpenAPIModelName() string { return modelPrefix + "LiveCBOMStatus" }
