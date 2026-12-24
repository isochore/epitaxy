// SPDX-License-Identifier: Apache-2.0

package apiserver

import (
	extensionsopenapi "k8s.io/apiextensions-apiserver/pkg/generated/openapi"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/kube-openapi/pkg/common"
	"k8s.io/kube-openapi/pkg/validation/spec"

	agilityv1alpha1 "github.com/isochore/valence/api/agility/v1alpha1"
)

// openAPIDefinitions adds the four LiveCBOM types to the generated
// definitions of the apimachinery types. The LiveCBOM types are small and
// stable, so a generator would add more than it saves.
func openAPIDefinitions(ref common.ReferenceCallback) map[string]common.OpenAPIDefinition {
	defs := extensionsopenapi.GetOpenAPIDefinitions(ref)
	str := func(desc string) spec.Schema {
		return spec.Schema{SchemaProps: spec.SchemaProps{Type: []string{"string"}, Description: desc}}
	}
	refTo := func(name, desc string) spec.Schema {
		return spec.Schema{SchemaProps: spec.SchemaProps{Description: desc, Default: map[string]any{}, Ref: ref(name)}}
	}
	typeMeta := map[string]spec.Schema{
		"apiVersion": str("APIVersion defines the versioned schema of this representation of an object."),
		"kind":       str("Kind is a string value representing the REST resource this object represents."),
	}
	liveCBOM, list := agilityv1alpha1.LiveCBOM{}.OpenAPIModelName(), agilityv1alpha1.LiveCBOMList{}.OpenAPIModelName()
	specName, statusName := agilityv1alpha1.LiveCBOMSpec{}.OpenAPIModelName(), agilityv1alpha1.LiveCBOMStatus{}.OpenAPIModelName()
	objectMeta := metav1.ObjectMeta{}.OpenAPIModelName()
	timeName, conditionName := metav1.Time{}.OpenAPIModelName(), metav1.Condition{}.OpenAPIModelName()

	props := map[string]spec.Schema{
		"metadata": refTo(objectMeta, "Name and namespace are those of the WorkloadCryptoSummary. Labels, uid and creationTimestamp come from it."),
		"spec":     refTo(specName, "Always empty. LiveCBOM is read-only."),
		"bom": {
			SchemaProps: spec.SchemaProps{
				Type:        []string{"object"},
				Description: "The CycloneDX 1.7 JSON document from the OCI artifact in status.ociUri. It is present only when condition Verified is True.",
			},
			VendorExtensible: spec.VendorExtensible{Extensions: spec.Extensions{"x-kubernetes-preserve-unknown-fields": true}},
		},
		"status": refTo(statusName, "Where the document comes from."),
	}
	listProps := map[string]spec.Schema{
		"metadata": refTo(metav1.ListMeta{}.OpenAPIModelName(), "Standard list metadata."),
		"items": {SchemaProps: spec.SchemaProps{
			Type:  []string{"array"},
			Items: &spec.SchemaOrArray{Schema: &spec.Schema{SchemaProps: spec.SchemaProps{Default: map[string]any{}, Ref: ref(liveCBOM)}}},
		}},
	}
	for k, v := range typeMeta {
		props[k], listProps[k] = v, v
	}

	defs[liveCBOM] = common.OpenAPIDefinition{
		Schema: spec.Schema{SchemaProps: spec.SchemaProps{
			Description: "LiveCBOM is the signed CycloneDX 1.7 cryptography bill of materials of one workload. valence-apiserver builds it on each request from the WorkloadCryptoSummary of the same name and the OCI artifact that the summary references.",
			Type:        []string{"object"},
			Properties:  props,
			Required:    []string{"spec", "status"},
		}},
		Dependencies: []string{objectMeta, specName, statusName},
	}
	defs[list] = common.OpenAPIDefinition{
		Schema: spec.Schema{SchemaProps: spec.SchemaProps{
			Description: "LiveCBOMList is a list of LiveCBOM.",
			Type:        []string{"object"},
			Properties:  listProps,
			Required:    []string{"items"},
		}},
		Dependencies: []string{metav1.ListMeta{}.OpenAPIModelName(), liveCBOM},
	}
	defs[specName] = common.OpenAPIDefinition{
		Schema: spec.Schema{SchemaProps: spec.SchemaProps{Description: "LiveCBOMSpec is always empty.", Type: []string{"object"}}},
	}
	defs[statusName] = common.OpenAPIDefinition{
		Schema: spec.Schema{SchemaProps: spec.SchemaProps{
			Description: "LiveCBOMStatus tells where the document comes from and whether it passed verification.",
			Type:        []string{"object"},
			Properties: map[string]spec.Schema{
				"digest":      str("Posture digest of the document, sha256:<64 hex digits>, from status.latestCbomDigest of the WorkloadCryptoSummary."),
				"ociUri":      str("OCI reference <repository>@sha256:<manifest digest> of the artifact, from status.latestCbomOciUri of the WorkloadCryptoSummary."),
				"generatedAt": {SchemaProps: spec.SchemaProps{Description: "Time at which the CBOM engine generated a verified document (metadata.timestamp of the document).", Ref: ref(timeName)}},
				"conditions": {
					VendorExtensible: spec.VendorExtensible{Extensions: spec.Extensions{
						"x-kubernetes-list-map-keys": []any{"type"},
						"x-kubernetes-list-type":     "map",
					}},
					SchemaProps: spec.SchemaProps{
						Description: "Condition Verified is True when the server serves bom. It is False with the reason when the artifact fails verification, and Unknown when the registry is unavailable.",
						Type:        []string{"array"},
						Items:       &spec.SchemaOrArray{Schema: &spec.Schema{SchemaProps: spec.SchemaProps{Default: map[string]any{}, Ref: ref(conditionName)}}},
					},
				},
			},
			Required: []string{"digest", "ociUri"},
		}},
		Dependencies: []string{timeName, conditionName},
	}
	return defs
}
