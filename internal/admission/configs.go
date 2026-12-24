// SPDX-License-Identifier: Apache-2.0

package admission

import (
	"encoding/base64"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// The Helm chart renders the webhook configurations, the APIService and the Services with these names, paths and ports.
const (
	MutatingName   = "valence-pods"
	ValidatingName = "valence-sunset"
	APIServiceName = "v1alpha1.agility.valence.isochore.github.io"
	CanaryName     = "v1alpha1.canary.agility.valence.isochore.github.io"
	CanaryGroup    = "canary.agility.valence.isochore.github.io"

	Namespace     = "valence-system"
	ServiceName   = "valence-operator"
	WebhookPort   = 9443
	CanaryPort    = 9444
	APIServerName = "valence-apiserver"

	PathPods   = "/mutate-pods"
	PathSunset = "/validate-sunset"
	PathBypass = "/count-bypass"
)

func newAPIService() *unstructured.Unstructured {
	u := &unstructured.Unstructured{}
	u.SetAPIVersion("apiregistration.k8s.io/v1")
	u.SetKind("APIService")
	return u
}

// canaryAPIService is the canary APIService, which trusts only the certificates in caBundle.
func canaryAPIService(caBundle []byte) *unstructured.Unstructured {
	u := newAPIService()
	u.SetName(CanaryName)
	u.Object["spec"] = map[string]any{
		"group": CanaryGroup, "version": "v1alpha1", "groupPriorityMinimum": int64(1000), "versionPriority": int64(15),
		"service":  map[string]any{"name": ServiceName, "namespace": Namespace, "port": int64(CanaryPort)},
		"caBundle": base64.StdEncoding.EncodeToString(caBundle),
	}
	return u
}
