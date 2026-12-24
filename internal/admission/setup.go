// SPDX-License-Identifier: Apache-2.0

package admission

import (
	"context"
	"time"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	"k8s.io/utils/clock"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/webhook"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	v1alpha1 "github.com/isochore/valence/api/v1alpha1"
	"github.com/isochore/valence/internal/featuregate"
	"github.com/isochore/valence/internal/rollout"
)

// RBAC of the webhooks, the sunset rule controller and the serving rotation.
// RBAC cannot limit create by name; update and delete reach only the objects of the operator.
// +kubebuilder:rbac:groups=admissionregistration.k8s.io,resources=mutatingwebhookconfigurations;validatingwebhookconfigurations,verbs=get;list;watch;create
// +kubebuilder:rbac:groups=admissionregistration.k8s.io,resources=mutatingwebhookconfigurations,resourceNames=valence-pods,verbs=update
// +kubebuilder:rbac:groups=admissionregistration.k8s.io,resources=validatingwebhookconfigurations,resourceNames=valence-sunset,verbs=update
// +kubebuilder:rbac:groups=apiregistration.k8s.io,resources=apiservices,verbs=get;list;watch;create
// +kubebuilder:rbac:groups=apiregistration.k8s.io,resources=apiservices;apiservices/status,resourceNames=v1alpha1.agility.valence.isochore.github.io,verbs=update
// +kubebuilder:rbac:groups=apiregistration.k8s.io,resources=apiservices,resourceNames=v1alpha1.canary.agility.valence.isochore.github.io,verbs=delete
// +kubebuilder:rbac:groups=rbac.authorization.k8s.io,resources=clusterroles,resourceNames=valence-operator,verbs=get
// +kubebuilder:rbac:groups=valence.isochore.github.io,resources=cryptosunsetrules,verbs=get;list;watch
// +kubebuilder:rbac:groups=valence.isochore.github.io,resources=cryptosunsetrules/status,verbs=update
// +kubebuilder:rbac:groups="",resources=namespaces,verbs=get;list;watch
// +kubebuilder:rbac:groups=events.k8s.io,namespace=valence-system,resources=events,verbs=create;patch

// Config holds the settings of the admission components.
type Config struct {
	Protected     []string
	Gates         featuregate.Gates
	SunsetPolicy  admissionregistrationv1.FailurePolicyType
	Issuer        *v1alpha1.ExternalIssuerReference
	CASecret      string
	ClusterDomain string
	Duration      time.Duration
	Overlap       time.Duration
	// Timeout is 5 min in production; tests shorten it.
	Timeout    time.Duration
	Retry      time.Duration
	CanaryAddr string
	// Source must be the CertSource whose GetWebhookCertificate the webhook server uses.
	Source *CertSource
	Clock  clock.Clock
}

// Setup registers the webhooks, the CryptoSunsetRule controller, the serving
// certificate rotation and the canary endpoint with mgr.
func Setup(mgr ctrl.Manager, c Config) error {
	if c.Clock == nil {
		c.Clock = clock.RealClock{}
	}
	podCertificates, err := rollout.AcceptsKeyType(context.Background(), mgr.GetClient(), "ECDSAP256")
	if err != nil {
		return err
	}
	mldsaKeys := false
	if c.Gates.Enabled(featuregate.PodCertificateMLDSA) {
		if mldsaKeys, err = rollout.AcceptsKeyType(context.Background(), mgr.GetClient(), "MLDSA65"); err != nil {
			return err
		}
	}
	ws := mgr.GetWebhookServer()
	dec := admission.NewDecoder(mgr.GetScheme())
	ws.Register(PathPods, &webhook.Admission{Handler: FailOpen(&Pods{
		Reader: mgr.GetClient(), Protected: c.Protected, Gates: c.Gates, Clock: c.Clock, Decoder: dec,
		PodCertificates: podCertificates, MLDSAKeys: mldsaKeys,
	})})
	ws.Register(PathSunset, &webhook.Admission{Handler: FailOpen(&Sunset{Reader: mgr.GetClient(), Protected: c.Protected, Clock: c.Clock})})
	ws.Register(PathBypass, &webhook.Admission{Handler: FailOpen(Bypass{})})
	if err := (&SunsetRules{Client: mgr.GetClient(), Protected: c.Protected}).SetupWithManager(mgr); err != nil {
		return err
	}
	c.Source.APIReader, c.Source.Log = mgr.GetAPIReader(), ctrl.Log.WithName("serving-source")
	if c.Source.Period == 0 {
		c.Source.Period = 5 * time.Second
	}
	if err := mgr.Add(c.Source); err != nil {
		return err
	}
	if err := mgr.AddReadyzCheck("serving-certificate", c.Source.Ready); err != nil {
		return err
	}
	if err := mgr.Add(&Canary{Addr: c.CanaryAddr, Source: c.Source}); err != nil {
		return err
	}
	return (&Serving{
		Client: mgr.GetClient(), APIReader: mgr.GetAPIReader(), Recorder: mgr.GetEventRecorder("valence-operator"), Clock: c.Clock,
		Log: ctrl.Log.WithName("serving"), Protected: c.Protected, SunsetPolicy: c.SunsetPolicy, Issuer: c.Issuer, CASecret: c.CASecret,
		ClusterDomain: c.ClusterDomain, Duration: c.Duration, Overlap: c.Overlap, Timeout: c.Timeout, Retry: c.Retry, SourcePeriod: c.Source.Period,
	}).SetupWithManager(mgr)
}
