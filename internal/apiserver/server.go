// SPDX-License-Identifier: Apache-2.0

// Package apiserver is valence-apiserver: the aggregated API server that
// serves LiveCBOM in agility.valence.isochore.github.io/v1alpha1.
package apiserver

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/spf13/pflag"
	otelprom "go.opentelemetry.io/contrib/bridges/prometheus"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetricgrpc"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/runtime/serializer"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	"k8s.io/apiserver/pkg/endpoints/openapi"
	"k8s.io/apiserver/pkg/registry/rest"
	genericapiserver "k8s.io/apiserver/pkg/server"
	genericoptions "k8s.io/apiserver/pkg/server/options"
	"k8s.io/apiserver/pkg/util/compatibility"
	restclient "k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	"k8s.io/component-base/metrics/legacyregistry"
	"k8s.io/klog/v2"

	agilityv1alpha1 "github.com/isochore/valence/api/agility/v1alpha1"
	valencev1alpha1 "github.com/isochore/valence/api/v1alpha1"
)

// shutdownDelay keeps the server up after SIGTERM while /readyz fails, so
// the Service endpoints drop the replica before it stops accepting requests.
const shutdownDelay = 10 * time.Second

var (
	scheme = runtime.NewScheme()
	codecs = serializer.NewCodecFactory(scheme)
)

func init() {
	utilruntime.Must(agilityv1alpha1.AddToScheme(scheme))
	metav1.AddToGroupVersion(scheme, schema.GroupVersion{Version: "v1"})
	scheme.AddUnversionedTypes(schema.GroupVersion{Version: "v1"},
		&metav1.Status{}, &metav1.APIVersions{}, &metav1.APIGroupList{}, &metav1.APIGroup{}, &metav1.APIResourceList{})
}

// Options are the command-line options of valence-apiserver.
type Options struct {
	SecureServing  *genericoptions.SecureServingOptionsWithLoopback
	Authentication *genericoptions.DelegatingAuthenticationOptions
	Authorization  *genericoptions.DelegatingAuthorizationOptions

	Kubeconfig       string
	SigningKeyFile   string
	RegistryAuthFile string
	MetricsAddress   string
}

func NewOptions() *Options {
	o := &Options{
		SecureServing:  genericoptions.NewSecureServingOptions().WithLoopback(),
		Authentication: genericoptions.NewDelegatingAuthenticationOptions(),
		Authorization:  genericoptions.NewDelegatingAuthorizationOptions(),
		SigningKeyFile: "/etc/valence/cbom-signing-pub/cosign.pub",
		MetricsAddress: ":9090",
	}
	o.SecureServing.BindPort = 6443
	return o
}

func (o *Options) AddFlags(fs *pflag.FlagSet) {
	o.SecureServing.AddFlags(fs)
	o.Authentication.AddFlags(fs)
	o.Authorization.AddFlags(fs)
	fs.StringVar(&o.Kubeconfig, "kubeconfig", o.Kubeconfig, "Kubeconfig file for reading WorkloadCryptoSummaries. Empty means the in-cluster configuration.")
	fs.StringVar(&o.SigningKeyFile, "cbom-signing-key-file", o.SigningKeyFile, "PEM file with the public keys that verify CBOM attestations (key cosign.pub of ConfigMap valence-cbom-signing-pub).")
	fs.StringVar(&o.RegistryAuthFile, "registry-auth-file", o.RegistryAuthFile, "Docker config.json file with registry pull credentials. Empty or missing means anonymous pull.")
	fs.StringVar(&o.MetricsAddress, "metrics-bind-address", o.MetricsAddress, "Address of the plain HTTP Prometheus endpoint /metrics.")
}

// Run serves until ctx ends.
func (o *Options) Run(ctx context.Context) error {
	if o.SecureServing.ServerCert.CertKey.CertFile == "" || o.SecureServing.ServerCert.CertKey.KeyFile == "" {
		return errors.New("--tls-cert-file and --tls-private-key-file are required")
	}
	if errs := errors.Join(append(append(o.SecureServing.Validate(), o.Authentication.Validate()...), o.Authorization.Validate()...)...); errs != nil {
		return errs
	}
	loader, err := NewLoader(o.SigningKeyFile, o.RegistryAuthFile, http.DefaultTransport)
	if err != nil {
		return err
	}
	kc, err := clientcmd.BuildConfigFromFlags("", o.Kubeconfig)
	if err != nil {
		return fmt.Errorf("kubeconfig: %w", err)
	}
	st, err := newStorage(kc, loader)
	if err != nil {
		return err
	}

	cfg := genericapiserver.NewConfig(codecs)
	cfg.EffectiveVersion = compatibility.DefaultBuildEffectiveVersion()
	cfg.ShutdownDelayDuration = shutdownDelay
	cfg.OpenAPIConfig = genericapiserver.DefaultOpenAPIConfig(openAPIDefinitions, openapi.NewDefinitionNamer(scheme))
	cfg.OpenAPIConfig.Info.Title = "valence-apiserver"
	cfg.OpenAPIV3Config = genericapiserver.DefaultOpenAPIV3Config(openAPIDefinitions, openapi.NewDefinitionNamer(scheme))
	cfg.OpenAPIV3Config.Info.Title = "valence-apiserver"
	if err := o.SecureServing.ApplyTo(&cfg.SecureServing, &cfg.LoopbackClientConfig); err != nil {
		return err
	}
	if err := o.Authentication.ApplyTo(&cfg.Authentication, cfg.SecureServing, cfg.OpenAPIConfig); err != nil {
		return err
	}
	if err := o.Authorization.ApplyTo(&cfg.Authorization); err != nil {
		return err
	}
	srv, err := cfg.Complete(nil).New("valence-apiserver", genericapiserver.NewEmptyDelegate())
	if err != nil {
		return err
	}
	group := genericapiserver.NewDefaultAPIGroupInfo(agilityv1alpha1.SchemeGroupVersion.Group, scheme, metav1.ParameterCodec, codecs)
	group.VersionedResourcesStorageMap[agilityv1alpha1.SchemeGroupVersion.Version] = map[string]rest.Storage{"livecboms": st}
	if err := srv.InstallAPIGroup(&group); err != nil {
		return err
	}

	stopOTLP, err := exportOTLP(ctx)
	if err != nil {
		return err
	}
	defer func() {
		if err := stopOTLP(context.WithoutCancel(ctx)); err != nil {
			klog.ErrorS(err, "Flush OTLP metrics")
		}
	}()
	go loader.Run(ctx)
	metrics := &http.Server{Addr: o.MetricsAddress, Handler: legacyregistry.Handler(), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		if err := metrics.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
			klog.ErrorS(err, "Metrics server stopped", "address", o.MetricsAddress)
		}
	}()
	defer func() {
		if err := metrics.Close(); err != nil {
			klog.ErrorS(err, "Close metrics server")
		}
	}()
	return srv.PrepareRun().RunWithContext(ctx)
}

// exportOTLP pushes the Prometheus metrics as OTLP over gRPC when the
// standard OTEL_EXPORTER_OTLP_ENDPOINT or OTEL_EXPORTER_OTLP_METRICS_ENDPOINT
// variable is set. The OTEL_* variables also configure the interval and headers.
func exportOTLP(ctx context.Context) (func(context.Context) error, error) {
	if os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT") == "" && os.Getenv("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT") == "" {
		return func(context.Context) error { return nil }, nil
	}
	exp, err := otlpmetricgrpc.New(ctx)
	if err != nil {
		return nil, fmt.Errorf("OTLP metric exporter: %w", err)
	}
	bridge := otelprom.NewMetricProducer(otelprom.WithGatherer(legacyregistry.DefaultGatherer))
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(sdkmetric.NewPeriodicReader(exp, sdkmetric.WithProducer(bridge))))
	return mp.Shutdown, nil
}

func newStorage(kc *restclient.Config, loader *Loader) (*storage, error) {
	s := runtime.NewScheme()
	if err := valencev1alpha1.AddToScheme(s); err != nil {
		return nil, err
	}
	c := restclient.CopyConfig(kc)
	c.GroupVersion = &valencev1alpha1.SchemeGroupVersion
	c.APIPath = "/apis"
	c.NegotiatedSerializer = serializer.NewCodecFactory(s).WithoutConversion()
	c.UserAgent = "valence-apiserver"
	// Each LiveCBOM request makes one summary request, and the kube-apiserver
	// already applies priority and fairness to the LiveCBOM request.
	c.QPS = -1
	rc, err := restclient.RESTClientFor(c)
	if err != nil {
		return nil, err
	}
	return &storage{summaries: rc, params: runtime.NewParameterCodec(s), loader: loader}, nil
}
