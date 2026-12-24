// SPDX-License-Identifier: Apache-2.0

// Command valence-operator runs the rollout controller, the cluster breaker,
// the AgentSync server, the credential broker, the admission webhooks, the
// serving certificate rotation and the PodCertificateRequest signer.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetricgrpc"
	otelprom "go.opentelemetry.io/otel/exporters/prometheus"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	certificatesv1 "k8s.io/api/certificates/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/utils/clock"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	"sigs.k8s.io/controller-runtime/pkg/metrics"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/controller-runtime/pkg/webhook"

	v1alpha1 "github.com/isochore/valence/api/v1alpha1"
	"github.com/isochore/valence/internal/admission"
	"github.com/isochore/valence/internal/agentsync"
	"github.com/isochore/valence/internal/operator"
	"github.com/isochore/valence/internal/podcert"
)

// Leader election uses a Lease and records events in valence-system.
// +kubebuilder:rbac:groups=coordination.k8s.io,namespace=valence-system,resources=leases,verbs=get;create;update
// +kubebuilder:rbac:groups="",namespace=valence-system,resources=events,verbs=create;patch

var defaultProtected = []string{
	"kube-system", "kube-public", "kube-node-lease", "valence-system", "cert-manager", "spire-system",
	"spire", "istio-system", "envoy-gateway-system", "gke-managed-system",
}

func main() {
	start := run
	if len(os.Args) == 2 && hooks[os.Args[1]] != nil {
		start = func() error { return runHook(hooks[os.Args[1]]) }
	}
	if err := start(); err != nil {
		fmt.Fprintln(os.Stderr, "valence-operator:", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		o                      operator.Options
		protected              string
		minMSS                 int
		metricsAddr, probeAddr string
		webhookPort            int
		leaderElect            bool
		sunsetPolicy           string
		canaryAddr             string
		servingDuration        time.Duration
		servingOverlap         time.Duration
		internalCASecret       string
	)
	flag.Var(&o.Gates, "feature-gates", "comma-separated Name=true|false pairs of alpha gates")
	flag.StringVar(&protected, "protected-namespaces", "", "comma-separated namespaces to protect in addition to the default list")
	flag.StringVar(&o.EnvoyGatewayNamespace, "envoy-gateway-namespace", "envoy-gateway-system", "namespace of the Envoy Gateway controller and its proxies; it is protected too")
	flag.IntVar(&minMSS, "preflight-min-mss", 1360, "minimum 1st percentile of the caller MSS for PreFlight check PathMss")
	flag.Float64Var(&o.MaxRetransRatio, "preflight-max-retrans-ratio", 0.02, "maximum retransmitted segments per handshake for PreFlight check PathMss")
	flag.DurationVar(&o.STEKRotation, "stek-rotation-interval", 24*time.Hour, "session ticket key rotation interval")
	flag.StringVar(&o.TrustDomain, "trust-domain", "cluster.local", "SPIFFE trust domain of workload URI names")
	flag.StringVar(&o.ClusterDomain, "cluster-domain", "cluster.local", "cluster DNS domain of Service names")
	flag.StringVar(&o.InternalCAIssuer, "internal-ca-issuer", "valence-internal-ca", "cert-manager Issuer of the Valence internal CA in valence-system")
	flag.StringVar(&o.GRPCAddr, "grpc-bind-address", ":8443", "address of the AgentSync gRPC server")
	flag.StringVar(&o.TLSDir, "tls-cert-dir", "/var/run/valence/tls", "directory with tls.crt, tls.key and ca.crt from the internal CA")
	flag.StringVar(&o.EngineAddr, "cbom-engine-address", "valence-cbom-engine.valence-system.svc:8443", "CohortFeed address; empty disables the cluster breaker feed")
	flag.StringVar(&o.EngineTokenFile, "cbom-engine-token-file", "/var/run/secrets/valence/cbom-engine/token", "projected token with audience valence-cbom-engine")
	flag.StringVar(&metricsAddr, "metrics-bind-address", ":9090", "Prometheus metrics address")
	flag.StringVar(&probeAddr, "health-probe-bind-address", ":8081", "health probe address")
	flag.IntVar(&webhookPort, "webhook-port", 9443, "admission webhook port")
	flag.StringVar(&sunsetPolicy, "sunset-failure-policy", "Ignore", "failurePolicy of webhook sunset.valence.isochore.github.io: Ignore or Fail")
	flag.StringVar(&canaryAddr, "canary-bind-address", fmt.Sprintf(":%d", admission.CanaryPort), "address of the canary API group endpoint of the serving certificate rotation")
	flag.DurationVar(&servingDuration, "serving-cert-duration", 24*time.Hour, "lifetime of the webhook and valence-apiserver serving certificates")
	flag.DurationVar(&servingOverlap, "serving-ca-overlap", time.Hour, "time that the old and the new CA stay together in the caBundle values after a rotation")
	flag.StringVar(&internalCASecret, "internal-ca-secret", "valence-internal-ca", "Secret in valence-system of the internal CA issuer; a new CA in it starts a rotation")
	flag.BoolVar(&leaderElect, "leader-elect", true, "elect a leader with Lease valence-operator in valence-system")
	zapOpts := zap.Options{}
	zapOpts.BindFlags(flag.CommandLine)
	flag.Parse()
	ctrl.SetLogger(zap.New(zap.UseFlagOptions(&zapOpts)))

	o.MinMSS = int32(minMSS)
	var err error
	if o.Protected, err = protectedNamespaces(append(strings.Split(protected, ","), o.EnvoyGatewayNamespace)); err != nil {
		return err
	}
	fp, err := admission.ParseFailurePolicy(sunsetPolicy)
	if err != nil {
		return err
	}
	shutdown, err := setupMetrics()
	if err != nil {
		return err
	}
	defer shutdown()

	src := &admission.CertSource{}
	// The components register with the manager in this order.
	components := []func(ctrl.Manager, operator.Options) error{
		operator.Setup,
		func(mgr ctrl.Manager, o operator.Options) error {
			return admission.Setup(mgr, admission.Config{
				Protected: o.Protected, Gates: o.Gates, SunsetPolicy: fp, CASecret: internalCASecret, ClusterDomain: o.ClusterDomain,
				Issuer:   &v1alpha1.ExternalIssuerReference{Name: o.InternalCAIssuer, Kind: "Issuer", Group: "cert-manager.io"},
				Duration: servingDuration, Overlap: servingOverlap, Timeout: 5 * time.Minute, Retry: 30 * time.Minute,
				CanaryAddr: canaryAddr, Source: src,
			})
		},
		setupSigner,
	}
	scheme := runtime.NewScheme()
	if err := operator.AddToScheme(scheme); err != nil {
		return err
	}
	mgr, err := ctrl.NewManager(ctrl.GetConfigOrDie(), ctrl.Options{
		Scheme:                        scheme,
		Metrics:                       metricsserver.Options{BindAddress: metricsAddr},
		HealthProbeBindAddress:        probeAddr,
		LeaderElection:                leaderElect,
		LeaderElectionID:              "valence-operator",
		LeaderElectionNamespace:       "valence-system",
		LeaderElectionReleaseOnCancel: true,
		// The webhook certificate comes from the Secret that the serving rotation writes.
		WebhookServer: webhook.NewServer(webhook.Options{Port: webhookPort, TLSOpts: []func(*tls.Config){func(c *tls.Config) { c.GetCertificate = src.GetWebhookCertificate }}}),
		Cache:         operator.Cache(),
	})
	if err != nil {
		return fmt.Errorf("create manager: %w", err)
	}
	for _, setup := range components {
		if err := setup(mgr, o); err != nil {
			return err
		}
	}
	if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
		return err
	}
	if err := mgr.AddReadyzCheck("readyz", healthz.Ping); err != nil {
		return err
	}
	return mgr.Start(ctrl.SetupSignalHandler())
}

// protectedNamespaces adds the namespaces in more to the default list.
func protectedNamespaces(more []string) ([]string, error) {
	out := slices.Clone(defaultProtected)
	for _, ns := range more {
		if ns = strings.TrimSpace(ns); ns == "" || slices.Contains(out, ns) {
			continue
		}
		// The names go into the CEL match conditions of the webhooks.
		if errs := validation.IsDNS1123Label(ns); len(errs) > 0 {
			return nil, fmt.Errorf("protected namespace %q: %s", ns, strings.Join(errs, "; "))
		}
		out = append(out, ns)
	}
	return out, nil
}

// setupSigner registers the PodCertificateRequest signer when the cluster serves
// certificates.k8s.io/v1 PodCertificateRequest (Kubernetes 1.37).
func setupSigner(mgr ctrl.Manager, o operator.Options) error {
	gvk := certificatesv1.SchemeGroupVersion.WithKind("PodCertificateRequest")
	if _, err := mgr.GetRESTMapper().RESTMapping(gvk.GroupKind(), gvk.Version); err != nil {
		ctrl.Log.Info("the cluster has no PodCertificateRequest API; the signer is off", "reason", err.Error())
		return nil
	}
	return (&podcert.Signer{
		Client: mgr.GetClient(), APIReader: mgr.GetAPIReader(), Protected: o.Protected, Gates: o.Gates, Clock: clock.RealClock{},
		Broker: &agentsync.Broker{Client: mgr.GetClient(), TrustDomain: o.TrustDomain, ClusterDomain: o.ClusterDomain},
		Log:    ctrl.Log.WithName("podcert"),
	}).SetupWithManager(mgr)
}

// setupMetrics exports OpenTelemetry metrics in Prometheus format on the
// manager metrics endpoint, and over OTLP when OTEL_EXPORTER_OTLP_ENDPOINT is set.
func setupMetrics() (func(), error) {
	prom, err := otelprom.New(otelprom.WithRegisterer(metrics.Registry))
	if err != nil {
		return nil, fmt.Errorf("prometheus exporter: %w", err)
	}
	opts := []sdkmetric.Option{sdkmetric.WithReader(prom)}
	if os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT") != "" || os.Getenv("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT") != "" {
		exp, err := otlpmetricgrpc.New(context.Background())
		if err != nil {
			return nil, fmt.Errorf("OTLP exporter: %w", err)
		}
		opts = append(opts, sdkmetric.WithReader(sdkmetric.NewPeriodicReader(exp)))
	}
	mp := sdkmetric.NewMeterProvider(opts...)
	otel.SetMeterProvider(mp)
	return func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := mp.Shutdown(ctx); err != nil && !errors.Is(err, context.Canceled) {
			fmt.Fprintln(os.Stderr, "valence-operator: shut down metrics:", err)
		}
	}, nil
}
