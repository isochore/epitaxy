// SPDX-License-Identifier: Apache-2.0

// Package operator wires the rollout core of valence-operator into a
// controller-runtime manager: the AgentSync server with the credential broker,
// the CohortFeed client and the CryptoMigrationPolicy reconciler.
package operator

import (
	"context"
	"fmt"
	"math"
	"net"
	"path/filepath"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/selection"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/utils/clock"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/certwatcher"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	gwapiv1 "sigs.k8s.io/gateway-api/apis/v1"

	v1alpha1 "github.com/isochore/valence/api/v1alpha1"
	"github.com/isochore/valence/internal/agentsync"
	"github.com/isochore/valence/internal/channel"
	"github.com/isochore/valence/internal/cohortfeed"
	"github.com/isochore/valence/internal/featuregate"
	"github.com/isochore/valence/internal/rollout"
)

// Fixed endpoints that the components share.
const (
	SDSURL        = "unix:///var/run/valence/sds/sds.sock"
	TelemetryHost = "valence-cbom-engine.valence-system.svc"
	TelemetryPort = 4317
)

// Options are the settings that every component of the operator shares.
type Options struct {
	Gates     featuregate.Gates
	Protected []string
	// Namespaces are the namespaces that the operator may change. An empty list permits all of them.
	Namespaces []string
	// EnvoyGatewayNamespace must also be in Protected.
	EnvoyGatewayNamespace string
	MinMSS                int32
	// MaxRetransRatio is the PreFlight limit of retransmitted segments per handshake.
	MaxRetransRatio float64
	STEKRotation    time.Duration
	TrustDomain     string
	ClusterDomain   string
	// GRPCAddr is the AgentSync address. TLSDir holds tls.crt, tls.key and ca.crt of the internal CA.
	GRPCAddr, TLSDir string
	// EngineAddr is the CohortFeed address; empty disables the feed. EngineTokenFile is the projected token.
	EngineAddr, EngineTokenFile string
	Clock                       clock.Clock
	// InternalCAIssuer is the cert-manager Issuer of the Valence internal CA in valence-system.
	// It signs the telemetry client certificates of Envoy pods.
	InternalCAIssuer string
}

// Operator holds the components that New registered.
type Operator struct {
	Agents  *agentsync.Server
	Broker  *agentsync.Broker
	Rollout *rollout.Reconciler
}

// AddToScheme registers the API types that the operator reads and writes.
func AddToScheme(s *runtime.Scheme) error {
	for _, add := range []func(*runtime.Scheme) error{clientgoscheme.AddToScheme, v1alpha1.AddToScheme, gwapiv1.Install} {
		if err := add(s); err != nil {
			return err
		}
	}
	return nil
}

// Cache limits what the manager caches: Secret RBAC exists only in valence-system, and the operator
// reads the EndpointSlices of canary Services only.
func Cache() cache.Options {
	canary, _ := labels.NewRequirement(rollout.LabelCanaryOf, selection.Exists, nil)
	return cache.Options{ByObject: map[client.Object]cache.ByObject{
		&corev1.Secret{}:             {Namespaces: map[string]cache.Config{"valence-system": {}}},
		&discoveryv1.EndpointSlice{}: {Label: labels.NewSelector().Add(*canary)},
	}}
}

// Setup registers the rollout core with mgr.
func Setup(mgr ctrl.Manager, o Options) error {
	_, err := New(mgr, o)
	return err
}

// New registers the rollout core with mgr and returns its components.
func New(mgr ctrl.Manager, o Options) (*Operator, error) {
	if o.Clock == nil {
		o.Clock = clock.RealClock{}
	}
	w, err := certwatcher.New(filepath.Join(o.TLSDir, "tls.crt"), filepath.Join(o.TLSDir, "tls.key"))
	if err != nil {
		return nil, fmt.Errorf("load gRPC serving certificate: %w", err)
	}
	if err := mgr.Add(w); err != nil {
		return nil, err
	}
	if err := agentsync.IndexPodsByUID(context.Background(), mgr.GetFieldIndexer()); err != nil {
		return nil, fmt.Errorf("index pods by UID: %w", err)
	}
	watcher, err := client.NewWithWatch(mgr.GetConfig(), client.Options{Scheme: mgr.GetScheme(), Mapper: mgr.GetRESTMapper()})
	if err != nil {
		return nil, fmt.Errorf("create watch client: %w", err)
	}
	events := make(chan event.GenericEvent, 1024)
	op := &Operator{}
	op.Broker = &agentsync.Broker{Client: mgr.GetClient(), Watcher: watcher, TrustDomain: o.TrustDomain, ClusterDomain: o.ClusterDomain, Protected: o.Protected, EnvoyGatewayNamespace: o.EnvoyGatewayNamespace}
	if o.InternalCAIssuer != "" {
		op.Broker.InternalCA = &v1alpha1.ExternalIssuerReference{Name: o.InternalCAIssuer, Kind: "Issuer", Group: "cert-manager.io"}
	}
	op.Agents = &agentsync.Server{
		Addr: o.GRPCAddr, CertWatcher: w, Broker: op.Broker, Notify: events,
		Auth: channel.Authenticator{Client: mgr.GetClient(), Audience: agentsync.Audience},
		Log:  ctrl.Log.WithName("agentsync"),
	}
	if err := mgr.Add(op.Agents); err != nil {
		return nil, err
	}
	op.Rollout = &rollout.Reconciler{
		Client: mgr.GetClient(), APIReader: mgr.GetAPIReader(), Clock: o.Clock, Log: ctrl.Log.WithName("rollout"),
		Agents: op.Agents, Broker: op.Broker, Events: events,
		Gates: o.Gates, Protected: o.Protected, Namespaces: o.Namespaces, MinMSS: o.MinMSS, MaxRetransPerMille: int32(math.Round(o.MaxRetransRatio * 1000)), STEKRotation: o.STEKRotation,
		SDSURL: SDSURL, TelemetryHost: TelemetryHost, TelemetryPort: TelemetryPort,
		PodKeyType: func(ctx context.Context, keyType string) (bool, error) {
			return rollout.AcceptsKeyType(ctx, mgr.GetClient(), keyType)
		},
	}
	if o.EngineAddr != "" {
		host, _, err := net.SplitHostPort(o.EngineAddr)
		if err != nil {
			return nil, fmt.Errorf("engine address: %w", err)
		}
		tlsConf, err := channel.ClientTLS(filepath.Join(o.TLSDir, "ca.crt"), host)
		if err != nil {
			return nil, err
		}
		conn, err := grpc.NewClient(o.EngineAddr, grpc.WithTransportCredentials(credentials.NewTLS(tlsConf)),
			grpc.WithPerRPCCredentials(channel.TokenFile(o.EngineTokenFile)), channel.RedialEngine(),
			// The client only receives, so nothing else finds an engine node that disappeared.
			grpc.WithKeepaliveParams(keepalive.ClientParameters{Time: 20 * time.Second, Timeout: 10 * time.Second}))
		if err != nil {
			return nil, fmt.Errorf("dial CohortFeed: %w", err)
		}
		op.Rollout.Feed = &cohortfeed.Client{Conn: conn, Log: ctrl.Log.WithName("cohortfeed")}
	}
	if err := op.Rollout.SetupWithManager(mgr); err != nil {
		return nil, err
	}
	return op, nil
}
