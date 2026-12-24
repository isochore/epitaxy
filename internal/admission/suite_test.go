// SPDX-License-Identifier: Apache-2.0

package admission_test

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"go.uber.org/zap/zapcore"
	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/version"
	"k8s.io/client-go/rest"
	"k8s.io/utils/clock"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/config"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/controller-runtime/pkg/webhook"
	"sigs.k8s.io/yaml"

	v1alpha1 "github.com/isochore/valence/api/v1alpha1"
	"github.com/isochore/valence/internal/admission"
	"github.com/isochore/valence/internal/agentsync"
	"github.com/isochore/valence/internal/featuregate"
	"github.com/isochore/valence/internal/operator"
	"github.com/isochore/valence/internal/podcert"
	"github.com/isochore/valence/internal/testenv"
)

const (
	appNS     = "apps"
	issuerCA  = "valence-internal-ca"
	pcrIssuer = "pcr-issuer"
)

var (
	env     *testenv.Env
	admin   client.Client
	metrics = sdkmetric.NewManualReader()
	// kube138 is true on Kubernetes 1.38: the suite turns ML-DSA pod keys on, and Go 1.27 has ML-DSA in crypto/tls.
	kube138 bool
	hostIP  string
	// Ports of the operator under test and of the stand-in valence-apiserver.
	webhookPort, canaryPort, apiPort int
	// injectorDown stops the stand-in of the cainjector.
	injectorDown atomic.Bool
	issuers      = &issuerSet{cas: map[string]*testenv.CA{}}
	protected    = []string{"kube-system", "kube-public", "kube-node-lease", "valence-system", "cert-manager", "spire-system", "spire", "istio-system", "envoy-gateway-system", "gke-managed-system"}
)

// issuerSet plays cert-manager: CA issuers by name, swapped by the tests.
type issuerSet struct {
	mu  sync.Mutex
	cas map[string]*testenv.CA
}

func (s *issuerSet) set(name string, ca *testenv.CA) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cas[name] = ca
}

func (s *issuerSet) snapshot() map[string]*testenv.CA {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]*testenv.CA{}
	for k, v := range s.cas {
		out[k] = v
	}
	return out
}

func TestMain(m *testing.M) {
	os.Exit(run(m))
}

func run(m *testing.M) int {
	// The kind test (build tag kind) brings its own cluster.
	if os.Getenv("ADMISSION_KIND_CLUSTER") != "" {
		return m.Run()
	}
	ctrl.SetLogger(zap.New(zap.UseDevMode(true), zap.Level(zapcore.Level(zapLevel()))))
	otel.SetMeterProvider(sdkmetric.NewMeterProvider(sdkmetric.WithReader(metrics)))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var err error
	if hostIP, err = externalIP(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	out, err := exec.Command(filepath.Join(os.Getenv("KUBEBUILDER_ASSETS"), "kube-apiserver"), "--version").Output()
	if err != nil {
		return fail(fmt.Errorf("kube-apiserver --version (make test sets KUBEBUILDER_ASSETS): %w", err))
	}
	kube138 = version.MustParseGeneric(strings.TrimPrefix(strings.TrimSpace(string(out)), "Kubernetes ")).AtLeast(version.MajorMinor(1, 38))
	env, err = testenv.Start(ctx, func(e *envtest.Environment) {
		// A CRD for agility.valence.isochore.github.io would own the group of the APIService under test.
		e.CRDDirectoryPaths = slices.DeleteFunc(e.CRDDirectoryPaths, func(p string) bool { return strings.HasSuffix(p, "testdata") })
		// The kube-apiserver dials endpoint addresses: envtest has no kube-proxy.
		args := e.ControlPlane.GetAPIServer().Configure().Set("enable-aggregator-routing", "true")
		if kube138 {
			args.Set("feature-gates", "PodCertificateMLDSA=true")
		}
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer func() {
		cancel()
		_ = env.Stop()
	}()
	scheme := runtime.NewScheme()
	if err := operator.AddToScheme(scheme); err != nil {
		return fail(err)
	}
	if admin, err = client.New(env.Admin, client.Options{Scheme: scheme}); err != nil {
		return fail(err)
	}
	ports, err := freePorts(3)
	if err != nil {
		return fail(err)
	}
	webhookPort, canaryPort, apiPort = ports[0], ports[1], ports[2]
	if err := setupCluster(ctx); err != nil {
		return fail(err)
	}
	ca, err := testenv.NewCA("internal-ca-1", false)
	if err != nil {
		return fail(err)
	}
	issuers.set(issuerCA, ca)
	go certManager(ctx)
	go fakeAPIServer(ctx)
	return m.Run()
}

func zapLevel() int8 {
	if os.Getenv("VALENCE_TEST_DEBUG") != "" {
		return -1
	}
	return 2
}

func fail(err error) int {
	fmt.Fprintln(os.Stderr, err)
	return 1
}

// externalIP returns an address that the kube-apiserver can dial and that an Endpoints object accepts (not loopback).
func externalIP() (string, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return "", err
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && !n.IP.IsLoopback() && !n.IP.IsLinkLocalUnicast() {
			return n.IP.String(), nil
		}
	}
	return "", errors.New("no non-loopback IPv4 address for the webhook endpoints")
}

func freePorts(n int) ([]int, error) {
	var out []int
	for range n {
		l, err := net.Listen("tcp", "0.0.0.0:0")
		if err != nil {
			return nil, err
		}
		out = append(out, l.Addr().(*net.TCPAddr).Port)
		defer func() { _ = l.Close() }()
	}
	return out, nil
}

// setupCluster creates the namespaces and the Services of the chart, with endpoints on this host.
func setupCluster(ctx context.Context) error {
	for _, ns := range append(slices.Clone(protected), appNS, "gateways", "other") {
		if ns == "valence-system" {
			continue
		}
		if err := admin.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}); client.IgnoreAlreadyExists(err) != nil {
			return err
		}
	}
	if err := serviceOn(ctx, admission.ServiceName, map[string]int{"webhook": webhookPort, "canary": canaryPort},
		map[string]int32{"webhook": admission.WebhookPort, "canary": admission.CanaryPort}); err != nil {
		return err
	}
	return serviceOn(ctx, admission.APIServerName, map[string]int{"https": apiPort}, map[string]int32{"https": 443})
}

// serviceOn creates a Service and its endpoints at hostIP. Without endpoints the Service models a Deployment with no replicas.
func serviceOn(ctx context.Context, name string, target map[string]int, port map[string]int32) error {
	svc := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: admission.Namespace, Name: name}}
	for n, p := range port {
		svc.Spec.Ports = append(svc.Spec.Ports, corev1.ServicePort{Name: n, Port: p, Protocol: corev1.ProtocolTCP})
	}
	if err := admin.Create(ctx, svc); err != nil {
		return err
	}
	return setEndpoints(ctx, name, target)
}

func setEndpoints(ctx context.Context, name string, target map[string]int) error {
	eps := &corev1.Endpoints{ObjectMeta: metav1.ObjectMeta{Namespace: admission.Namespace, Name: name}} //nolint:staticcheck // the aggregator resolver of 1.37 reads Endpoints
	slice := &discoveryv1.EndpointSlice{
		ObjectMeta:  metav1.ObjectMeta{Namespace: admission.Namespace, Name: name, Labels: map[string]string{discoveryv1.LabelServiceName: name}},
		AddressType: discoveryv1.AddressTypeIPv4,
	}
	_ = admin.Delete(ctx, eps)
	_ = admin.Delete(ctx, slice)
	if target == nil {
		return nil
	}
	sub := corev1.EndpointSubset{Addresses: []corev1.EndpointAddress{{IP: hostIP}}} //nolint:staticcheck // see above
	for n, p := range target {
		sub.Ports = append(sub.Ports, corev1.EndpointPort{Name: n, Port: int32(p)}) //nolint:staticcheck // see above
		slice.Ports = append(slice.Ports, discoveryv1.EndpointPort{Name: ptr.To(n), Port: ptr.To(int32(p)), Protocol: ptr.To(corev1.ProtocolTCP)})
	}
	eps.Subsets = []corev1.EndpointSubset{sub} //nolint:staticcheck // see above
	slice.Endpoints = []discoveryv1.Endpoint{{Addresses: []string{hostIP}, Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true)}}}
	if err := admin.Create(ctx, eps); err != nil {
		return err
	}
	return admin.Create(ctx, slice)
}

// injected are the objects whose caBundle cert-manager writes.
var injected = map[string]string{
	"MutatingWebhookConfiguration": admission.MutatingName, "ValidatingWebhookConfiguration": admission.ValidatingName, "APIService": admission.APIServiceName,
}

// installChart applies the webhook configurations and the APIService as an installation or an upgrade does.
func installChart(t *testing.T, args ...string) {
	t.Helper()
	objs, err := testenv.RenderWebhooks(args...)
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range objs {
		if err := admin.Apply(context.Background(), client.ApplyConfigurationFromUnstructured(o), client.FieldOwner("helm")); err != nil {
			t.Fatalf("apply %s: %v", o.GetName(), err)
		}
	}
}

// certManager signs CertificateRequests with the CA issuers, issues the intermediate CA
// Certificates of the PodCertificateRequest signer, and injects the CA bundle.
func certManager(ctx context.Context) {
	for ctx.Err() == nil {
		cas := issuers.snapshot()
		k := &testenv.Controllers{C: admin, Issuers: cas, Nodes: []string{"node-a"}}
		if err := k.Settle(ctx, admission.Namespace, appNS); err != nil && ctx.Err() == nil {
			ctrl.Log.Error(err, "cert-manager stand-in")
		}
		if err := intermediates(ctx); err != nil && ctx.Err() == nil {
			ctrl.Log.Error(err, "intermediate stand-in")
		}
		if !injectorDown.Load() {
			for kind, name := range injected {
				if err := testenv.InjectCA(ctx, admin, kind, name); err != nil && ctx.Err() == nil {
					ctrl.Log.Error(err, "cainjector stand-in")
				}
			}
		}
		if ca := cas[issuerCA]; ca != nil {
			key, _ := ca.KeyPEM()
			sec := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: admission.Namespace, Name: issuerCA}}
			_, err := ctrl.CreateOrUpdate(ctx, admin, sec, func() error {
				sec.Data = map[string][]byte{"tls.crt": ca.PEM, "tls.key": key, "ca.crt": ca.PEM}
				return nil
			})
			if err != nil && ctx.Err() == nil {
				ctrl.Log.Error(err, "CA Secret stand-in")
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// fakeAPIServer stands in for valence-apiserver: it serves the certificate of
// Secret valence-apiserver-tls, read at each handshake as a mounted file would be.
func fakeAPIServer(ctx context.Context) {
	mux := http.NewServeMux()
	mux.HandleFunc("/apis/agility.valence.isochore.github.io/v1alpha1", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"kind":"APIResourceList","apiVersion":"v1","groupVersion":"agility.valence.isochore.github.io/v1alpha1","resources":[]}`))
	})
	srv := &http.Server{Addr: fmt.Sprintf("0.0.0.0:%d", apiPort), Handler: mux, ReadHeaderTimeout: 5 * time.Second, TLSConfig: &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			var sec corev1.Secret
			if err := admin.Get(context.Background(), client.ObjectKey{Namespace: admission.Namespace, Name: admission.APIServerSecret}, &sec); err != nil {
				return nil, err
			}
			c, err := tls.X509KeyPair(sec.Data["tls.crt"], sec.Data["tls.key"])
			return &c, err
		},
	}}
	go func() { <-ctx.Done(); _ = srv.Close() }()
	_ = srv.ListenAndServeTLS("", "")
}

// opts are the settings of one operator run.
type opts struct {
	sunset admissionregistrationv1.FailurePolicyType
	gates  featuregate.Gates
}

// startOperator installs the chart objects, and runs the admission components and the signer of the
// operator with the generated operator RBAC, as cmd/operator wires them.
func startOperator(t *testing.T, o opts) (client.Client, func()) {
	t.Helper()
	if o.sunset == "" {
		o.sunset = admissionregistrationv1.Fail
	}
	installChart(t, "--set=webhooks.sunset.failurePolicy="+string(o.sunset))
	scheme := runtime.NewScheme()
	if err := operator.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	src := &admission.CertSource{Period: 500 * time.Millisecond}
	mgr, err := ctrl.NewManager(env.Operator, ctrl.Options{
		Scheme: scheme, Metrics: metricsserver.Options{BindAddress: "0"}, HealthProbeBindAddress: "0",
		// Each test starts its own operator in this process.
		Controller: config.Controller{SkipNameValidation: ptr.To(true)},
		WebhookServer: webhook.NewServer(webhook.Options{
			Host: "0.0.0.0", Port: webhookPort,
			TLSOpts: []func(*tls.Config){func(c *tls.Config) { c.GetCertificate = src.GetWebhookCertificate }},
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	err = admission.Setup(mgr, admission.Config{
		Protected: protected, Gates: o.gates, CASecret: issuerCA, ClusterDomain: "cluster.local",
		Issuer:   &v1alpha1.ExternalIssuerReference{Name: issuerCA, Kind: "Issuer", Group: "cert-manager.io"},
		Duration: 24 * time.Hour, Overlap: 15 * time.Second, Timeout: 20 * time.Second, Retry: time.Hour,
		CanaryAddr: fmt.Sprintf("0.0.0.0:%d", canaryPort), Source: src,
	})
	if err != nil {
		t.Fatal(err)
	}
	signer := &podcert.Signer{
		Client: mgr.GetClient(), APIReader: mgr.GetAPIReader(), Protected: protected, Gates: o.gates, Clock: clock.RealClock{},
		Broker: &agentsync.Broker{Client: mgr.GetClient(), TrustDomain: "cluster.local", ClusterDomain: "cluster.local"},
		Log:    ctrl.Log.WithName("podcert"),
	}
	if err := signer.SetupWithManager(mgr); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- mgr.Start(ctx) }()
	stop := func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("operator: %v", err)
		}
	}
	t.Cleanup(func() {
		if ctx.Err() == nil {
			stop()
		}
	})
	if !mgr.GetCache().WaitForCacheSync(ctx) {
		t.Fatal("cache sync")
	}
	return mgr.GetClient(), stop
}

// eventually polls f until it returns nil or the timeout passes.
func eventually(t *testing.T, timeout time.Duration, f func() error) {
	t.Helper()
	var err error
	for end := time.Now().Add(timeout); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		if err = f(); err == nil {
			return
		}
	}
	t.Fatalf("timeout after %s: %v", timeout, err)
}

// warnings is a client that records the admission warnings it receives.
type warnings struct {
	mu   sync.Mutex
	msgs []string
}

func (w *warnings) HandleWarningHeader(_ int, _ string, text string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.msgs = append(w.msgs, text)
}

func (w *warnings) take() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := w.msgs
	w.msgs = nil
	return out
}

func clientWith(t *testing.T, cfg *rest.Config, w *warnings) client.Client {
	t.Helper()
	cfg = rest.CopyConfig(cfg)
	if w != nil {
		cfg.WarningHandler = w
	}
	scheme := runtime.NewScheme()
	if err := operator.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	c, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// counter returns the sum of a counter with the attributes.
func counter(t *testing.T, name string, attrs map[string]string) int64 {
	t.Helper()
	var rm metricdata.ResourceMetrics
	if err := metrics.Collect(context.Background(), &rm); err != nil {
		t.Fatal(err)
	}
	var sum int64
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name != name {
				continue
			}
			for _, dp := range m.Data.(metricdata.Sum[int64]).DataPoints {
				ok := true
				for k, v := range attrs {
					if got, _ := dp.Attributes.Value(attribute.Key(k)); got.AsString() != v {
						ok = false
					}
				}
				if ok {
					sum += dp.Value
				}
			}
		}
	}
	return sum
}

// applyYAML applies a multi-document manifest as admin.
func applyYAML(t *testing.T, path string) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, doc := range strings.Split(string(b), "\n---\n") {
		u := &unstructured.Unstructured{}
		if err := yaml.Unmarshal([]byte(doc), &u.Object); err != nil {
			t.Fatal(err)
		}
		if len(u.Object) == 0 {
			continue
		}
		if err := admin.Create(context.Background(), u); err != nil {
			t.Fatalf("create %s: %v", u.GetName(), err)
		}
	}
}
