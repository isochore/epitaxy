// SPDX-License-Identifier: Apache-2.0

package rollout_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"go.opentelemetry.io/otel"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	certificatesv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	appsv1ac "k8s.io/client-go/applyconfigurations/apps/v1"
	clocktesting "k8s.io/utils/clock/testing"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/config"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	v1alpha1 "github.com/isochore/valence/api/v1alpha1"
	"github.com/isochore/valence/internal/featuregate"
	"github.com/isochore/valence/internal/operator"
	"github.com/isochore/valence/internal/rollout"
	"github.com/isochore/valence/internal/testenv"
	agilityv1 "github.com/isochore/valence/proto/valence/agility/v1"
)

var (
	env       *testenv.Env
	admin     client.Client
	scheme    = runtime.NewScheme()
	tlsDir    string
	tokenFile string
	engine    *testenv.Engine
	fakeClock = clocktesting.NewFakeClock(time.Now())
	kube      *testenv.Controllers
	nodes     = []string{"node-a", "node-b"}
	agents    = map[string]*testenv.Agent{}
	// metricReader collects the OpenTelemetry metrics of the operator.
	metricReader = sdkmetric.NewManualReader()
)

func TestMain(m *testing.M) {
	os.Exit(run(m))
}

func run(m *testing.M) int {
	otel.SetMeterProvider(sdkmetric.NewMeterProvider(sdkmetric.WithReader(metricReader)))
	if os.Getenv("VALENCE_TEST_LOG") != "" {
		ctrl.SetLogger(zap.New(zap.UseDevMode(true)))
	} else {
		ctrl.SetLogger(logr.Discard())
	}
	ctx := context.Background()
	var err error
	if env, err = testenv.Start(ctx, withReferenceIssuer); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer func() { _ = env.Stop() }()
	if err := setup(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "setup:", err)
		return 1
	}
	defer engine.Stop()
	return m.Run()
}

// withReferenceIssuer adds the CRD of an external issuer with status.trustBundle.
func withReferenceIssuer(e *envtest.Environment) {
	e.CRDDirectoryPaths = append(e.CRDDirectoryPaths, filepath.Join("..", "..", "test", "reference-peers", "deploy", "reference-ca.yaml"))
}

func setup(ctx context.Context) error {
	if err := operator.AddToScheme(scheme); err != nil {
		return err
	}
	var err error
	if admin, err = client.New(env.Admin, client.Options{Scheme: scheme}); err != nil {
		return err
	}
	internal, err := testenv.NewCA("valence internal CA", false)
	if err != nil {
		return err
	}
	classical, err := testenv.NewCA("classical issuer", false)
	if err != nil {
		return err
	}
	pqc, err := testenv.NewCA("ML-DSA-65 issuer", true)
	if err != nil {
		return err
	}
	if tlsDir, err = os.MkdirTemp("", "valence-tls"); err != nil {
		return err
	}
	if err := internal.WriteServingDir(tlsDir); err != nil {
		return err
	}
	if engine, err = testenv.StartEngine(tlsDir); err != nil {
		return err
	}
	kube = &testenv.Controllers{C: admin, Nodes: nodes, Issuers: map[string]*testenv.CA{"classical-ca": classical, "pqc-ca": pqc}}

	if err := admin.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "envoy-gateway-system"}}); err != nil {
		return err
	}
	for _, sa := range []string{"valence-operator", "valence-credential-agent"} {
		if err := testenv.ServiceAccount(ctx, admin, "valence-system", sa); err != nil {
			return err
		}
	}
	tok, err := testenv.Token(ctx, admin, "valence-system", "valence-operator", "valence-cbom-engine", nil)
	if err != nil {
		return err
	}
	tokenFile = filepath.Join(tlsDir, "engine-token")
	if err := os.WriteFile(tokenFile, []byte(tok), 0o600); err != nil {
		return err
	}
	for _, n := range nodes {
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: "valence-system", Name: "agent-" + n},
			Spec: corev1.PodSpec{
				NodeName: n, ServiceAccountName: "valence-credential-agent",
				Containers: []corev1.Container{{Name: "agent", Image: "agent"}},
			},
		}
		if err := admin.Create(ctx, pod); err != nil {
			return err
		}
		agents[n] = &testenv.Agent{Node: n, Token: func() (string, error) {
			return testenv.Token(ctx, admin, "valence-system", "valence-credential-agent", "valence-operator", pod)
		}}
	}
	return nil
}

// op is one operator process: a manager with the rollout core.
type op struct {
	*operator.Operator
	addr     string
	cancel   context.CancelFunc
	done     chan error
	stopOnce sync.Once
}

// noMLDSAPodKeys makes the API server reject ML-DSA podCertificate key types.
var noMLDSAPodKeys atomic.Bool

// interruptedMoves fails the first write of each new replica count of a target. The canary has its new
// count by then, so every move of replicas is interrupted once.
type interruptedMoves struct {
	client.Client
	last sync.Map
}

func (c *interruptedMoves) Apply(ctx context.Context, obj runtime.ApplyConfiguration, opts ...client.ApplyOption) error {
	if d, ok := obj.(*appsv1ac.DeploymentApplyConfiguration); ok && d.Spec.Replicas != nil {
		if n, _ := c.last.Swap(*d.Namespace+"/"+*d.Name, *d.Spec.Replicas); n != *d.Spec.Replicas {
			return errors.New("the test interrupts the move")
		}
	}
	return c.Client.Apply(ctx, obj, opts...)
}

// limitWrites binds the write permissions for workloads only in the given namespaces, as the chart does
// with Helm value operator.namespaces.
func limitWrites(t *testing.T, namespaces []string) {
	t.Helper()
	ctx := context.Background()
	var cluster rbacv1.ClusterRoleBinding
	if err := admin.Get(ctx, client.ObjectKey{Name: "valence-operator-workloads"}, &cluster); err != nil {
		t.Fatal(err)
	}
	if err := admin.Delete(ctx, cluster.DeepCopy()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		create(t, &rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: cluster.Name}, RoleRef: cluster.RoleRef, Subjects: cluster.Subjects})
	})
	for _, ns := range namespaces {
		create(t, &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: cluster.Name}, RoleRef: cluster.RoleRef, Subjects: cluster.Subjects})
	}
}

// startOperator limits the operator to namespaces, if any.
func startOperator(t *testing.T, gates featuregate.Gates, namespaces ...string) *op {
	t.Helper()
	if len(namespaces) > 0 {
		limitWrites(t, namespaces)
	}
	addr, err := testenv.FreeAddr()
	if err != nil {
		t.Fatal(err)
	}
	// A cached read directly after a write misses the write.
	opts := operator.Cache()
	opts.ByObject[&certificatesv1.ClusterTrustBundle{}] = cache.ByObject{Transform: func(o any) (any, error) {
		time.Sleep(time.Second)
		return o, nil
	}}
	mgr, err := ctrl.NewManager(env.Operator, ctrl.Options{
		Scheme:                        scheme,
		Metrics:                       metricsserver.Options{BindAddress: "0"},
		LeaderElection:                true,
		LeaderElectionID:              "valence-operator",
		LeaderElectionNamespace:       "valence-system",
		LeaderElectionReleaseOnCancel: true,
		LeaseDuration:                 ptr.To(3 * time.Second),
		RenewDeadline:                 ptr.To(2 * time.Second),
		RetryPeriod:                   ptr.To(200 * time.Millisecond),
		Controller:                    config.Controller{SkipNameValidation: ptr.To(true)},
		Cache:                         opts,
	})
	if err != nil {
		t.Fatal(err)
	}
	o, err := operator.New(mgr, operator.Options{
		Gates: gates, Protected: []string{"kube-system", "valence-system", "envoy-gateway-system"}, Namespaces: namespaces, EnvoyGatewayNamespace: "envoy-gateway-system", MinMSS: 1360, MaxRetransRatio: 0.02, STEKRotation: 24 * time.Hour,
		TrustDomain: "cluster.local", ClusterDomain: "cluster.local", GRPCAddr: addr, TLSDir: tlsDir,
		EngineAddr: engine.Addr, EngineTokenFile: tokenFile, Clock: fakeClock,
	})
	if err != nil {
		t.Fatal(err)
	}
	o.Rollout.Client = &interruptedMoves{Client: o.Rollout.Client}
	// Kubernetes 1.37 has no ML-DSA pod keys, and the stand-in signer needs none.
	o.Rollout.PodKeyType = func(context.Context, string) (bool, error) { return !noMLDSAPodKeys.Load(), nil }
	ctx, cancel := context.WithCancel(context.Background())
	p := &op{Operator: o, addr: addr, cancel: cancel, done: make(chan error, 1)}
	go func() { p.done <- mgr.Start(ctx) }()
	t.Cleanup(p.stop)
	return p
}

func (p *op) stop() {
	p.stopOnce.Do(func() {
		p.cancel()
		if err := <-p.done; err != nil {
			panic(err)
		}
	})
}

// connectAgents connects every agent to the operator, retrying until its
// server leads and reports the agent stream as authenticated.
func connectAgents(t *testing.T, p *op) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for _, n := range nodes {
		for !slices.Contains(p.Agents.ConnectedNodes(), n) {
			if time.Now().After(deadline) {
				t.Fatalf("agent %s did not connect: %v", n, agents[n].Err())
			}
			if err := agents[n].Connect(context.Background(), p.addr, filepath.Join(tlsDir, "ca.crt")); err == nil {
				waitUntil(t, time.Second, func() bool { return slices.Contains(p.Agents.ConnectedNodes(), n) || agents[n].Err() != nil })
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	t.Cleanup(func() {
		for _, a := range agents {
			a.Close()
		}
	})
}

func get(t *testing.T, key types.NamespacedName) *v1alpha1.CryptoMigrationPolicy {
	t.Helper()
	var p v1alpha1.CryptoMigrationPolicy
	if err := admin.Get(context.Background(), key, &p); err != nil {
		t.Fatal(err)
	}
	return &p
}

// drive settles the stand-in controllers, feeds one healthy window and wakes
// the operator until done holds.
func drive(t *testing.T, p *op, key types.NamespacedName, namespaces []string, done func(*v1alpha1.CryptoMigrationPolicy) bool, step func(*v1alpha1.CryptoMigrationPolicy)) *v1alpha1.CryptoMigrationPolicy {
	t.Helper()
	ctx := context.Background()
	deadline := time.Now().Add(90 * time.Second)
	for {
		if err := kube.Settle(ctx, namespaces...); err != nil && !isConflict(err) {
			t.Fatal(err)
		}
		pol := get(t, key)
		if done(pol) {
			return pol
		}
		if step != nil {
			step(pol)
		}
		engine.Send(key, uint64(pol.Status.RolloutGeneration), fakeClock.Now(), &agilityv1.CohortCounts{Handshakes: 1000}, canaryWindow())
		p.Rollout.Trigger(ctx, key)
		if time.Now().After(deadline) {
			t.Fatalf("timeout: stage %s step %d breaker %s generation %d\nconditions: %s", pol.Status.CurrentStage, pol.Status.StepIndex,
				pol.Status.Breaker.State, pol.Status.RolloutGeneration, conditions(pol))
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// waitUntil polls cond until it holds or the timeout passes, and reports whether it held.
func waitUntil(t *testing.T, timeout time.Duration, cond func() bool) bool {
	t.Helper()
	for end := time.Now().Add(timeout); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if cond() {
			return true
		}
	}
	return cond()
}

// canaryWindow is the canary cohort of the healthy window that drive sends: 600 callers offer no hybrid group.
var canaryWindow = func() *agilityv1.CohortCounts {
	return &agilityv1.CohortCounts{Handshakes: 1000, Failures: 1, HybridOffered: 400, HybridNegotiated: 400}
}

func isConflict(err error) bool {
	var s interface{ Status() metav1.Status }
	return errors.As(err, &s) && s.Status().Reason == metav1.StatusReasonConflict
}

func conditions(p *v1alpha1.CryptoMigrationPolicy) string {
	s := ""
	for _, c := range p.Status.Conditions {
		if c.Status != metav1.ConditionTrue || c.Type == rollout.CondProgressing {
			s += fmt.Sprintf("\n  %s=%s %s: %s", c.Type, c.Status, c.Reason, c.Message)
		}
	}
	return s
}

// soakWhenProgrammed moves the clock past the soak once the step is programmed.
func soakWhenProgrammed(soak time.Duration) func(*v1alpha1.CryptoMigrationPolicy) {
	return func(p *v1alpha1.CryptoMigrationPolicy) {
		c := meta.FindStatusCondition(p.Status.Conditions, rollout.CondProgressing)
		if p.Status.CurrentStage == rollout.Observe || (c != nil && c.Reason == rollout.ReasonSoaking) {
			fakeClock.Step(soak + time.Second)
		}
		if p.Status.CurrentStage == rollout.TrustSync && meta.IsStatusConditionTrue(p.Status.Conditions, rollout.CondTrustSynced) {
			fakeClock.Step(2*time.Minute + time.Second)
		}
	}
}

func stageIs(stage string, step int32) func(*v1alpha1.CryptoMigrationPolicy) bool {
	return func(p *v1alpha1.CryptoMigrationPolicy) bool {
		return p.Status.CurrentStage == stage && p.Status.StepIndex == step
	}
}

func create(t *testing.T, objs ...client.Object) {
	t.Helper()
	for _, o := range objs {
		if err := admin.Create(context.Background(), o); err != nil {
			t.Fatalf("create %T %s: %v", o, o.GetName(), err)
		}
	}
}

func namespace(t *testing.T, name string) {
	t.Helper()
	create(t, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name}})
}
