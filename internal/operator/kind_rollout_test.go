// SPDX-License-Identifier: Apache-2.0

//go:build kind

package operator_test

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/rest"
	clocktesting "k8s.io/utils/clock/testing"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	gwapiv1 "sigs.k8s.io/gateway-api/apis/v1"

	v1alpha1 "github.com/isochore/valence/api/v1alpha1"
	"github.com/isochore/valence/internal/operator"
	"github.com/isochore/valence/internal/rollout"
	"github.com/isochore/valence/internal/testenv"
	agilityv1 "github.com/isochore/valence/proto/valence/agility/v1"
)

const soak = 10 * time.Second

// smokeOperator is the real operator, run in the test process against kind,
// with a fake engine and a fake clock for the soak times.
type smokeOperator struct {
	*operator.Operator
	clock  *clocktesting.FakeClock
	engine *testenv.Engine
	c      client.Client
}

func gatewayIP(t *testing.T) string {
	t.Helper()
	out, err := exec.Command("docker", "network", "inspect", clusterName, "-f", "{{range .IPAM.Config}}{{.Gateway}} {{end}}").Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range strings.Fields(string(out)) {
		if !strings.Contains(g, ":") {
			return g
		}
	}
	t.Fatalf("no IPv4 gateway in %q", out)
	return ""
}

func startSmokeOperator(t *testing.T, k kube, cfg *rest.Config, c client.Client, scheme *runtime.Scheme, internal *testenv.CA) (*smokeOperator, string) {
	t.Helper()
	dir := t.TempDir()
	if err := internal.WriteServingDir(dir, "valence-operator.valence-system.svc"); err != nil {
		t.Fatal(err)
	}
	engine, err := testenv.StartEngine(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(engine.Stop)
	tokenFile := filepath.Join(dir, "engine-token")
	if err := os.WriteFile(tokenFile, []byte("unused"), 0o600); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	mgr, err := ctrl.NewManager(cfg, ctrl.Options{
		Scheme: scheme, Metrics: metricsserver.Options{BindAddress: "0"},
		Cache: operator.Cache(),
	})
	if err != nil {
		t.Fatal(err)
	}
	clock := clocktesting.NewFakeClock(time.Now())
	op, err := operator.New(mgr, operator.Options{
		Protected:             []string{"kube-system", "valence-system", "envoy-gateway-system", "cert-manager"},
		EnvoyGatewayNamespace: "envoy-gateway-system", MinMSS: 1360, MaxRetransRatio: 0.02, STEKRotation: 24 * time.Hour,
		TrustDomain: "cluster.local", ClusterDomain: "cluster.local",
		GRPCAddr: fmt.Sprintf("0.0.0.0:%d", port), TLSDir: dir, EngineAddr: engine.Addr, EngineTokenFile: tokenFile,
		Clock: clock, InternalCAIssuer: "valence-internal-ca",
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- mgr.Start(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	return &smokeOperator{Operator: op, clock: clock, engine: engine, c: c}, fmt.Sprintf("%s:%d", gatewayIP(t), port)
}

// drive feeds one healthy window per pass and moves the fake clock past each
// soak until done holds. The clock stays while hold holds.
func (o *smokeOperator) drive(t *testing.T, key types.NamespacedName, timeout time.Duration, done, hold func(*v1alpha1.CryptoMigrationPolicy) bool) *v1alpha1.CryptoMigrationPolicy {
	t.Helper()
	var p v1alpha1.CryptoMigrationPolicy
	for end := time.Now().Add(timeout); ; time.Sleep(500 * time.Millisecond) {
		if err := o.c.Get(context.Background(), key, &p); err != nil {
			t.Fatal(err)
		}
		if done(&p) {
			return &p
		}
		if time.Now().After(end) {
			b, _ := json.MarshalIndent(p.Status, "", " ")
			t.Fatalf("timeout; status:\n%s", b)
		}
		o.engine.Send(key, uint64(p.Status.RolloutGeneration), o.clock.Now(), &agilityv1.CohortCounts{Handshakes: 1000}, &agilityv1.CohortCounts{Handshakes: 1000, Failures: 1, HybridOffered: 1000, HybridNegotiated: 1000})
		c := meta.FindStatusCondition(p.Status.Conditions, rollout.CondProgressing)
		if (p.Status.CurrentStage == rollout.Observe || (c != nil && c.Reason == rollout.ReasonSoaking)) && (hold == nil || !hold(&p)) {
			o.clock.Step(soak + time.Second)
		}
		o.Rollout.Trigger(context.Background(), key)
	}
}

func at(stage string, step int32) func(*v1alpha1.CryptoMigrationPolicy) bool {
	return func(p *v1alpha1.CryptoMigrationPolicy) bool {
		c := meta.FindStatusCondition(p.Status.Conditions, rollout.CondDataPlaneProgrammed)
		return p.Status.CurrentStage == stage && p.Status.StepIndex == step && p.Status.Breaker.State == rollout.Closed && c != nil && c.Status == "True"
	}
}

func rolloutSmoke(t *testing.T, k kube, cfg *rest.Config, c client.Client, scheme *runtime.Scheme) {
	internal, err := testenv.NewCA("valence internal CA", false)
	if err != nil {
		t.Fatal(err)
	}
	op, addr := startSmokeOperator(t, k, cfg, c, scheme, internal)
	t.Run("UpstreamShare", func(t *testing.T) { upstreamShare(t, k, op) })
	t.Run("RealAgent", func(t *testing.T) { realAgent(t, k, op, addr, internal) })
}

func nodeIP(t *testing.T, c client.Client) string {
	t.Helper()
	var node corev1.Node
	if err := c.Get(context.Background(), client.ObjectKey{Name: clusterName + "-control-plane"}, &node); err != nil {
		t.Fatal(err)
	}
	for _, a := range node.Status.Addresses {
		if a.Type == corev1.NodeInternalIP && !strings.Contains(a.Address, ":") {
			return a.Address
		}
	}
	t.Fatal("no node address")
	return ""
}

func nodePort(t *testing.T, c client.Client, gateway string, port int32) int32 {
	t.Helper()
	var svcs corev1.ServiceList
	poll(t, 2*time.Minute, "Envoy service of "+gateway, func() (bool, string) {
		err := c.List(context.Background(), &svcs, client.InNamespace("envoy-gateway-system"), client.MatchingLabels{"gateway.envoyproxy.io/owning-gateway-name": gateway})
		return err == nil && len(svcs.Items) == 1, fmt.Sprint(err)
	})
	for _, p := range svcs.Items[0].Spec.Ports {
		if p.Port == port && p.Protocol == corev1.ProtocolTCP {
			return p.NodePort
		}
	}
	t.Fatalf("no port %d", port)
	return 0
}

// canaryShare sends n requests through the route and returns the share that canary pods answered.
func canaryShare(t *testing.T, url string, n int) float64 {
	t.Helper()
	canary := 0
	hc := &http.Client{Timeout: 5 * time.Second}
	for range n {
		resp, err := hc.Get(url)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		var echo struct {
			Pod string `json:"pod"`
		}
		if err := json.Unmarshal(b, &echo); err != nil {
			t.Fatalf("echo response %q: %v", b, err)
		}
		if strings.HasPrefix(echo.Pod, "shop-valence-canary-") {
			canary++
		}
	}
	return float64(canary) / float64(n)
}

// endpointWatch samples the EndpointSlices of the baseline Service and keeps
// the smallest number of ready endpoints and any canary pod among them.
type endpointWatch struct {
	mu        sync.Mutex
	min       int
	canaryHit string
}

func watchEndpoints(t *testing.T, c client.Client, ns, svc string) *endpointWatch {
	t.Helper()
	w := &endpointWatch{min: 1 << 30}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() {
		for ctx.Err() == nil {
			var slices discoveryv1.EndpointSliceList
			if err := c.List(ctx, &slices, client.InNamespace(ns), client.MatchingLabels{discoveryv1.LabelServiceName: svc}); err == nil {
				ready := 0
				for _, s := range slices.Items {
					for _, e := range s.Endpoints {
						if e.Conditions.Ready != nil && *e.Conditions.Ready {
							ready++
							if e.TargetRef != nil && strings.HasPrefix(e.TargetRef.Name, "shop-valence-canary-") {
								w.mu.Lock()
								w.canaryHit = e.TargetRef.Name
								w.mu.Unlock()
							}
						}
					}
				}
				w.mu.Lock()
				w.min = min(w.min, ready)
				w.mu.Unlock()
			}
			time.Sleep(100 * time.Millisecond)
		}
	}()
	return w
}

func upstreamShare(t *testing.T, k kube, op *smokeOperator) {
	ctx := context.Background()
	k.retry("apply", "-f", filepath.Join("testdata", "kind", "rollout.yaml"))
	k.run("rollout", "status", "-n", "smoke-web", "deployment/shop", "--timeout=300s")
	url := fmt.Sprintf("http://%s:%d/", nodeIP(t, op.c), nodePort(t, op.c, "web", 80))
	poll(t, 3*time.Minute, "the route answers", func() (bool, string) {
		resp, err := http.Get(url) //nolint:noctx // test request
		if err != nil {
			return false, err.Error()
		}
		_ = resp.Body.Close()
		return resp.StatusCode == http.StatusOK, resp.Status
	})
	w := watchEndpoints(t, op.c, "smoke-web", "shop")
	key := types.NamespacedName{Namespace: "smoke-web", Name: "shop"}
	p := &v1alpha1.CryptoMigrationPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: key.Namespace, Name: key.Name},
		Spec: v1alpha1.CryptoMigrationPolicySpec{
			WorkloadSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "shop"}},
			TargetProfile:    v1alpha1.TargetCryptoProfileSpec{CertificateStrategy: "ClassicalCertWithHybridKEM"},
			CredentialBindings: v1alpha1.CredentialBindingsSpec{
				DeliveryMode:               "ValenceCsiEphemeral",
				ClassicalFallbackIssuerRef: &v1alpha1.ExternalIssuerReference{Name: "classical-ca"},
			},
			RolloutStrategy: v1alpha1.CanaryRolloutSpec{
				ExecutionMode: "UpstreamBackendWeighted", CanaryStepsPercent: []int32{10, 50, 98},
				StepSoakDuration: metav1.Duration{Duration: soak}, RequirePreFlightChecks: ptr.To(false),
			},
		},
	}
	if err := op.c.Create(ctx, p); err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		n      int32
		weight float64
	}{{1, 0.10}, {2, 0.50}} {
		op.drive(t, key, 5*time.Minute, at(rollout.HybridCanary, step.n), nil)
		poll(t, time.Minute, "canary pods answer", func() (bool, string) {
			s := canaryShare(t, url, 50)
			return s > 0, fmt.Sprint(s)
		})
		share := canaryShare(t, url, 2000)
		t.Logf("route weight %.2f: measured canary share %.3f over 2000 requests", step.weight, share)
		if share < step.weight-0.035 || share > step.weight+0.035 {
			t.Errorf("step %d: canary share %.3f, want %.2f", step.n, share, step.weight)
		}
	}
	op.drive(t, key, 5*time.Minute, func(p *v1alpha1.CryptoMigrationPolicy) bool {
		c := meta.FindStatusCondition(p.Status.Conditions, rollout.CondProgressing)
		return p.Status.CurrentStage == rollout.HybridEnforced && c != nil && c.Reason == rollout.ReasonComplete
	}, nil)
	var svc corev1.Service
	var target appsv1.Deployment
	var route gwapiv1.HTTPRoute
	for _, o := range []client.Object{&svc, &target, &route} {
		if err := op.c.Get(ctx, client.ObjectKey{Namespace: "smoke-web", Name: "shop"}, o); err != nil {
			t.Fatal(err)
		}
	}
	if _, ok := svc.Spec.Selector[rollout.LabelCohort]; ok || target.Spec.Template.Labels[rollout.LabelCohort] != "" || len(route.Spec.Rules[0].BackendRefs) != 1 {
		t.Errorf("not restored at the terminal stage: selector %v, template labels %v, backendRefs %d", svc.Spec.Selector, target.Spec.Template.Labels, len(route.Spec.Rules[0].BackendRefs))
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	t.Logf("baseline Service: at least %d ready endpoints at every sample", w.min)
	if w.min == 0 || w.canaryHit != "" {
		t.Errorf("baseline Service: minimum %d ready endpoints, canary endpoint %q", w.min, w.canaryHit)
	}
}

func loadImage(t *testing.T, image string) {
	t.Helper()
	archive := filepath.Join(t.TempDir(), "image.tar")
	arch, err := exec.Command("docker", "version", "--format", "{{.Server.Arch}}").Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"docker", "save", "--platform", "linux/" + strings.TrimSpace(string(arch)), "-o", archive, image},
		{"kind", "load", "image-archive", "--name", clusterName, archive},
	} {
		if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
			t.Fatalf("%v: %v\n%s", args, err, out)
		}
	}
}

// probeImage builds the NodeLocal stand-in of the probe into an image.
func probeImage(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	build := exec.Command("go", "build", "-o", filepath.Join(dir, "probe"), "./testdata/kind/probe")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build probe: %v\n%s", err, out)
	}
	if err := os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte("FROM scratch\nCOPY probe /probe\nENTRYPOINT [\"/probe\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	image := "valence-smoke-probe:" + clusterName
	if out, err := exec.Command("docker", "build", "-t", image, dir).CombinedOutput(); err != nil {
		t.Fatalf("docker build: %v\n%s", err, out)
	}
	return image
}

func realAgent(t *testing.T, k kube, op *smokeOperator, addr string, internal *testenv.CA) {
	ctx := context.Background()
	image := os.Getenv("AGENT_IMAGE")
	if image == "" {
		t.Fatal("AGENT_IMAGE is not set; make kind-smoke builds it with make agent-image")
	}
	loadImage(t, image)
	key, _ := internal.KeyPEM()
	agentCrt, agentKey := func() ([]byte, []byte) {
		d := t.TempDir()
		if err := internal.WriteServingDir(d, "valence-credential-agent.valence-system.svc"); err != nil {
			t.Fatal(err)
		}
		c, _ := os.ReadFile(filepath.Join(d, "tls.crt"))
		k, _ := os.ReadFile(filepath.Join(d, "tls.key"))
		return c, k
	}()
	b, err := os.ReadFile(filepath.Join("..", "..", "crates", "credential-agent", "test", "agent.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	k.retry("apply", "-f", writeTemp(t, []byte(strings.NewReplacer("image: IMAGE", "image: "+image, "OPERATOR", addr).Replace(string(b)))))
	for _, args := range [][]string{
		{"-n", "valence-system", "delete", "configmap/valence-internal-ca", "secret/valence-credential-agent-tls", "secret/valence-internal-ca", "--ignore-not-found"},
		{"-n", "valence-system", "create", "configmap", "valence-internal-ca", "--from-file=ca.crt=" + writeTemp(t, internal.PEM)},
		{"-n", "valence-system", "create", "secret", "tls", "valence-credential-agent-tls", "--cert=" + writeTemp(t, agentCrt), "--key=" + writeTemp(t, agentKey)},
		{"-n", "valence-system", "create", "secret", "tls", "valence-internal-ca", "--cert=" + writeTemp(t, internal.PEM), "--key=" + writeTemp(t, key)},
		{"apply", "-f", filepath.Join("..", "..", "config", "samples", "csidriver.yaml")},
	} {
		k.run(args...)
	}
	k.retry("apply", "-f", filepath.Join("testdata", "kind", "agent.yaml"))
	k.run("-n", "valence-system", "rollout", "status", "daemonset/valence-credential-agent", "--timeout=180s")

	pkey := types.NamespacedName{Namespace: "smoke-agent", Name: "gw"}
	p := &v1alpha1.CryptoMigrationPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: pkey.Namespace, Name: pkey.Name},
		Spec: v1alpha1.CryptoMigrationPolicySpec{
			TargetRefs: []gwapiv1.LocalPolicyTargetReferenceWithSectionName{{
				LocalPolicyTargetReference: gwapiv1.LocalPolicyTargetReference{Group: gwapiv1.GroupName, Kind: "Gateway", Name: "sds"},
				SectionName:                ptr.To(gwapiv1.SectionName("https")),
			}},
			TargetProfile: v1alpha1.TargetCryptoProfileSpec{CertificateStrategy: "ClassicalCertWithHybridKEM", PreferredTlsGroups: []string{"X25519MLKEM768", "MLKEM1024"}},
			CredentialBindings: v1alpha1.CredentialBindingsSpec{
				DeliveryMode:               "EnvoySds",
				ClassicalFallbackIssuerRef: &v1alpha1.ExternalIssuerReference{Name: "classical-ca"},
			},
			RolloutStrategy: v1alpha1.CanaryRolloutSpec{
				ExecutionMode: "DownstreamListenerWeighted", StepSoakDuration: metav1.Duration{Duration: soak},
				RequirePreFlightChecks: ptr.To(false),
			},
		},
	}
	if err := op.c.Create(ctx, p); err != nil {
		t.Fatal(err)
	}
	// The listener accepts the PROXY protocol, so the probe could not tell the cohorts apart: PreFlight
	// stops the policy although requirePreFlightChecks is false.
	refused := op.drive(t, pkey, 3*time.Minute, func(p *v1alpha1.CryptoMigrationPolicy) bool {
		c := meta.FindStatusCondition(p.Status.Conditions, "PreFlightClientAddress")
		return p.Status.CurrentStage == rollout.PreFlight && c != nil && c.Reason == rollout.ReasonProxyProtocol
	}, nil)
	t.Logf("PreFlight: %s", meta.FindStatusCondition(refused.Status.Conditions, "PreFlightClientAddress").Message)
	proxyProtocol := func(value string) {
		k.run("patch", "clienttrafficpolicy", "sds", "-n", "smoke-agent", "--type=merge", "-p", `{"spec":{"proxyProtocol":`+value+`}}`)
	}
	proxyProtocol("null")
	pol := op.drive(t, pkey, 6*time.Minute, at(rollout.HybridCanary, 1), func(p *v1alpha1.CryptoMigrationPolicy) bool {
		return p.Status.CurrentStage == rollout.HybridCanary
	})
	t.Logf("HybridCanary/1 at generation %d with the real agent", pol.Status.RolloutGeneration)

	// Envoy serves the certificates that the broker issued through cert-manager. The canary stays at
	// step 1 from here, and the PROXY header gives the test client the source addresses of both cohorts.
	proxyProtocol("{}")
	target := fmt.Sprintf("%s:%d", nodeIP(t, op.c), nodePort(t, op.c, "sds", 443))
	checkCerts := func(what string) {
		t.Helper()
		polSeed, _ := strconv.ParseUint(pol.Status.CohortHash.Seed, 16, 64)
		var canaryIP, baselineIP netip.Addr
		for _, a := range randomAddrs(200, false) {
			if canaryAt(a.String(), polSeed, uint64(pol.Status.CohortHash.WeightBps)) {
				canaryIP = a
			} else {
				baselineIP = a
			}
		}
		poll(t, 2*time.Minute, what+": a TLS handshake on the Envoy of the agent", func() (bool, string) {
			_, _, err := hello(target, baselineIP, "pay.agent.example", nil)
			return err == nil, fmt.Sprint(err)
		})
		for name, ip := range map[string]netip.Addr{"canary": canaryIP, "baseline": baselineIP} {
			leaf, group, err := helloCert(target, ip, "pay.agent.example", []tls.CurveID{tls.MLKEM1024})
			switch {
			case name == "canary" && (err != nil || group != tls.MLKEM1024):
				t.Errorf("%s: canary handshake with MLKEM1024: %v", what, err)
			case name == "baseline" && err == nil:
				t.Errorf("%s: the baseline chain accepted MLKEM1024", what)
			}
			if err != nil {
				leaf, _, err = helloCert(target, ip, "pay.agent.example", nil)
			}
			if err != nil || leaf.Issuer.CommonName != "smoke-agent CA" || len(leaf.URIs) != 1 || !slices.Equal(leaf.DNSNames, []string{"pay.agent.example"}) {
				t.Errorf("%s: %s certificate %v: %v", what, name, leaf, err)
			} else {
				t.Logf("%s: %s chain serves %s issued by %s", what, name, leaf.URIs[0], leaf.Issuer.CommonName)
			}
		}
	}
	checkCerts("before the pod change")

	// A pod change sends new bindings and no new generation.
	k.run("delete", "pod", "-n", "envoy-gateway-system", "-l", "gateway.envoyproxy.io/owning-gateway-name=sds", "--wait=true")
	k.run("rollout", "status", "-n", "envoy-gateway-system", "deployment", "-l", "gateway.envoyproxy.io/owning-gateway-name=sds", "--timeout=180s")
	checkCerts("after the pod change")
	var now v1alpha1.CryptoMigrationPolicy
	if err := op.c.Get(ctx, pkey, &now); err != nil {
		t.Fatal(err)
	}
	if now.Status.RolloutGeneration != pol.Status.RolloutGeneration {
		t.Fatalf("the pod change moved the generation from %d to %d", pol.Status.RolloutGeneration, now.Status.RolloutGeneration)
	}

	// A scripted fuse trip on the node: the probe stand-in sends post-ServerHello aborts.
	probe := probeImage(t)
	loadImage(t, probe)
	gen := strconv.FormatInt(now.Status.RolloutGeneration, 10)
	pod := fmt.Sprintf(`{"apiVersion":"v1","kind":"Pod","metadata":{"name":"probe-trip","namespace":"valence-system"},
"spec":{"serviceAccountName":"valence-probe","nodeName":%q,"restartPolicy":"Never","containers":[{"name":"probe","image":%q,
"imagePullPolicy":"Never","args":["--policy-namespace=smoke-agent","--policy=gw","--generation=%s"],
"volumeMounts":[{"name":"run","mountPath":"/var/run/valence"},{"name":"ca","mountPath":"/etc/valence/ca"},{"name":"token","mountPath":"/var/run/secrets/valence/agent"}]}],
"volumes":[{"name":"run","hostPath":{"path":"/var/run/valence"}},{"name":"ca","configMap":{"name":"valence-internal-ca"}},
{"name":"token","projected":{"sources":[{"serviceAccountToken":{"audience":"valence-credential-agent","expirationSeconds":3600,"path":"token"}}]}}]}}`,
		clusterName+"-control-plane", probe, gen)
	k.run("delete", "pod", "-n", "valence-system", "probe-trip", "--ignore-not-found")
	k.run("apply", "-f", writeTemp(t, []byte(pod)))
	k.run("wait", "-n", "valence-system", "pod/probe-trip", "--for=jsonpath={.status.phase}=Succeeded", "--timeout=120s")
	held := op.drive(t, pkey, 2*time.Minute, func(p *v1alpha1.CryptoMigrationPolicy) bool {
		return p.Status.Breaker.State == rollout.HoldForReview
	}, func(*v1alpha1.CryptoMigrationPolicy) bool { return true })
	if held.Status.Breaker.Reason != "LocalFuse" || strconv.FormatInt(held.Status.Breaker.TrippedGeneration, 10) != gen || held.Status.CohortHash.WeightBps != 0 {
		t.Fatalf("breaker after the fuse trip: %+v weight %d", held.Status.Breaker, held.Status.CohortHash.WeightBps)
	}
	t.Logf("the agent fuse tripped generation %s; the policy holds at generation %d", gen, held.Status.RolloutGeneration)

	// Only the exact acknowledgement resumes.
	patch := fmt.Sprintf(`{"metadata":{"annotations":{%q:%q}}}`, rollout.AnnotationAcknowledgeTrip, gen)
	if err := op.c.Patch(ctx, held, client.RawPatch(types.MergePatchType, []byte(patch))); err != nil {
		t.Fatal(err)
	}
	resumed := op.drive(t, pkey, 2*time.Minute, at(rollout.HybridCanary, 1), func(*v1alpha1.CryptoMigrationPolicy) bool { return true })
	t.Logf("resumed at generation %d", resumed.Status.RolloutGeneration)
	checkCerts("after the resume")
}
