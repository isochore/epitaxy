// SPDX-License-Identifier: Apache-2.0

package agentsync_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	goruntime "runtime"

	"github.com/go-logr/logr"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/certwatcher"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	gwapiv1 "sigs.k8s.io/gateway-api/apis/v1"

	v1alpha1 "github.com/isochore/epitaxy/api/v1alpha1"
	"github.com/isochore/epitaxy/internal/agentsync"
	"github.com/isochore/epitaxy/internal/channel"
	"github.com/isochore/epitaxy/internal/operator"
	"github.com/isochore/epitaxy/internal/testenv"
	agilityv1 "github.com/isochore/epitaxy/proto/epitaxy/agility/v1"
)

const ns = "broker"

var (
	env     *testenv.Env
	admin   client.Client
	server  *agentsync.Server
	tlsDir  string
	kube    *testenv.Controllers
	agentOf = map[string]*corev1.Pod{}
)

func TestMain(m *testing.M) { os.Exit(run(m)) }

func run(m *testing.M) int {
	ctrl.SetLogger(logr.Discard())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var err error
	if env, err = testenv.Start(ctx, func(e *envtest.Environment) {
		e.ControlPlane.GetAPIServer().Configure().Append("enable-admission-plugins", "NodeRestriction").Set("authorization-mode", "Node,RBAC")
	}); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer func() { _ = env.Stop() }()
	if err := setup(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "setup:", err)
		return 1
	}
	// The stand-in cert-manager signs CertificateRequests while the tests run.
	go func() {
		for ctx.Err() == nil {
			_ = kube.Settle(ctx, ns, "epitaxy-system")
			time.Sleep(50 * time.Millisecond)
		}
	}()
	return m.Run()
}

func setup(ctx context.Context) error {
	scheme := runtime.NewScheme()
	if err := operator.AddToScheme(scheme); err != nil {
		return err
	}
	var err error
	if admin, err = client.New(env.Admin, client.Options{Scheme: scheme}); err != nil {
		return err
	}
	internal, err := testenv.NewCA("internal", false)
	if err != nil {
		return err
	}
	classical, err := testenv.NewCA("classical", false)
	if err != nil {
		return err
	}
	pqc, err := testenv.NewCA("pqc", true)
	if err != nil {
		return err
	}
	kube = &testenv.Controllers{C: admin, Nodes: []string{"node-a"}, Issuers: map[string]*testenv.CA{"classical-ca": classical, "pqc-ca": pqc, "epitaxy-internal-ca": internal}}
	if tlsDir, err = os.MkdirTemp("", "epitaxy-agentsync"); err != nil {
		return err
	}
	if err := internal.WriteServingDir(tlsDir); err != nil {
		return err
	}
	for _, o := range []client.Object{
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "envoy-gateway-system"}},
		&corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Namespace: "epitaxy-system", Name: "epitaxy-credential-agent"}},
		&corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Namespace: "epitaxy-system", Name: "intruder"}},
		&corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "web"}},
		&corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "web"}, Spec: corev1.ServiceSpec{Selector: map[string]string{"app": "web"}, Ports: []corev1.ServicePort{{Port: 443}}}},
	} {
		if err := admin.Create(ctx, o); err != nil {
			return err
		}
	}
	for _, n := range []string{"node-a", "node-b"} {
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: "epitaxy-system", Name: "agent-" + n},
			Spec:       corev1.PodSpec{NodeName: n, ServiceAccountName: "epitaxy-credential-agent", Containers: []corev1.Container{{Name: "a", Image: "a"}}},
		}
		if err := admin.Create(ctx, pod); err != nil {
			return err
		}
		agentOf[n] = pod
		web := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "web-" + n, Labels: map[string]string{"app": "web"}},
			Spec:       corev1.PodSpec{NodeName: n, ServiceAccountName: "web", Containers: []corev1.Container{{Name: "w", Image: "w"}}},
		}
		if err := admin.Create(ctx, web); err != nil {
			return err
		}
	}
	intruder := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "epitaxy-system", Name: "intruder"},
		Spec:       corev1.PodSpec{NodeName: "node-a", ServiceAccountName: "intruder", Containers: []corev1.Container{{Name: "a", Image: "a"}}},
	}
	if err := admin.Create(ctx, intruder); err != nil {
		return err
	}
	agentOf["intruder"] = intruder

	addr, err := testenv.FreeAddr()
	if err != nil {
		return err
	}
	mgr, err := ctrl.NewManager(env.Operator, ctrl.Options{Scheme: scheme, Metrics: metricsserver.Options{BindAddress: "0"}})
	if err != nil {
		return err
	}
	w, err := certwatcher.New(filepath.Join(tlsDir, "tls.crt"), filepath.Join(tlsDir, "tls.key"))
	if err != nil {
		return err
	}
	if err := mgr.Add(w); err != nil {
		return err
	}
	if err := agentsync.IndexPodsByUID(ctx, mgr.GetFieldIndexer()); err != nil {
		return err
	}
	watcher, err := client.NewWithWatch(env.Operator, client.Options{Scheme: scheme})
	if err != nil {
		return err
	}
	server = &agentsync.Server{
		Addr: addr, CertWatcher: w, Log: logr.Discard(),
		Auth: channel.Authenticator{Client: mgr.GetClient(), Audience: agentsync.Audience},
		Broker: &agentsync.Broker{
			Client: mgr.GetClient(), Watcher: watcher, TrustDomain: "cluster.local", ClusterDomain: "cluster.local",
			Protected: []string{"epitaxy-system", "envoy-gateway-system"}, EnvoyGatewayNamespace: "envoy-gateway-system", InternalCA: &v1alpha1.ExternalIssuerReference{Name: "epitaxy-internal-ca", Kind: "Issuer"},
		},
	}
	if err := mgr.Add(server); err != nil {
		return err
	}
	go func() { _ = mgr.Start(ctx) }()
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if conn, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}); err == nil { //nolint:gosec // readiness probe only
			_ = conn.Close()
			return nil
		}
	}
	return fmt.Errorf("AgentSync did not start")
}

func token(t *testing.T, sa string, pod *corev1.Pod, audience string) string {
	t.Helper()
	tok, err := testenv.Token(context.Background(), admin, "epitaxy-system", sa, audience, pod)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func agent(t *testing.T, node string) *testenv.Agent {
	t.Helper()
	a := &testenv.Agent{Node: node, Token: func() (string, error) {
		return testenv.Token(context.Background(), admin, "epitaxy-system", "epitaxy-credential-agent", agentsync.Audience, agentOf[node])
	}}
	connect(t, a)
	return a
}

// connect opens a new stream of a and waits until the server registered it.
func connect(t *testing.T, a *testenv.Agent) {
	t.Helper()
	node := a.Node
	if err := a.Connect(context.Background(), server.Addr, filepath.Join(tlsDir, "ca.crt")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Close)
	for end := time.Now().Add(10 * time.Second); !slices.Contains(server.ConnectedNodes(), node); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) || a.Err() != nil {
			t.Fatalf("agent %s did not connect: %v", node, a.Err())
		}
	}
}

// rawStream opens a stream with the given bearer token and sends first.
func rawStream(t *testing.T, bearer string, first *agilityv1.AgentMessage) codes.Code {
	t.Helper()
	conf, err := channel.ClientTLS(filepath.Join(tlsDir, "ca.crt"), "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	conn, err := grpc.NewClient(server.Addr, grpc.WithTransportCredentials(credentials.NewTLS(conf)))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	ctx := context.Background()
	if bearer != "" {
		ctx = metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+bearer)
	}
	s, err := agilityv1.NewAgentSyncClient(conn).Sync(ctx)
	if err != nil {
		return status.Code(err)
	}
	_ = s.Send(first) // a rejected stream reports its status on Recv
	_, err = s.Recv()
	return status.Code(err)
}

func hello(node, tok string) *agilityv1.AgentMessage {
	return &agilityv1.AgentMessage{Msg: &agilityv1.AgentMessage_Hello{Hello: &agilityv1.AgentHello{NodeName: node, Token: tok}}}
}

func TestStreamAuthentication(t *testing.T) {
	good := token(t, "epitaxy-credential-agent", agentOf["node-a"], agentsync.Audience)
	tests := []struct {
		name   string
		bearer string
		first  *agilityv1.AgentMessage
		want   codes.Code
	}{
		{"no bearer token", "", hello("node-a", good), codes.Unauthenticated},
		{"engine audience", token(t, "epitaxy-credential-agent", agentOf["node-a"], "epitaxy-cbom-engine"), hello("node-a", good), codes.Unauthenticated},
		{"token not bound to a pod", token(t, "epitaxy-credential-agent", nil, agentsync.Audience), hello("node-a", good), codes.Unauthenticated},
		{"other service account", token(t, "intruder", agentOf["intruder"], agentsync.Audience), hello("node-a", good), codes.PermissionDenied},
		{"first message is not AgentHello", good, &agilityv1.AgentMessage{Msg: &agilityv1.AgentMessage_StageAck{StageAck: &agilityv1.StageAck{}}}, codes.FailedPrecondition},
		{"node of another pod", good, hello("node-b", good), codes.PermissionDenied},
		{"hello token of another agent", good, hello("node-b", token(t, "epitaxy-credential-agent", agentOf["node-b"], agentsync.Audience)), codes.PermissionDenied},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := rawStream(t, tt.bearer, tt.first); got != tt.want {
				t.Fatalf("code %s, want %s", got, tt.want)
			}
		})
	}
}

// The channel accepts only TLS 1.3 with X25519MLKEM768.
func TestChannelSecurity(t *testing.T) {
	pool := x509.NewCertPool()
	b, _ := os.ReadFile(filepath.Join(tlsDir, "ca.crt"))
	pool.AppendCertsFromPEM(b)
	for name, c := range map[string]*tls.Config{
		"classical group":    {RootCAs: pool, CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}},
		"TLS 1.2":            {RootCAs: pool, MaxVersion: tls.VersionTLS12},
		"other hybrid group": {RootCAs: pool, CurvePreferences: []tls.CurveID{tls.SecP256r1MLKEM768}},
	} {
		if conn, err := tls.Dial("tcp", server.Addr, c); err == nil {
			_ = conn.Close()
			t.Errorf("%s: handshake succeeded", name)
		}
	}
	conn, err := tls.Dial("tcp", server.Addr, &tls.Config{RootCAs: pool, ServerName: "127.0.0.1", CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if st := conn.ConnectionState(); st.Version != tls.VersionTLS13 || st.CurveID != tls.X25519MLKEM768 {
		t.Fatalf("negotiated %x %s", st.Version, st.CurveID)
	}
}

func TestDirectivesAndFences(t *testing.T) {
	key := types.NamespacedName{Namespace: ns, Name: "fences"}
	a, b := agent(t, "node-a"), agent(t, "node-b")
	d := &agilityv1.StageDirective{Stage: agilityv1.MigrationStage_MIGRATION_STAGE_HYBRID_CANARY, CohortHash: &agilityv1.DownstreamCohortHashConfig{Seed: 7, CanaryWeightBps: 500}}
	server.Publish(key, 3, map[string]*agilityv1.StageDirective{"node-a": d, "node-b": d})
	waitAcked(t, key)
	got := a.Directive(key)
	if got.GetGeneration() != 3 || got.GetPolicyName() != key.Name || string(got.GetPayloadDigest()) != string(agentsync.Digest(got)) {
		t.Fatalf("directive %v", got)
	}
	// A directive of an older generation does not replace the plan.
	server.Publish(key, 2, map[string]*agilityv1.StageDirective{"node-a": d})
	if pending, _ := server.Progress(key); len(pending) != 0 || a.Directive(key).GetGeneration() != 3 {
		t.Fatalf("stale publish took effect: pending %v", pending)
	}
	// After a restart an agent reports its fence. The same digest counts as an
	// acknowledgement; another digest at the same generation is a conflict.
	a.Close()
	b.SetFence(key, testenv.Fence{Generation: 3, Digest: []byte("other content")})
	b.Close()
	waitUntil(t, func() bool { return len(server.ConnectedNodes()) == 0 })
	connect(t, a)
	connect(t, b)
	waitUntil(t, func() bool { _, c := server.Progress(key); return c })
	if pending, _ := server.Progress(key); slices.Contains(pending, "node-a") {
		t.Fatalf("the restored fence of node-a is not an acknowledgement: pending %v", pending)
	}

	// A fuse report of a policy that the node does not serve is ignored; a served one is kept.
	if err := a.SendFuse(types.NamespacedName{Namespace: ns, Name: "unknown"}, 3); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Trip(key); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, func() bool { return server.FuseTrip(key) != nil })
	if f := server.FuseTrip(key); f.GetGeneration() != 3 || server.FuseTrip(types.NamespacedName{Namespace: ns, Name: "unknown"}) != nil {
		t.Fatalf("fuse reports %v", f)
	}
}

// A policy that is deleted and created again has the same name and new generations. The fences and
// trips of the old one say nothing about it.
func TestReportsOfAnEarlierPolicyObject(t *testing.T) {
	key := types.NamespacedName{Namespace: ns, Name: "again"}
	a := agent(t, "node-a")
	publish := func(uid string, generation uint64) {
		t.Helper()
		server.Publish(key, generation, map[string]*agilityv1.StageDirective{"node-a": {PolicyUid: uid, CohortHash: &agilityv1.DownstreamCohortHashConfig{Seed: 1}}})
	}
	publish("uid-1", 5)
	waitAcked(t, key)
	if _, err := a.Trip(key); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, func() bool { return server.FuseTrip(key) != nil })
	server.Forget(key)

	// The agent was away while the policy was replaced: its hello still reports the old trip.
	a.Close()
	waitUntil(t, func() bool { return !slices.Contains(server.ConnectedNodes(), "node-a") })
	publish("uid-2", 6)
	connect(t, a)
	waitAcked(t, key)
	waitUntil(t, func() bool { return a.Directive(key).GetPolicyUid() == "uid-2" })
	if f := server.FuseTrip(key); f != nil {
		t.Fatalf("the trip of the deleted policy counts for the new one: %v", f)
	}
	if a.Tripped(key) != 0 {
		t.Fatal("the new policy is behind the trip of the old one")
	}
}

// The last pod can leave a node before the acknowledgement arrives, and another pod can follow.
func TestNodeThatLeavesAndReturnsGetsTheDirectiveAgain(t *testing.T) {
	key := types.NamespacedName{Namespace: ns, Name: "returns"}
	a := agent(t, "node-a")
	received := func() (n int) {
		for _, m := range a.Order() {
			if m == "directive "+key.String() {
				n++
			}
		}
		return n
	}
	d := map[string]*agilityv1.StageDirective{"node-a": {CohortHash: &agilityv1.DownstreamCohortHashConfig{Seed: 1}}}
	server.Publish(key, 2, d)
	waitUntil(t, func() bool { return received() == 1 })
	server.Publish(key, 2, nil)
	server.Publish(key, 2, d)
	waitUntil(t, func() bool { return received() == 2 })
	waitAcked(t, key)
}

func waitAcked(t *testing.T, key types.NamespacedName) {
	t.Helper()
	waitUntil(t, func() bool { p, _ := server.Progress(key); return len(p) == 0 })
}

func waitUntil(t *testing.T, cond func() bool) {
	t.Helper()
	_, file, line, _ := goruntime.Caller(1)
	for end := time.Now().Add(10 * time.Second); !cond(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("condition of %s:%d not met", filepath.Base(file), line)
		}
	}
}

func brokerPolicy(t *testing.T, name, mode string, mutate func(*v1alpha1.CryptoMigrationPolicy), selector ...*metav1.LabelSelector) *v1alpha1.CryptoMigrationPolicy {
	t.Helper()
	p := &v1alpha1.CryptoMigrationPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name},
		Spec: v1alpha1.CryptoMigrationPolicySpec{
			WorkloadSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}},
			TargetProfile:    v1alpha1.TargetCryptoProfileSpec{CertificateStrategy: "PureMLDSA", TargetSignatureAlgorithm: "ML-DSA-65"},
			CredentialBindings: v1alpha1.CredentialBindingsSpec{
				DeliveryMode:               mode,
				PqcIssuerRef:               &v1alpha1.ExternalIssuerReference{Name: "pqc-ca"},
				ClassicalFallbackIssuerRef: &v1alpha1.ExternalIssuerReference{Name: "classical-ca"},
			},
			RolloutStrategy: v1alpha1.CanaryRolloutSpec{ExecutionMode: "ReplicaCanary"},
		},
	}
	if mutate != nil {
		mutate(p)
	}
	if err := admin.Create(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	p.Status.TargetPodSelector = p.Spec.WorkloadSelector
	if len(selector) > 0 {
		p.Status.TargetPodSelector = selector[0]
	}
	if err := admin.Status().Update(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Delete(context.Background(), p) })
	// The broker reads policies from the manager cache.
	waitUntil(t, func() bool {
		var c v1alpha1.CryptoMigrationPolicy
		return server.Broker.Client.Get(context.Background(), client.ObjectKeyFromObject(p), &c) == nil && c.Status.TargetPodSelector != nil
	})
	return p
}

func csr(t *testing.T, key crypto.Signer, uri string, dns ...string) string {
	t.Helper()
	u, _ := url.Parse(uri)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{URIs: []*url.URL{u}, DNSNames: dns}, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

func podUID(t *testing.T, name string) string {
	t.Helper()
	var p corev1.Pod
	if err := admin.Get(context.Background(), client.ObjectKey{Namespace: ns, Name: name}, &p); err != nil {
		t.Fatal(err)
	}
	return string(p.UID)
}

// While the state changes, each new stream still starts with the bindings of the policy, and
// the agent ends with the newest bindings: a state that is older never overtakes a newer one.
func TestHelloOrderUnderStateChanges(t *testing.T) {
	key := types.NamespacedName{Namespace: ns, Name: "busy"}
	a := agent(t, "node-b")
	defer server.Forget(key)
	stop, done := make(chan struct{}), make(chan string)
	go func() {
		last := ""
		for gen := uint64(1); ; gen++ {
			select {
			case <-stop:
				done <- last
				return
			default:
			}
			last = fmt.Sprint("pod-", gen)
			server.SetBindings(key, map[string][]*agilityv1.PodBinding{"node-b": {{PodUid: last}}})
			server.Publish(key, gen, map[string]*agilityv1.StageDirective{"node-b": {}})
			time.Sleep(50 * time.Microsecond)
		}
	}()
	for range 40 {
		connect(t, a)
		var order []string
		for end := time.Now().Add(10 * time.Second); len(order) == 0 && time.Now().Before(end); time.Sleep(time.Millisecond) {
			order = slices.DeleteFunc(a.Order(), func(m string) bool { return !strings.HasSuffix(m, "/busy") })
		}
		if len(order) == 0 || order[0] != "bindings "+key.String() {
			t.Errorf("the first messages of a stream are %v, want the bindings first", order[:min(len(order), 3)])
		}
	}
	close(stop)
	last := <-done
	var got string
	for end := time.Now().Add(10 * time.Second); got != last && time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if pods := a.Bindings(key).GetPods(); len(pods) == 1 {
			got = pods[0].GetPodUid()
		}
	}
	if got != last {
		t.Errorf("the agent holds the bindings %s, the server holds %s", got, last)
	}
}

func TestBroker(t *testing.T) {
	brokerPolicy(t, "web", "EpitaxyCsiEphemeral", nil)
	a := agent(t, "node-a")
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ml, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	uri := "spiffe://cluster.local/ns/" + ns + "/sa/web"
	names := []string{"web." + ns + ".svc", "web." + ns + ".svc.cluster.local"}
	issue := func(id, uid string, slot agilityv1.CredentialSlot, pem string) *agilityv1.IssueResponse {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		r, err := a.Issue(ctx, &agilityv1.IssueRequest{RequestId: id, PodUid: uid, PolicyNamespace: ns, PolicyName: "web", Slot: slot, CsrPem: pem})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}

	t.Run("classical slot", func(t *testing.T) {
		uid := podUID(t, "web-node-a")
		r := issue("c1", uid, agilityv1.CredentialSlot_CREDENTIAL_SLOT_CLASSICAL, csr(t, ec, uri, names...))
		if r.GetError() != "" || !strings.Contains(r.GetCertificateChainPem(), "BEGIN CERTIFICATE") || r.GetTrustBundlePem() == "" || r.GetNotAfter() == nil {
			t.Fatalf("response %v", r)
		}
		list := &unstructured.UnstructuredList{}
		list.SetGroupVersionKind(agentsync.CertificateRequestGVK.GroupVersion().WithKind("CertificateRequestList"))
		if err := admin.List(context.Background(), list, client.InNamespace(ns)); err != nil {
			t.Fatal(err)
		}
		var cr *unstructured.Unstructured
		for i := range list.Items {
			if list.Items[i].GetAnnotations()["epitaxy.isochore.github.io/pod-uid"] == uid && list.Items[i].GetAnnotations()["epitaxy.isochore.github.io/slot"] == "classical" {
				cr = &list.Items[i]
			}
		}
		if cr == nil {
			t.Fatal("no CertificateRequest with the Epitaxy annotations")
		}
		dur, _, _ := unstructured.NestedString(cr.Object, "spec", "duration")
		issuer, _, _ := unstructured.NestedStringMap(cr.Object, "spec", "issuerRef")
		owner := cr.GetOwnerReferences()
		if dur != "24h" || issuer["name"] != "classical-ca" || issuer["kind"] != "Issuer" || cr.GetAnnotations()["epitaxy.isochore.github.io/policy"] != ns+"/web" ||
			len(owner) != 1 || owner[0].Kind != "Pod" || string(owner[0].UID) != uid {
			t.Fatalf("CertificateRequest %v", cr.Object)
		}
	})
	t.Run("PQC slot", func(t *testing.T) {
		r := issue("p1", podUID(t, "web-node-a"), agilityv1.CredentialSlot_CREDENTIAL_SLOT_PQC, csr(t, ml, uri, names...))
		block, _ := pem.Decode([]byte(r.GetCertificateChainPem()))
		if r.GetError() != "" || block == nil {
			t.Fatalf("response %v", r)
		}
		leaf, err := x509.ParseCertificate(block.Bytes)
		if err != nil || leaf.PublicKeyAlgorithm != x509.MLDSA {
			t.Fatalf("leaf %v %v", leaf, err)
		}
	})
	for _, tt := range []struct {
		name, pod string
		slot      agilityv1.CredentialSlot
		csr       string
		want      string
	}{
		{"pod on another node", "web-node-b", agilityv1.CredentialSlot_CREDENTIAL_SLOT_CLASSICAL, csr(t, ec, uri, names...), "is not on node node-a"},
		{"missing Service name", "web-node-a", agilityv1.CredentialSlot_CREDENTIAL_SLOT_CLASSICAL, csr(t, ec, uri, names[0]), "DNS names"},
		{"other service account", "web-node-a", agilityv1.CredentialSlot_CREDENTIAL_SLOT_CLASSICAL, csr(t, ec, "spiffe://cluster.local/ns/"+ns+"/sa/admin", names...), "URI names"},
		{"ECDSA key in the PQC slot", "web-node-a", agilityv1.CredentialSlot_CREDENTIAL_SLOT_PQC, csr(t, ec, uri, names...), "ML-DSA-65"},
		{"unspecified slot", "web-node-a", agilityv1.CredentialSlot_CREDENTIAL_SLOT_UNSPECIFIED, csr(t, ec, uri, names...), "slot"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := issue(tt.name, podUID(t, tt.pod), tt.slot, tt.csr)
			if !strings.Contains(r.GetError(), tt.want) || r.GetCertificateChainPem() != "" {
				t.Fatalf("error %q, want %q", r.GetError(), tt.want)
			}
		})
	}
	t.Run("unknown pod", func(t *testing.T) {
		if r := issue("u1", "00000000-0000-0000-0000-000000000000", agilityv1.CredentialSlot_CREDENTIAL_SLOT_CLASSICAL, csr(t, ec, uri, names...)); !strings.Contains(r.GetError(), "does not exist") {
			t.Fatalf("error %q", r.GetError())
		}
	})
	t.Run("two policies select the pod", func(t *testing.T) {
		brokerPolicy(t, "web-2", "EpitaxyCsiEphemeral", nil)
		if r := issue("d1", podUID(t, "web-node-a"), agilityv1.CredentialSlot_CREDENTIAL_SLOT_CLASSICAL, csr(t, ec, uri, names...)); !strings.Contains(r.GetError(), "2 policies") {
			t.Fatalf("error %q", r.GetError())
		}
	})
}

// Envoy pods run in the protected Envoy Gateway namespace, where an Issuer of
// the policy cannot sign. Their CertificateRequests go to the policy namespace
// without an owner reference, the telemetry client certificate of the internal
// CA goes to epitaxy-system, and the operator collects both when the pod is gone.
func TestBrokerEnvoyPods(t *testing.T) {
	ctx := context.Background()
	gw := &gwapiv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "edge"}, Spec: gwapiv1.GatewaySpec{
		GatewayClassName: "eg",
		Listeners:        []gwapiv1.Listener{{Name: "https", Port: 443, Protocol: gwapiv1.HTTPSProtocolType, Hostname: ptr.To(gwapiv1.Hostname("pay.broker.example"))}},
	}}
	labels := map[string]string{"gateway.envoyproxy.io/owning-gateway-name": "edge", "gateway.envoyproxy.io/owning-gateway-namespace": ns}
	envoy := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "envoy-gateway-system", Name: "envoy-edge", Labels: labels},
		Spec:       corev1.PodSpec{NodeName: "node-a", Containers: []corev1.Container{{Name: "envoy", Image: "envoy"}}},
	}
	for _, o := range []client.Object{gw, envoy} {
		if err := admin.Create(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	downstream := func(p *v1alpha1.CryptoMigrationPolicy) {
		p.Spec.WorkloadSelector = nil
		p.Spec.TargetRefs = []gwapiv1.LocalPolicyTargetReferenceWithSectionName{{
			LocalPolicyTargetReference: gwapiv1.LocalPolicyTargetReference{Group: gwapiv1.GroupName, Kind: "Gateway", Name: "edge"},
			SectionName:                ptr.To(gwapiv1.SectionName("https")),
		}}
		p.Spec.RolloutStrategy.ExecutionMode = "DownstreamListenerWeighted"
	}
	sds := brokerPolicy(t, "gw", "EnvoySds", downstream, &metav1.LabelSelector{MatchLabels: labels})
	waitUntil(t, func() bool {
		var p corev1.Pod
		return server.Broker.Client.Get(ctx, client.ObjectKeyFromObject(envoy), &p) == nil
	})
	a := agent(t, "node-a")
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	uri := "spiffe://cluster.local/ns/envoy-gateway-system/sa/default"
	issue := func(slot agilityv1.CredentialSlot, dns ...string) *agilityv1.IssueResponse {
		ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		r, err := a.Issue(ctx, &agilityv1.IssueRequest{RequestId: slot.String(), PodUid: string(envoy.UID), PolicyNamespace: ns, PolicyName: "gw", Slot: slot, CsrPem: csr(t, ec, uri, dns...)})
		if err != nil || r.GetError() != "" {
			t.Fatalf("%s: %v %s", slot, err, r.GetError())
		}
		return r
	}
	issue(agilityv1.CredentialSlot_CREDENTIAL_SLOT_CLASSICAL, "pay.broker.example")
	tel := issue(agilityv1.CredentialSlot_CREDENTIAL_SLOT_TELEMETRY_CLIENT)
	if !strings.Contains(tel.GetTrustBundlePem(), "BEGIN CERTIFICATE") {
		t.Fatalf("telemetry trust bundle %q", tel.GetTrustBundlePem())
	}
	brokered := func(namespace string) []unstructured.Unstructured {
		list := &unstructured.UnstructuredList{}
		list.SetGroupVersionKind(agentsync.CertificateRequestGVK.GroupVersion().WithKind("CertificateRequestList"))
		if err := admin.List(ctx, list, client.InNamespace(namespace)); err != nil {
			t.Fatal(err)
		}
		return slices.DeleteFunc(list.Items, func(u unstructured.Unstructured) bool {
			return u.GetAnnotations()["epitaxy.isochore.github.io/pod-uid"] != string(envoy.UID)
		})
	}
	for namespace, slot := range map[string]string{ns: "classical", "epitaxy-system": "telemetry-client"} {
		crs := brokered(namespace)
		if len(crs) != 1 || crs[0].GetAnnotations()["epitaxy.isochore.github.io/slot"] != slot || crs[0].GetAnnotations()["epitaxy.isochore.github.io/policy"] != ns+"/gw" || len(crs[0].GetOwnerReferences()) != 0 {
			t.Fatalf("%s: CertificateRequests %v", namespace, crs)
		}
	}
	if len(brokered("envoy-gateway-system")) != 0 {
		t.Fatal("a CertificateRequest landed in the Envoy Gateway namespace")
	}
	// The pod is still there: collection keeps the requests.
	for _, namespace := range []string{ns, "epitaxy-system"} {
		if err := server.Broker.Collect(ctx, namespace); err != nil || len(brokered(namespace)) != 1 {
			t.Fatalf("%s: collect removed a live request: %v", namespace, err)
		}
	}
	// A listener that keeps its certificate gets nothing but the telemetry client certificate.
	if err := admin.Delete(ctx, sds); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, func() bool {
		return apierrors.IsNotFound(server.Broker.Client.Get(ctx, client.ObjectKeyFromObject(sds), &v1alpha1.CryptoMigrationPolicy{}))
	})
	kept := brokerPolicy(t, "gw-kept", "ExistingCertificate", func(p *v1alpha1.CryptoMigrationPolicy) {
		downstream(p)
		p.Spec.TargetProfile = v1alpha1.TargetCryptoProfileSpec{CertificateStrategy: "ClassicalCertWithHybridKEM"}
		p.Spec.CredentialBindings.PqcIssuerRef, p.Spec.CredentialBindings.ClassicalFallbackIssuerRef = nil, nil
	}, &metav1.LabelSelector{MatchLabels: labels})
	for slot, want := range map[agilityv1.CredentialSlot]string{
		agilityv1.CredentialSlot_CREDENTIAL_SLOT_TELEMETRY_CLIENT: "",
		agilityv1.CredentialSlot_CREDENTIAL_SLOT_CLASSICAL:        "does not broker certificates",
	} {
		r, err := a.Issue(ctx, &agilityv1.IssueRequest{RequestId: "kept-" + slot.String(), PodUid: string(envoy.UID), PolicyNamespace: ns, PolicyName: kept.Name, Slot: slot, CsrPem: csr(t, ec, uri)})
		if err != nil || !strings.Contains(r.GetError(), want) || (r.GetError() == "") != (want == "") {
			t.Errorf("%s: error %q %v, want %q", slot, r.GetError(), err, want)
		}
	}
	// Without a kubelet only a zero grace period removes the pod.
	if err := admin.Delete(ctx, envoy, client.GracePeriodSeconds(0)); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, func() bool {
		var p corev1.Pod
		return apierrors.IsNotFound(server.Broker.Client.Get(ctx, client.ObjectKeyFromObject(envoy), &p))
	})
	for _, namespace := range []string{ns, "epitaxy-system"} {
		if err := server.Broker.Collect(ctx, namespace); err != nil {
			t.Fatal(err)
		}
		if n := len(brokered(namespace)); n != 0 {
			t.Fatalf("%s: %d requests of a deleted pod remain", namespace, n)
		}
	}
}
