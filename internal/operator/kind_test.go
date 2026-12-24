// SPDX-License-Identifier: Apache-2.0

//go:build kind

// The kind smoke test (make kind-smoke) checks the two facts that envtest
// cannot: the real Envoy Gateway accepts and programs the generated
// EnvoyPatchPolicy and Envoy splits real connections by source IP at the
// weight, and a real cert-manager CA issuer signs a brokered CertificateRequest.
package operator_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/cespare/xxhash/v2"
	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	gwapiv1 "sigs.k8s.io/gateway-api/apis/v1"

	v1alpha1 "github.com/isochore/valence/api/v1alpha1"
	"github.com/isochore/valence/internal/agentsync"
	"github.com/isochore/valence/internal/operator"
	"github.com/isochore/valence/internal/rollout"
	"github.com/isochore/valence/internal/testenv"
	"github.com/isochore/valence/internal/xds"
	agilityv1 "github.com/isochore/valence/proto/valence/agility/v1"
)

// clusterName is the kind cluster of the running suite. Each suite runs in its own test process.
var clusterName = "valence-operator-smoke"

const (
	seed      = uint64(0x5eed5eed5eed5eed)
	weightBps = 3000
)

var releases = map[string]struct{ url, sha string }{
	"cert-manager":  {"https://github.com/cert-manager/cert-manager/releases/download/v1.22.0/cert-manager.yaml", "31988d40b809e2a07393c3fbcb954601bc262fb50e2c6bfb394f8acf57a348fd"},
	"envoy-gateway": {"https://github.com/envoyproxy/gateway/releases/download/v1.10.1/install.yaml", "fee298f4b50aecf1e61a356ca89df7efa12b07e897ed1e1a86f57e9fbe0ffb70"},
}

type kube struct {
	t          *testing.T
	kubeconfig string
}

func (k kube) run(args ...string) string {
	k.t.Helper()
	cmd := exec.Command("kubectl", args...)
	cmd.Env = append(os.Environ(), "KUBECONFIG="+k.kubeconfig)
	out, err := cmd.CombinedOutput()
	if err != nil {
		k.t.Fatalf("kubectl %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

// retry runs kubectl until it succeeds, for webhooks that start after their CRDs.
func (k kube) retry(args ...string) {
	k.t.Helper()
	var out []byte
	var err error
	for end := time.Now().Add(3 * time.Minute); time.Now().Before(end); time.Sleep(3 * time.Second) {
		cmd := exec.Command("kubectl", args...)
		cmd.Env = append(os.Environ(), "KUBECONFIG="+k.kubeconfig)
		if out, err = cmd.CombinedOutput(); err == nil {
			return
		}
	}
	k.t.Fatalf("kubectl %s: %v\n%s", strings.Join(args, " "), err, out)
}

func setupCluster(t *testing.T) kube {
	t.Helper()
	k := kube{t: t, kubeconfig: filepath.Join(t.TempDir(), "kubeconfig")}
	clusters, _ := exec.Command("kind", "get", "clusters").Output()
	if !strings.Contains(string(clusters), clusterName+"\n") {
		// An own Docker network: the QUIC test adds client addresses to its bridge.
		create := exec.Command("kind", "create", "cluster", "--name", clusterName, "--wait", "120s")
		create.Env = append(os.Environ(), "KIND_EXPERIMENTAL_DOCKER_NETWORK="+clusterName)
		if out, err := create.CombinedOutput(); err != nil {
			t.Fatalf("kind create cluster: %v\n%s", err, out)
		}
	}
	if os.Getenv("VALENCE_KEEP_KIND") == "" {
		t.Cleanup(func() {
			_ = exec.Command("kind", "delete", "cluster", "--name", clusterName).Run()
			_ = exec.Command("docker", "network", "rm", clusterName).Run()
		})
	}
	cfg, err := exec.Command("kind", "get", "kubeconfig", "--name", clusterName).Output()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(k.kubeconfig, cfg, 0o600); err != nil {
		t.Fatal(err)
	}
	cm, err := testenv.Download(releases["cert-manager"].url, releases["cert-manager"].sha)
	if err != nil {
		t.Fatal(err)
	}
	k.run("apply", "--server-side", "-f", cm)
	eg, err := testenv.Download(releases["envoy-gateway"].url, releases["envoy-gateway"].sha)
	if err != nil {
		t.Fatal(err)
	}
	// Valence needs the gates enableEnvoyPatchPolicy and enableSDSSecretRef.
	b, err := os.ReadFile(eg)
	if err != nil {
		t.Fatal(err)
	}
	patched := strings.Replace(string(b), "    extensionApis: {}\n", "    extensionApis:\n      enableEnvoyPatchPolicy: true\n      enableSDSSecretRef: true\n", 1)
	if patched == string(b) {
		t.Fatal("the Envoy Gateway manifest has no extensionApis block to enable")
	}
	// kubectl does not run Helm hooks in order: the certgen Job needs its RBAC first.
	var rest, jobs []string
	for _, d := range strings.Split(patched, "\n---\n") {
		if strings.Contains(d, "\nkind: Job\n") {
			jobs = append(jobs, d)
		} else {
			rest = append(rest, d)
		}
	}
	k.run("apply", "--server-side", "-f", writeTemp(t, []byte(strings.Join(rest, "\n---\n"))))
	k.run("apply", "--server-side", "--force-conflicts", "-f", writeTemp(t, []byte(strings.Join(jobs, "\n---\n"))))
	poll(t, 3*time.Minute, "certgen Secret", func() (bool, string) {
		cmd := exec.Command("kubectl", "get", "secret", "-n", "envoy-gateway-system", "envoy-gateway")
		cmd.Env = append(os.Environ(), "KUBECONFIG="+k.kubeconfig)
		out, err := cmd.CombinedOutput()
		return err == nil, string(out)
	})
	k.run("apply", "--server-side", "-f", filepath.Join("..", "..", "config", "crd"))
	k.run("wait", "--for=condition=Available", "deployment", "--all", "-n", "cert-manager", "--timeout=300s")
	k.run("wait", "--for=condition=Available", "deployment", "--all", "-n", "envoy-gateway-system", "--timeout=300s")
	return k
}

func selfSigned(t *testing.T, cn string, dns ...string) (certPEM, keyPEM []byte) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn}, DNSNames: dns,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	k, _ := x509.MarshalPKCS8PrivateKey(key)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: k})
}

func TestKindSmoke(t *testing.T) {
	ctrl.SetLogger(logr.Discard())
	k := setupCluster(t)
	restCfg, err := clientcmd.BuildConfigFromFlags("", k.kubeconfig)
	if err != nil {
		t.Fatal(err)
	}
	scheme := runtime.NewScheme()
	if err := operator.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	c, err := client.New(restCfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	crt, key := selfSigned(t, "baseline", "pay.smoke.example", "admin.smoke.example")
	k.retry("apply", "-f", filepath.Join("testdata", "kind", "smoke.yaml"))
	k.run("delete", "secret", "-n", "smoke", "edge-tls", "--ignore-not-found")
	k.retry("create", "secret", "tls", "edge-tls", "-n", "smoke", "--cert="+writeTemp(t, crt), "--key="+writeTemp(t, key))
	t.Run("EnvoyPatchPolicy", func(t *testing.T) { envoyPatch(t, k, c) })
	t.Run("Broker", func(t *testing.T) { broker(t, restCfg, c, scheme) })
	t.Run("Rollout", func(t *testing.T) { rolloutSmoke(t, k, restCfg, c, scheme) })
}

func writeTemp(t *testing.T, b []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func poll(t *testing.T, timeout time.Duration, what string, cond func() (bool, string)) {
	t.Helper()
	msg := ""
	for end := time.Now().Add(timeout); time.Now().Before(end); time.Sleep(2 * time.Second) {
		var ok bool
		if ok, msg = cond(); ok {
			return
		}
	}
	t.Fatalf("%s: %s", what, msg)
}

// supportPatch stands in for the node agent: it adds the canary certificate as
// an xDS Secret and the SDS cluster that Envoy Gateway creates for a
// gateway.envoyproxy.io/sds Secret, so the telemetry cluster resolves.
func supportPatch(t *testing.T) *unstructured.Unstructured {
	t.Helper()
	crt, key := selfSigned(t, "canary", "pay.smoke.example")
	sdsCluster := xds.SDSClusterName(operator.SDSURL)
	obj := map[string]any{
		"apiVersion": "gateway.envoyproxy.io/v1alpha1", "kind": "EnvoyPatchPolicy",
		"metadata": map[string]any{"name": "smoke-support", "namespace": "smoke"},
		"spec": map[string]any{
			"type": "JSONPatch", "targetRef": map[string]any{"group": "gateway.networking.k8s.io", "kind": "Gateway", "name": "edge"},
			"jsonPatches": []any{
				map[string]any{
					"type": "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.Secret", "name": xds.SecretName("smoke", "gw", "canary"),
					"operation": map[string]any{"op": "add", "path": "", "value": map[string]any{"name": xds.SecretName("smoke", "gw", "canary"), "tls_certificate": map[string]any{
						"certificate_chain": map[string]any{"inline_string": string(crt)}, "private_key": map[string]any{"inline_string": string(key)},
					}}},
				},
				map[string]any{
					"type": "type.googleapis.com/envoy.config.cluster.v3.Cluster", "name": sdsCluster,
					"operation": map[string]any{"op": "add", "path": "", "value": map[string]any{
						"name": sdsCluster, "type": "STATIC", "connect_timeout": "10s",
						"http2_protocol_options": map[string]any{},
						"load_assignment": map[string]any{"cluster_name": sdsCluster, "endpoints": []any{map[string]any{"lb_endpoints": []any{map[string]any{
							"endpoint": map[string]any{"address": map[string]any{"pipe": map[string]any{"path": strings.TrimPrefix(operator.SDSURL, "unix://")}}},
						}}}}},
					}},
				},
			},
		},
	}
	return &unstructured.Unstructured{Object: obj}
}

func apply(t *testing.T, c client.Client, u *unstructured.Unstructured) {
	t.Helper()
	if err := c.Apply(context.Background(), client.ApplyConfigurationFromUnstructured(u.DeepCopy()), client.FieldOwner("valence-operator"), client.ForceOwnership); err != nil {
		t.Fatal(err)
	}
}

func patchProgrammed(t *testing.T, c client.Client, name string) {
	t.Helper()
	poll(t, 2*time.Minute, "EnvoyPatchPolicy "+name+" Accepted and Programmed", func() (bool, string) {
		u := &unstructured.Unstructured{}
		u.SetAPIVersion("gateway.envoyproxy.io/v1alpha1")
		u.SetKind("EnvoyPatchPolicy")
		if err := c.Get(context.Background(), client.ObjectKey{Namespace: "smoke", Name: name}, u); err != nil {
			return false, err.Error()
		}
		anc, _, _ := unstructured.NestedSlice(u.Object, "status", "ancestors")
		b, _ := json.Marshal(anc)
		var as []gwapiv1.PolicyAncestorStatus
		_ = json.Unmarshal(b, &as)
		for _, a := range as {
			acc, prog := meta.FindStatusCondition(a.Conditions, "Accepted"), meta.FindStatusCondition(a.Conditions, "Programmed")
			if acc != nil && prog != nil && acc.Status == "True" && prog.Status == "True" && prog.ObservedGeneration == u.GetGeneration() {
				return true, ""
			}
		}
		return false, string(b)
	})
}

// admin port-forwards the Envoy admin interface and returns its base URL.
func admin(t *testing.T, k kube, pod string) string {
	t.Helper()
	cmd := exec.Command("kubectl", "port-forward", "-n", "envoy-gateway-system", "pod/"+pod, ":19000")
	cmd.Env = append(os.Environ(), "KUBECONFIG="+k.kubeconfig)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	line, err := bufio.NewReader(out).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`127\.0\.0\.1:(\d+)`).FindStringSubmatch(line)
	if m == nil {
		t.Fatalf("port-forward: %q", line)
	}
	return "http://127.0.0.1:" + m[1]
}

// listeners returns the active Envoy listener configurations by name.
func listeners(t *testing.T, base string) map[string]json.RawMessage {
	t.Helper()
	resp, err := http.Get(base + "/config_dump?resource=dynamic_listeners") //nolint:noctx // test against a local port-forward
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var dump struct {
		Configs []struct {
			Name        string `json:"name"`
			ActiveState struct {
				Listener json.RawMessage `json:"listener"`
			} `json:"active_state"`
			ErrorState json.RawMessage `json:"error_state"`
		} `json:"configs"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&dump); err != nil {
		t.Fatal(err)
	}
	out := map[string]json.RawMessage{}
	for _, l := range dump.Configs {
		if len(l.ErrorState) > 0 {
			t.Fatalf("Envoy rejected listener %s: %s", l.Name, l.ErrorState)
		}
		out[l.Name] = l.ActiveState.Listener
	}
	return out
}

// hello connects through the PROXY protocol header with source address src and
// returns the common name of the served certificate and the negotiated group.
func hello(target string, src netip.Addr, sni string, groups []tls.CurveID) (string, tls.CurveID, error) {
	leaf, group, err := helloCert(target, src, sni, groups)
	if err != nil {
		return "", 0, err
	}
	return leaf.Subject.CommonName, group, nil
}

func helloCert(target string, src netip.Addr, sni string, groups []tls.CurveID) (*x509.Certificate, tls.CurveID, error) {
	conn, err := net.DialTimeout("tcp", target, 5*time.Second)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	family, dst := "TCP4", "192.0.2.1"
	if src.Is6() {
		family, dst = "TCP6", "2001:db8::1"
	}
	if _, err := fmt.Fprintf(conn, "PROXY %s %s %s 40000 443\r\n", family, src, dst); err != nil {
		return nil, 0, err
	}
	tc := tls.Client(conn, &tls.Config{ServerName: sni, InsecureSkipVerify: true, MinVersion: tls.VersionTLS13, CurvePreferences: groups}) //nolint:gosec // the test reads which certificate Envoy serves
	if err := tc.Handshake(); err != nil {
		return nil, 0, err
	}
	st := tc.ConnectionState()
	return st.PeerCertificates[0], st.CurveID, nil
}

func canaryOf(text string) bool { return canaryAt(text, seed, weightBps) }

func canaryAt(text string, seed, weightBps uint64) bool {
	d := xxhash.NewWithSeed(seed)
	_, _ = d.WriteString(text)
	return d.Sum64()%xds.Modulo >= xds.Modulo-weightBps
}

func randomAddrs(n int, v6 bool) []netip.Addr {
	var out []netip.Addr
	for range n {
		var b [16]byte
		_, _ = rand.Read(b[:])
		if v6 {
			b[0], b[1], b[2], b[3] = 0x20, 0x01, 0x0d, 0xb8
			out = append(out, netip.AddrFrom16(b))
		} else {
			// 100.64.0.0/10: unicast addresses that the PROXY protocol parser accepts.
			out = append(out, netip.AddrFrom4([4]byte{100, 64 | b[1]&0x3f, b[2], b[3]}))
		}
	}
	return out
}

func envoyPatch(t *testing.T, k kube, c client.Client) {
	ctx := context.Background()
	var gw gwapiv1.Gateway
	poll(t, 3*time.Minute, "Gateway programmed", func() (bool, string) {
		if err := c.Get(ctx, client.ObjectKey{Namespace: "smoke", Name: "edge"}, &gw); err != nil {
			return false, err.Error()
		}
		for _, l := range gw.Status.Listeners {
			if !meta.IsStatusConditionTrue(l.Conditions, "Programmed") || !meta.IsStatusConditionTrue(l.Conditions, "ResolvedRefs") {
				return false, fmt.Sprint(gw.Status.Listeners)
			}
		}
		return len(gw.Status.Listeners) == 2, fmt.Sprint(gw.Status)
	})
	k.run("patch", "clienttrafficpolicy", "edge", "-n", "smoke", "--type=merge", "-p", `{"spec":{"http3":null,"proxyProtocol":{}}}`)
	gen := rollout.GeneratedListeners(&gw, 443, []gwapiv1.SectionName{"https"}, false)
	cfg := xds.Config{
		Namespace: "smoke", Policy: "gw", Gateway: "edge", Listeners: gen,
		// A kubernetes.io/tls Secret gets the xDS name <namespace>/<name>; the agent Secret of production is valence/<namespace>/<policy>/baseline.
		BaselineSecret: "smoke/edge-tls", Seed: seed,
		SDSURL: operator.SDSURL, TelemetryHost: operator.TelemetryHost, TelemetryPort: operator.TelemetryPort,
	}
	apply(t, c, supportPatch(t))
	epp, err := xds.EnvoyPatchPolicy(cfg)
	if err != nil {
		t.Fatal(err)
	}
	apply(t, c, epp)
	patchProgrammed(t, c, "smoke-support")
	patchProgrammed(t, c, epp.GetName())

	var envoyPod string
	poll(t, 3*time.Minute, "Envoy pod ready", func() (bool, string) {
		var pods corev1.PodList
		if err := c.List(ctx, &pods, client.InNamespace("envoy-gateway-system"), client.MatchingLabels{"gateway.envoyproxy.io/owning-gateway-name": "edge"}); err != nil {
			return false, err.Error()
		}
		for _, p := range pods.Items {
			for _, pc := range p.Status.Conditions {
				if pc.Type == corev1.PodReady && pc.Status == corev1.ConditionTrue && p.DeletionTimestamp == nil {
					envoyPod = p.Name
					return true, ""
				}
			}
		}
		return false, fmt.Sprintf("%d pods", len(pods.Items))
	})
	base := admin(t, k, envoyPod)
	out := os.Getenv("VALENCE_SMOKE_OUT")
	if out == "" {
		out = t.TempDir()
	}
	save := func(name string) {
		b, _ := json.MarshalIndent(listeners(t, base), "", "  ")
		if err := os.MkdirAll(out, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(out, name), b, 0o644); err != nil {
			t.Fatal(err)
		}
		t.Logf("Envoy listeners: %s", filepath.Join(out, name))
	}
	poll(t, time.Minute, "weight 0 listener", func() (bool, string) {
		l := listeners(t, base)
		return strings.Contains(string(l[gen[0].Name]), "valence.downstream_tls_group"), fmt.Sprint(len(l))
	})
	save("listeners-weight-0.json")

	// Canary chains with hybrid and pure ML-KEM groups at 30 percent.
	cfg.WeightBps, cfg.CanaryCurves = weightBps, []string{"X25519MLKEM768", "MLKEM1024"}
	if epp, err = xds.EnvoyPatchPolicy(cfg); err != nil {
		t.Fatal(err)
	}
	apply(t, c, epp)
	patchProgrammed(t, c, epp.GetName())
	canaryChains := func(names ...string) func() (bool, string) {
		return func() (bool, string) {
			l := listeners(t, base)
			for _, n := range names {
				if !strings.Contains(string(l[n]), "valence-canary-gw-0") || !strings.Contains(string(l[n]), "consistent_hashing") {
					return false, n
				}
			}
			return true, ""
		}
	}
	poll(t, time.Minute, "canary chains in the TCP listener", canaryChains(gen[0].Name))
	save("listeners-weight-3000.json")

	var svcs corev1.ServiceList
	if err := c.List(ctx, &svcs, client.InNamespace("envoy-gateway-system"), client.MatchingLabels{"gateway.envoyproxy.io/owning-gateway-name": "edge"}); err != nil || len(svcs.Items) != 1 {
		t.Fatalf("Envoy service: %v", err)
	}
	var nodePort int32
	for _, p := range svcs.Items[0].Spec.Ports {
		if p.Port == 443 && p.Protocol == corev1.ProtocolTCP {
			nodePort = p.NodePort
		}
	}
	var node corev1.Node
	if err := c.Get(ctx, client.ObjectKey{Name: clusterName + "-control-plane"}, &node); err != nil {
		t.Fatal(err)
	}
	target := ""
	for _, a := range node.Status.Addresses {
		if a.Type == corev1.NodeInternalIP && !strings.Contains(a.Address, ":") {
			target = net.JoinHostPort(a.Address, fmt.Sprint(nodePort))
		}
	}
	poll(t, time.Minute, "a TLS handshake through the PROXY header", func() (bool, string) {
		_, _, err := hello(target, netip.MustParseAddr("192.0.2.10"), "pay.smoke.example", nil)
		return err == nil, fmt.Sprint(err)
	})

	type family struct {
		name  string
		addrs []netip.Addr
	}
	var mapped []netip.Addr
	for _, a := range randomAddrs(150, false) {
		mapped = append(mapped, netip.AddrFrom16(a.As16()))
	}
	for _, f := range []family{{"IPv4", randomAddrs(400, false)}, {"IPv6", randomAddrs(300, true)}, {"IPv4-mapped IPv6", mapped}} {
		match := map[string]int{"Go netip text": 0, "unmapped IPv4 text": 0}
		canary := 0
		for _, a := range f.addrs {
			cn, _, err := hello(target, a, "pay.smoke.example", nil)
			if err != nil { // a listener update drains connections; one more attempt
				cn, _, err = hello(target, a, "pay.smoke.example", nil)
			}
			if err != nil {
				t.Fatalf("%s %s: %v", f.name, a, err)
			}
			got := cn == "canary"
			if got {
				canary++
			}
			if got == canaryOf(a.String()) {
				match["Go netip text"]++
			}
			if got == canaryOf(a.Unmap().String()) {
				match["unmapped IPv4 text"]++
			}
		}
		share := float64(canary) / float64(len(f.addrs))
		t.Logf("%s: %d addresses, canary share %.3f, prediction matches %v", f.name, len(f.addrs), share, match)
		best := max(match["Go netip text"], match["unmapped IPv4 text"])
		if best != len(f.addrs) {
			t.Errorf("%s: no text form predicts every Envoy decision: %v", f.name, match)
		}
		if share < 0.2 || share > 0.4 {
			t.Errorf("%s: canary share %.3f, want about 0.3", f.name, share)
		}
	}

	// The Envoy name MLKEM1024 works in ecdh_curves: only the canary chain offers it.
	var canaryIP, baselineIP netip.Addr
	for _, a := range randomAddrs(100, false) {
		if canaryOf(a.String()) {
			canaryIP = a
		} else {
			baselineIP = a
		}
	}
	if _, group, err := hello(target, canaryIP, "pay.smoke.example", []tls.CurveID{tls.MLKEM1024}); err != nil || group != tls.MLKEM1024 {
		t.Errorf("canary MLKEM1024 handshake: group %s err %v", group, err)
	}
	if _, _, err := hello(target, baselineIP, "pay.smoke.example", []tls.CurveID{tls.MLKEM1024}); err == nil {
		t.Error("the baseline chain accepted MLKEM1024, so the canary curves are not what selects the group")
	}
	// The matcher keeps the selection of the other listener on the port.
	if cn, _, err := hello(target, canaryIP, "admin.smoke.example", nil); err != nil || cn != "baseline" {
		t.Errorf("admin listener from a canary address: %q %v", cn, err)
	}

	// With HTTP/3 the same matcher goes to the QUIC listener, and Envoy accepts both listeners.
	k.run("patch", "clienttrafficpolicy", "edge", "-n", "smoke", "--type=merge", "-p", `{"spec":{"http3":{},"proxyProtocol":null}}`)
	gen = rollout.GeneratedListeners(&gw, 443, []gwapiv1.SectionName{"https"}, true)
	cfg.Listeners = gen
	if epp, err = xds.EnvoyPatchPolicy(cfg); err != nil {
		t.Fatal(err)
	}
	poll(t, 2*time.Minute, "QUIC listener", func() (bool, string) {
		apply(t, c, epp)
		l := listeners(t, base)
		_, ok := l[gen[1].Name]
		return ok, fmt.Sprint(len(l))
	})
	patchProgrammed(t, c, epp.GetName())
	poll(t, time.Minute, "canary chains in the TCP and QUIC listeners", canaryChains(gen[0].Name, gen[1].Name))
	save("listeners-http3-weight-3000.json")
	quicSplit(t, c, strings.Split(target, ":")[0])

	// The listener takes its certificate from another Secret than the agent delivers. The patch names no
	// secret of the agent then: Envoy would wait for it for ever and keep the old listener.
	cfg.BaselineSecret, cfg.STEK, cfg.WeightBps = xds.SecretName("smoke", "gw", "baseline"), true, 5000
	if epp, err = xds.EnvoyPatchPolicy(cfg); err != nil {
		t.Fatal(err)
	}
	apply(t, c, epp)
	half := regexp.MustCompile(`"threshold":\s*5000`)
	poll(t, time.Minute, "Envoy takes the listener without the agent", func() (bool, string) {
		l := listeners(t, base)
		return half.Match(l[gen[0].Name]) && half.Match(l[gen[1].Name]), string(l[gen[0].Name])
	})
	for name, l := range listeners(t, base) {
		if bytes.Contains(l, []byte(`"valence/smoke/gw/`)) {
			t.Errorf("listener %s waits for a secret of the agent: %s", name, l)
		}
	}
	if err := c.Get(ctx, client.ObjectKeyFromObject(epp), epp); err != nil {
		t.Fatal(err)
	}
	if status, _, _ := unstructured.NestedMap(epp.Object, "status"); !strings.Contains(fmt.Sprint(status), "no jsonPointers were found") {
		t.Errorf("the patch does not report the certificate source: %v", status)
	}

	// The way back: the listener gets a Secret that no other listener uses, then the policy goes away. If the
	// patch had changed the source of this Secret, Envoy would take a new subscription now, Envoy Gateway
	// would not send the Secret again, and Envoy would open the listener without it after 15 s.
	crt, key := selfSigned(t, "way-back", "pay.smoke.example")
	k.run("delete", "secret", "-n", "smoke", "way-back", "--ignore-not-found")
	k.run("create", "secret", "tls", "way-back", "-n", "smoke", "--cert="+writeTemp(t, crt), "--key="+writeTemp(t, key))
	k.run("patch", "gateway", "edge", "-n", "smoke", "--type=json", "-p", `[{"op":"replace","path":"/spec/listeners/0/tls/certificateRefs/0/name","value":"way-back"}]`)
	served := func() (string, error) {
		conn, err := tls.Dial("tcp", target, &tls.Config{ServerName: "pay.smoke.example", InsecureSkipVerify: true, MinVersion: tls.VersionTLS13}) //nolint:gosec // the test reads which certificate Envoy serves
		if err != nil {
			return "", err
		}
		defer func() { _ = conn.Close() }()
		return conn.ConnectionState().PeerCertificates[0].Subject.CommonName, nil
	}
	poll(t, time.Minute, "Envoy serves the Secret of the way back", func() (bool, string) {
		cn, err := served()
		return cn == "way-back", fmt.Sprint(cn, err)
	})
	if err := c.Delete(ctx, epp); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(40 * time.Second); time.Now().Before(end); time.Sleep(500 * time.Millisecond) {
		if cn, err := served(); cn != "way-back" {
			t.Fatalf("after the deletion of the patch, Envoy serves %q: %v", cn, err)
		}
	}
	if l := listeners(t, base)[gen[0].Name]; bytes.Contains(l, []byte("consistent_hashing")) {
		t.Errorf("the listener keeps the patch: %s", l)
	}
}

func broker(t *testing.T, cfg *rest.Config, c client.Client, scheme *runtime.Scheme) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	mgr, err := ctrl.NewManager(cfg, ctrl.Options{Scheme: scheme, Metrics: metricsserver.Options{BindAddress: "0"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := agentsync.IndexPodsByUID(ctx, mgr.GetFieldIndexer()); err != nil {
		t.Fatal(err)
	}
	w, err := client.NewWithWatch(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	b := &agentsync.Broker{Client: mgr.GetClient(), Watcher: w, TrustDomain: "cluster.local", ClusterDomain: "cluster.local"}
	go func() { _ = mgr.Start(ctx) }()

	p := &v1alpha1.CryptoMigrationPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: "smoke", Name: "web"},
		Spec: v1alpha1.CryptoMigrationPolicySpec{
			WorkloadSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}},
			TargetProfile:    v1alpha1.TargetCryptoProfileSpec{CertificateStrategy: "ClassicalCertWithHybridKEM"},
			CredentialBindings: v1alpha1.CredentialBindingsSpec{
				DeliveryMode:               "ValenceCsiEphemeral",
				ClassicalFallbackIssuerRef: &v1alpha1.ExternalIssuerReference{Name: "classical-ca", Kind: "Issuer", Group: "cert-manager.io"},
			},
			RolloutStrategy: v1alpha1.CanaryRolloutSpec{ExecutionMode: "ReplicaCanary"},
		},
	}
	_ = c.Delete(ctx, p.DeepCopy())
	poll(t, time.Minute, "old policy gone", func() (bool, string) {
		err := c.Create(ctx, p)
		return err == nil, fmt.Sprint(err)
	})
	p.Status.TargetPodSelector = p.Spec.WorkloadSelector
	if err := c.Status().Update(ctx, p); err != nil {
		t.Fatal(err)
	}
	var pod corev1.Pod
	poll(t, 3*time.Minute, "pod web scheduled and the policy cached", func() (bool, string) {
		var cached v1alpha1.CryptoMigrationPolicy
		if err := mgr.GetClient().Get(ctx, client.ObjectKeyFromObject(p), &cached); err != nil || cached.Status.TargetPodSelector == nil {
			return false, fmt.Sprint(err)
		}
		err := mgr.GetClient().Get(ctx, client.ObjectKey{Namespace: "smoke", Name: "web"}, &pod)
		return err == nil && pod.Spec.NodeName != "", fmt.Sprint(err)
	})
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	u, _ := url.Parse("spiffe://cluster.local/ns/smoke/sa/web")
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		URIs:     []*url.URL{u},
		DNSNames: []string{"web.smoke.svc", "web.smoke.svc.cluster.local"},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	resp := b.Issue(ctx, pod.Spec.NodeName, &agilityv1.IssueRequest{
		RequestId: "smoke", PodUid: string(pod.UID), PolicyNamespace: "smoke", PolicyName: "web",
		Slot: agilityv1.CredentialSlot_CREDENTIAL_SLOT_CLASSICAL, CsrPem: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})),
	})
	if resp.GetError() != "" {
		t.Fatal(resp.GetError())
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(resp.GetTrustBundlePem())) {
		t.Fatalf("trust bundle %q", resp.GetTrustBundlePem())
	}
	block, _ := pem.Decode([]byte(resp.GetCertificateChainPem()))
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: "web.smoke.svc"}); err != nil {
		t.Fatalf("the cert-manager CA issuer chain does not verify: %v", err)
	}
	if leaf.URIs[0].String() != u.String() || leaf.NotAfter.Sub(leaf.NotBefore) < 23*time.Hour {
		t.Fatalf("leaf %v %v-%v", leaf.URIs, leaf.NotBefore, leaf.NotAfter)
	}
	t.Logf("cert-manager CA issuer signed %s until %s", leaf.URIs[0], leaf.NotAfter)
}
