// SPDX-License-Identifier: Apache-2.0

//go:build kind

package operator_test

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	certificatesv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/clientcmd"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1alpha1 "github.com/isochore/valence/api/v1alpha1"
	"github.com/isochore/valence/internal/operator"
	"github.com/isochore/valence/internal/rollout"
	"github.com/isochore/valence/internal/testenv"
	agilityv1 "github.com/isochore/valence/proto/valence/agility/v1"
)

const (
	alphaNode = "kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5"
	oidECKey  = "1.2.840.10045.2.1"
)

func (k kube) apply(manifest string) {
	k.t.Helper()
	k.retry("apply", "-f", writeTemp(k.t, []byte(manifest)))
}

// alphaFeature is one policy of the suite and what a handshake with its PQC certificate shows.
type alphaFeature struct {
	name, issuer string
	profile      v1alpha1.TargetCryptoProfileSpec
	credentials  string // the file that the server reads
	leafKey      string
	compact      func(line map[string]any) bool // the form of the certificate that the feature exists for
}

var alphaFeatures = []alphaFeature{
	{
		name: "composite", issuer: `{mode: X509, algorithm: id-MLDSA65-ECDSA-P256-SHA512, trustAnchorID: "32473.20"}`,
		profile:     v1alpha1.TargetCryptoProfileSpec{CertificateStrategy: "CompositeMLDSA", TargetSignatureAlgorithm: "id-MLDSA65-ECDSA-P256-SHA512"},
		credentials: "tls.crt", leafKey: "1.3.6.1.5.5.7.6.45",
		compact: func(map[string]any) bool { return true },
	},
	{
		name: "tai", issuer: `{mode: X509, algorithm: ML-DSA-65, trustAnchorID: "32473.21"}`,
		profile:     v1alpha1.TargetCryptoProfileSpec{CertificateStrategy: "PureMLDSA", TargetSignatureAlgorithm: "ML-DSA-65", EnableTrustAnchorIdElision: true},
		credentials: "credentials.pem", leafKey: "2.16.840.1.101.3.4.3.18",
		compact: func(l map[string]any) bool { return l["matchedTrustAnchor"] == true && l["chainLength"] == 1.0 },
	},
	{
		name: "mtc", issuer: `{mode: MerkleTree, trustAnchorID: "32473.22", landmarkInterval: 30s}`,
		profile:     v1alpha1.TargetCryptoProfileSpec{CertificateStrategy: "CompactMerkleTreeCertExperimental", TargetSignatureAlgorithm: "ML-DSA-44"},
		credentials: "credentials.pem", leafKey: "2.16.840.1.101.3.4.3.17",
		compact: func(l map[string]any) bool { return l["landmarkRelative"] == true && l["trustedSubtree"] == true },
	},
}

// TestKindAlpha moves one policy per alpha certificate feature through the stages in a
// Kubernetes 1.37 cluster with the operator, the credential agent, cert-manager and the reference
// CA. The reference peers are the servers and the callers. The test process serves the two inputs
// of the operator that come from the engine: the cohort slices, which count the handshakes in the logs
// of the server pods, and the LiveCBOM with the caller.
func TestKindAlpha(t *testing.T) {
	clusterName = "valence-alpha-e2e"
	k, c := alphaCluster(t)
	engine := alphaPlatform(t, k, c)
	for _, f := range alphaFeatures {
		t.Run(f.name, func(t *testing.T) {
			t.Parallel()
			alphaRollout(t, kube{t: t, kubeconfig: k.kubeconfig}, c, engine, f)
		})
	}
}

func alphaCluster(t *testing.T) (kube, client.Client) {
	t.Helper()
	k := kube{t: t, kubeconfig: filepath.Join(t.TempDir(), "kubeconfig")}
	clusters, _ := exec.Command("kind", "get", "clusters").Output()
	if !strings.Contains(string(clusters), clusterName+"\n") {
		create := exec.Command("kind", "create", "cluster", "--name", clusterName, "--image", alphaNode, "--kubeconfig", k.kubeconfig, "--wait", "180s")
		create.Env = append(os.Environ(), "KIND_EXPERIMENTAL_DOCKER_NETWORK="+clusterName)
		if out, err := create.CombinedOutput(); err != nil {
			t.Fatalf("kind create cluster: %v\n%s", err, out)
		}
	}
	if os.Getenv("VALENCE_KEEP_KIND") == "" {
		t.Cleanup(func() {
			_ = exec.Command("kind", "delete", "cluster", "--name", clusterName, "--kubeconfig", k.kubeconfig).Run()
			_ = exec.Command("docker", "network", "rm", clusterName).Run()
		})
	}
	if out, err := exec.Command("kind", "export", "kubeconfig", "--name", clusterName, "--kubeconfig", k.kubeconfig).CombinedOutput(); err != nil {
		t.Fatalf("kind export kubeconfig: %v\n%s", err, out)
	}
	cfg, err := clientcmd.BuildConfigFromFlags("", k.kubeconfig)
	if err != nil {
		t.Fatal(err)
	}
	cfg.QPS, cfg.Burst = 50, 100
	scheme := runtime.NewScheme()
	if err := operator.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	c, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	return k, c
}

func image(t *testing.T, env string) string {
	t.Helper()
	v := os.Getenv(env)
	if v == "" {
		t.Fatalf("%s is not set; run make test-alpha-kind", env)
	}
	return v
}

// alphaPlatform installs the components and returns the engine stand-in.
func alphaPlatform(t *testing.T, k kube, c client.Client) *testenv.Engine {
	t.Helper()
	ctx := context.Background()
	operatorImage, agentImage := image(t, "OPERATOR_IMAGE"), image(t, "AGENT_IMAGE")
	for _, i := range []string{operatorImage, agentImage, image(t, "REFERENCE_CA_IMAGE"), image(t, "REFERENCE_PEER_IMAGE")} {
		loadImage(t, i)
	}
	cm, err := testenv.Download(releases["cert-manager"].url, releases["cert-manager"].sha)
	if err != nil {
		t.Fatal(err)
	}
	k.run("apply", "--server-side", "-f", cm)
	for _, d := range []string{"cert-manager", "cert-manager-webhook"} {
		k.run("-n", "cert-manager", "patch", "deployment", d, "--type=json", "-p", `[{"op":"add","path":"/spec/template/spec/containers/0/args/-","value":"--feature-gates=MLDSAPrivateKeys=true"}]`)
	}
	k.run("apply", "--server-side", "-f", filepath.Join("..", "..", "config", "crd"))
	for _, d := range []string{"cert-manager", "cert-manager-webhook", "cert-manager-cainjector"} {
		k.run("-n", "cert-manager", "rollout", "status", "deployment/"+d, "--timeout=300s")
	}
	read := func(parts ...string) string {
		b, err := os.ReadFile(filepath.Join(append([]string{"..", ".."}, parts...)...))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	k.apply(strings.Replace(read("test", "reference-peers", "deploy", "reference-ca.yaml"), "image: reference-ca:dev", "image: "+image(t, "REFERENCE_CA_IMAGE"), 1))
	k.apply("apiVersion: v1\nkind: Namespace\nmetadata: {name: valence-system}\n")
	k.apply(read("config", "rbac", "role.yaml"))
	manifest := read("internal", "admission", "testdata", "kind", "operator.yaml")
	manifest = strings.NewReplacer(
		"image: valence-operator:admission-e2e", "image: "+operatorImage,
		"        - --cbom-engine-address=\n", "",
		"PodCertificateMLDSA=true", "CompositeMLDSA=true,TrustAnchorIDs=true,MerkleTreeCertificates=true",
		"          readOnly: true\n      volumes:\n", "          readOnly: true\n        - {name: engine-token, mountPath: /var/run/secrets/valence/cbom-engine, readOnly: true}\n      volumes:\n"+
			"      - name: engine-token\n        projected: {sources: [{serviceAccountToken: {audience: valence-cbom-engine, path: token}}]}\n",
	).Replace(manifest)
	if !strings.Contains(manifest, "engine-token") || !strings.Contains(manifest, "CompositeMLDSA") || strings.Contains(manifest, "--cbom-engine-address=") {
		t.Fatal("the operator manifest of the admission suite has another form")
	}
	k.apply(manifest)
	webhooks, err := testenv.WebhookManifest()
	if err != nil {
		t.Fatal(err)
	}
	k.apply(webhooks)
	var secret corev1.Secret
	poll(t, 2*time.Minute, "the internal CA", func() (bool, string) {
		err := c.Get(ctx, client.ObjectKey{Namespace: "valence-system", Name: "valence-internal-ca"}, &secret)
		return err == nil && len(secret.Data["tls.key"]) > 0, fmt.Sprint(err)
	})
	internal, err := testenv.LoadCA(secret.Data["tls.crt"], secret.Data["tls.key"])
	if err != nil {
		t.Fatal(err)
	}

	// The engine and the LiveCBOM API run in the test process, behind Services of the cluster.
	dir := t.TempDir()
	if err := internal.WriteServingDir(dir, "valence-cbom-engine.valence-system.svc", "valence-apiserver.valence-system.svc", "valence-credential-agent.valence-system.svc"); err != nil {
		t.Fatal(err)
	}
	host := gatewayIP(t)
	engine, err := testenv.StartEngineOn(dir, net.JoinHostPort(host, "0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(engine.Stop)
	pair, err := tls.LoadX509KeyPair(filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"))
	if err != nil {
		t.Fatal(err)
	}
	l, err := tls.Listen("tcp", net.JoinHostPort(host, "0"), &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatal(err)
	}
	api := &http.Server{Handler: liveCBOMs(), ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = api.Serve(l) }()
	t.Cleanup(func() { _ = api.Close() })
	k.apply(external("valence-cbom-engine", 8443, engine.Addr) + "---\n" + external("valence-apiserver", 443, l.Addr().String()))

	crt, _ := os.ReadFile(filepath.Join(dir, "tls.crt"))
	key, _ := os.ReadFile(filepath.Join(dir, "tls.key"))
	if _, err := tls.X509KeyPair(crt, key); err != nil {
		t.Fatal(err)
	}
	k.apply(strings.NewReplacer("image: IMAGE", "image: "+agentImage, "OPERATOR", "valence-operator.valence-system.svc:8443").Replace(read("crates", "credential-agent", "test", "agent.yaml")))
	k.run("-n", "valence-system", "delete", "configmap/valence-internal-ca", "secret/valence-credential-agent-tls", "--ignore-not-found")
	k.run("-n", "valence-system", "create", "configmap", "valence-internal-ca", "--from-file=ca.crt="+writeTemp(t, internal.PEM))
	k.run("-n", "valence-system", "create", "secret", "tls", "valence-credential-agent-tls", "--cert="+writeTemp(t, crt), "--key="+writeTemp(t, key))
	k.apply(read("config", "samples", "csidriver.yaml"))
	k.run("-n", "valence-system", "rollout", "status", "deployment/valence-operator", "--timeout=300s")
	k.run("-n", "valence-system", "rollout", "status", "daemonset/valence-credential-agent", "--timeout=300s")
	k.run("-n", "reference-ca", "rollout", "status", "deployment/reference-ca", "--timeout=300s")
	// A ready operator has no webhook certificate at first, and a pod that starts then gets no credentials.
	poll(t, 5*time.Minute, "the pod webhook and the LiveCBOM API", func() (bool, string) {
		for _, path := range []string{"/api/v1/namespaces/valence-system/services/https:valence-operator:9443/proxy/mutate-pods", "/apis/agility.valence.isochore.github.io/v1alpha1"} {
			cmd := exec.Command("kubectl", "get", "--raw", path)
			cmd.Env = append(os.Environ(), "KUBECONFIG="+k.kubeconfig)
			if out, err := cmd.CombinedOutput(); err != nil {
				return false, string(out)
			}
		}
		return true, ""
	})
	return engine
}

// external is a Service whose endpoint is a listener of the test process.
func external(name string, port int, addr string) string {
	host, p, _ := net.SplitHostPort(addr)
	return fmt.Sprintf(`apiVersion: v1
kind: Service
metadata: {name: %[1]s, namespace: valence-system}
spec: {ports: [{name: tls, port: %[2]d, targetPort: %[4]s}]}
---
apiVersion: discovery.k8s.io/v1
kind: EndpointSlice
metadata: {name: %[1]s, namespace: valence-system, labels: {kubernetes.io/service-name: %[1]s}}
addressType: IPv4
endpoints: [{addresses: [%[3]q]}]
ports: [{name: tls, port: %[4]s}]
`, name, port, host, p)
}

// liveCBOMs serves a LiveCBOM whose only caller is pod <namespace>/client.
func liveCBOMs() http.Handler {
	mux := http.NewServeMux()
	const root = "/apis/agility.valence.isochore.github.io/v1alpha1"
	reply := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("GET "+root, func(w http.ResponseWriter, _ *http.Request) {
		reply(w, metav1.APIResourceList{
			TypeMeta: metav1.TypeMeta{Kind: "APIResourceList", APIVersion: "v1"}, GroupVersion: "agility.valence.isochore.github.io/v1alpha1",
			APIResources: []metav1.APIResource{{Name: "livecboms", Kind: "LiveCBOM", Namespaced: true, Verbs: metav1.Verbs{"get"}}},
		})
	})
	mux.HandleFunc("GET "+root+"/namespaces/{ns}/livecboms/{name}", func(w http.ResponseWriter, r *http.Request) {
		reply(w, map[string]any{
			"apiVersion": "agility.valence.isochore.github.io/v1alpha1", "kind": "LiveCBOM", "metadata": map[string]any{"namespace": r.PathValue("ns"), "name": r.PathValue("name")},
			"bom": map[string]any{"components": []any{map[string]any{"properties": []any{
				map[string]any{"name": "valence:role", "value": "server"}, map[string]any{"name": "valence:edge:peer", "value": r.PathValue("ns") + "/client"},
			}}}},
		})
	})
	return mux
}

func alphaWorkload(f alphaFeature, peer string) string {
	return fmt.Sprintf(`apiVersion: v1
kind: Namespace
metadata: {name: %[1]s}
---
apiVersion: reference-ca.valence.isochore.github.io/v1alpha1
kind: ReferenceClusterIssuer
metadata: {name: %[1]s}
spec: %[2]s
---
apiVersion: cert-manager.io/v1
kind: Certificate
metadata: {name: classical-ca, namespace: %[1]s}
spec:
  isCA: true
  commonName: classical CA
  secretName: classical-ca
  privateKey: {algorithm: ECDSA, size: 256}
  issuerRef: {name: valence-selfsigned, kind: ClusterIssuer, group: cert-manager.io}
---
apiVersion: cert-manager.io/v1
kind: Issuer
metadata: {name: classical-ca, namespace: %[1]s}
spec: {ca: {secretName: classical-ca}}
---
apiVersion: v1
kind: Service
metadata: {name: web, namespace: %[1]s}
spec: {selector: {app: web}, ports: [{port: 8443}]}
---
# The test scales up after the policy selects the pods, so that the webhook configures them.
apiVersion: apps/v1
kind: Deployment
metadata: {name: web, namespace: %[1]s}
spec:
  replicas: 0
  selector: {matchLabels: {app: web}}
  template:
    metadata: {labels: {app: web}}
    spec:
      terminationGracePeriodSeconds: 1
      containers:
      - name: server
        image: %[3]s
        imagePullPolicy: Never
        args: [serve, --tls, %[1]s, --listen, "0.0.0.0:8443", --credentials, /var/run/valence/credentials/%[4]s, --fallback, /var/run/valence/credentials/tls.crt, --key, /var/run/valence/credentials/tls.key]
        readinessProbe: {tcpSocket: {port: 8443}}
---
apiVersion: v1
kind: Pod
metadata: {name: client, namespace: %[1]s}
spec:
  restartPolicy: Never
  terminationGracePeriodSeconds: 1
  containers:
  - name: client
    image: %[3]s
    imagePullPolicy: Never
    args: [connect, --tls, %[1]s, --addr, "web.%[1]s.svc:8443", --server-name, web.%[1]s.svc, --trust-bundle, /classical/ca.crt, --trust-bundle, /trust/bundle.pem, --repeat, "1000000", --interval-ms, "300"]
    volumeMounts: [{name: classical, mountPath: /classical, readOnly: true}, {name: trust, mountPath: /trust, readOnly: true}]
  volumes:
  - {name: classical, secret: {secretName: classical-ca, items: [{key: ca.crt, path: ca.crt}]}}
  - name: trust
    projected:
      sources:
      - clusterTrustBundle: {signerName: valence.isochore.github.io/workload, labelSelector: {matchLabels: {valence.isochore.github.io/policy-namespace: %[1]s}}, path: bundle.pem, optional: true}
`, f.name, f.issuer, peer, f.credentials)
}

// handshakes counts the handshakes of the caller at address caller on the server pods, by cohort. It
// reads each log line once. The kubelet also connects, for the TCP readiness probe, and sends no ClientHello.
type handshakes struct {
	k      kube
	caller string
	seen   map[string]int
}

func (h *handshakes) read(t *testing.T, c client.Client, ns string) (base, canary *agilityv1.CohortCounts) {
	t.Helper()
	base, canary = &agilityv1.CohortCounts{}, &agilityv1.CohortCounts{}
	var pods corev1.PodList
	if err := c.List(context.Background(), &pods, client.InNamespace(ns), client.MatchingLabels{"app": "web"}); err != nil {
		t.Fatal(err)
	}
	for _, p := range pods.Items {
		if p.Status.Phase != corev1.PodRunning {
			continue
		}
		lines, err := h.k.lines(ns, p.Name)
		if err != nil {
			continue // the pod is gone or starts
		}
		cohort := base
		if p.Labels[rollout.LabelCohort] == "canary" {
			cohort = canary
		}
		for _, l := range lines[min(h.seen[p.Name], len(lines)):] {
			group, _ := l["group"].(string)
			switch {
			case l["event"] != "handshake" || !strings.HasPrefix(fmt.Sprint(l["peer"]), h.caller+":"):
			case l["ok"] == true:
				cohort.Handshakes++
				// The callers are reference peers, which always offer X25519MLKEM768.
				cohort.HybridOffered++
				if strings.Contains(group, "MLKEM") {
					cohort.HybridNegotiated++
				}
			default:
				cohort.Handshakes++
				cohort.Failures++
			}
		}
		h.seen[p.Name] = len(lines)
	}
	return base, canary
}

func (k kube) lines(ns, pod string) ([]map[string]any, error) {
	cmd := exec.Command("kubectl", "-n", ns, "logs", pod)
	cmd.Env = append(os.Environ(), "KUBECONFIG="+k.kubeconfig)
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	var lines []map[string]any
	for l := range strings.Lines(string(out)) {
		var v map[string]any
		if json.Unmarshal([]byte(l), &v) == nil {
			lines = append(lines, v)
		}
	}
	return lines, nil
}

func alphaRollout(t *testing.T, k kube, c client.Client, engine *testenv.Engine, f alphaFeature) {
	ctx := context.Background()
	key := types.NamespacedName{Namespace: f.name, Name: "web"}
	k.apply(alphaWorkload(f, image(t, "REFERENCE_PEER_IMAGE")))
	p := &v1alpha1.CryptoMigrationPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: key.Namespace, Name: key.Name},
		Spec: v1alpha1.CryptoMigrationPolicySpec{
			WorkloadSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}},
			TargetProfile:    f.profile,
			CredentialBindings: v1alpha1.CredentialBindingsSpec{
				DeliveryMode: rollout.CSI, ClassicalFallbackIssuerRef: &v1alpha1.ExternalIssuerReference{Name: "classical-ca"},
				PqcIssuerRef: &v1alpha1.ExternalIssuerReference{Name: f.name, Kind: "ReferenceClusterIssuer", Group: "reference-ca.valence.isochore.github.io"},
			},
			RolloutStrategy: v1alpha1.CanaryRolloutSpec{
				ExecutionMode: rollout.Replica, CanaryStepsPercent: []int32{50}, StepSoakDuration: metav1.Duration{Duration: 15 * time.Second},
				MinCanarySampleHandshakes: 10, MinBaselineSampleHandshakes: 10, BreakerWindow: metav1.Duration{Duration: time.Minute},
			},
		},
	}
	if err := c.Create(ctx, p); err != nil {
		t.Fatal(err)
	}
	// The engine writes this summary from probe telemetry; the numbers pass check PathMss.
	wcs := &v1alpha1.WorkloadCryptoSummary{
		ObjectMeta: metav1.ObjectMeta{Namespace: f.name, Name: "deployment-web"},
		Spec:       v1alpha1.WorkloadCryptoSummarySpec{WorkloadRef: v1alpha1.WorkloadReference{Group: "apps", Kind: "Deployment", Name: "web"}},
	}
	if err := c.Create(ctx, wcs); err != nil {
		t.Fatal(err)
	}
	wcs.Status = v1alpha1.WorkloadCryptoSummaryStatus{PathMssP1Bytes: 1448, MinObservedPathMssBytes: 1448, CallerEvidence: &v1alpha1.CallerEvidence{Since: metav1.NewTime(time.Now().Add(-48 * time.Hour)), Until: ptr.To(metav1.NewTime(time.Now().AddDate(1, 0, 0))), PeriodSeconds: 86400}}
	if err := c.Status().Update(ctx, wcs); err != nil {
		t.Fatal(err)
	}
	poll(t, 2*time.Minute, "the policy selects its pods", func() (bool, string) {
		err := c.Get(ctx, key, p)
		return err == nil && p.Status.TargetPodSelector != nil, fmt.Sprint(err)
	})
	k.run("-n", f.name, "scale", "deployment/web", "--replicas=2")
	k.run("-n", f.name, "rollout", "status", "deployment/web", "--timeout=300s")

	k.run("-n", f.name, "wait", "pod/client", "--for=condition=Ready", "--timeout=300s")
	h := &handshakes{k: k, caller: k.run("-n", f.name, "get", "pod", "client", "-o", "jsonpath={.status.podIP}"), seen: map[string]int{}}
	var stages []string
	last := time.Now().Truncate(time.Second)
	// until feeds one slice per pass with the handshakes since the last one.
	until := func(what string, timeout time.Duration, done func() bool) {
		t.Helper()
		for end := time.Now().Add(timeout); ; time.Sleep(time.Second) {
			if err := c.Get(ctx, key, p); err != nil {
				t.Fatal(err)
			}
			if s := fmt.Sprintf("%s/%d", p.Status.CurrentStage, p.Status.StepIndex); len(stages) == 0 || stages[len(stages)-1] != s {
				stages = append(stages, s)
				t.Logf("%s: %s at generation %d", f.name, s, p.Status.RolloutGeneration)
			}
			base, canary := h.read(t, c, f.name)
			last = maxTime(last.Add(time.Millisecond), time.Now())
			engine.Send(key, uint64(p.Status.RolloutGeneration), last, base, canary)
			if done() {
				return
			}
			if time.Now().After(end) {
				b, _ := json.MarshalIndent(p.Status, "", " ")
				logs, _ := k.lines(f.name, "client")
				t.Fatalf("timeout: %s; stages %v; last client reports %v; status:\n%s", what, stages, logs[max(0, len(logs)-3):], b)
			}
		}
	}
	condition := func(typ, reason string) bool {
		c := meta.FindStatusCondition(p.Status.Conditions, typ)
		return c != nil && c.Reason == reason
	}
	if f.name == "composite" {
		until("the cert-manager webhook rejects the composite CSR", 5*time.Minute, func() bool {
			return p.Status.CurrentStage == rollout.PreFlight && condition("PreFlightCertificateIssuance", "CompositeRequestRejected")
		})
		t.Logf("composite: %s", meta.FindStatusCondition(p.Status.Conditions, "PreFlightCertificateIssuance").Message)
		k.run("label", "namespace", f.name, "cert-manager.io/disable-validation=true")
	}

	var reports []map[string]any
	client := func(match func(map[string]any) bool) func() bool {
		return func() bool {
			lines, err := k.lines(f.name, "client")
			if err != nil {
				return false
			}
			i := slices.IndexFunc(lines[max(0, len(lines)-40):], func(l map[string]any) bool { return l["ok"] == true && match(l) })
			if i >= 0 {
				reports = append(reports, lines[max(0, len(lines)-40)+i])
			}
			return i >= 0
		}
	}
	until("PurePQCCanary", 20*time.Minute, func() bool { return p.Status.CurrentStage == rollout.PurePQCCanary })
	for _, typ := range []string{"CredentialDelivery", "CertificateIssuance", "TrustAnchors", "KeyUsage", "CredentialReload", "FeatureGates"} {
		if c := meta.FindStatusCondition(p.Status.Conditions, "PreFlight"+typ); c == nil || c.Status != "True" {
			t.Errorf("PreFlight%s %+v", typ, c)
		}
	}
	until("the terminal stage", 10*time.Minute, func() bool {
		return p.Status.CurrentStage == rollout.PurePQCEnforced && condition(rollout.CondProgressing, rollout.ReasonComplete)
	})
	until("a handshake with the compact form of the new certificate", 5*time.Minute, client(func(l map[string]any) bool { return l["leafKey"] == f.leafKey && f.compact(l) }))
	b, _ := json.Marshal(reports[len(reports)-1])
	t.Logf("%s: the client reports %s", f.name, b)
	if p.Status.Breaker.State != rollout.Closed || slices.Contains(stages, "RolledBack/0") {
		t.Errorf("stages %v breaker %+v", stages, p.Status.Breaker)
	}

	// No handshake of the caller failed since the canary certificates appeared, and it saw both certificates.
	lines, err := k.lines(f.name, "client")
	if err != nil {
		t.Fatal(err)
	}
	first := slices.IndexFunc(lines, func(l map[string]any) bool { return l["leafKey"] == f.leafKey })
	failed := map[string]int{}
	classical := 0
	for i, l := range lines {
		if l["ok"] != true && i > first {
			failed[fmt.Sprint(l["error"])]++
		}
		if l["leafKey"] == oidECKey {
			classical++
		}
	}
	t.Logf("%s: %d reports, %d with the classical certificate, failures after the first PQC certificate: %v", f.name, len(lines), classical, failed)
	for e := range failed {
		if !strings.Contains(e, "connect to") { // a pod of the enforcement restart that already stopped
			t.Errorf("a handshake failed during the rollout: %s", e)
		}
	}

	// The trust bundle follows the issuer after the rollout.
	bundle := func() string {
		var ctb certificatesv1.ClusterTrustBundle
		if err := c.Get(ctx, types.NamespacedName{Name: rollout.TrustBundleName(p)}, &ctb); err != nil {
			t.Fatal(err)
		}
		return ctb.Spec.TrustBundle
	}
	if f.name != "composite" {
		n := strings.Count(bundle(), "BEGIN CERTIFICATE")
		if f.name == "tai" {
			k.run("patch", "referenceclusterissuer", "tai", "--type=merge", "-p", `{"spec":{"intermediateGeneration":2}}`)
		} else { // the CA allocates a landmark only after a new issuance
			k.run("-n", f.name, "rollout", "restart", "deployment/web")
		}
		until("the bundle follows the issuer", 3*time.Minute, func() bool { return strings.Count(bundle(), "BEGIN CERTIFICATE") > n })
		t.Logf("%s: the trust bundle grew from %d certificates to %d", f.name, n, strings.Count(bundle(), "BEGIN CERTIFICATE"))
	}
}

func maxTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}
