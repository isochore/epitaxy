// SPDX-License-Identifier: Apache-2.0

//go:build kind

// The kind test (make test-admission-kind) runs the admission parts in a real
// Kubernetes 1.37 cluster: the kubelet requests pod certificates from the
// signer, a full serving certificate rotation runs while LiveCBOM requests
// continue, the cluster stays usable with the operator scaled to zero, and the
// injected runtime groups change what real OpenSSL, JDK and Go servers negotiate.
package admission_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/isochore/epitaxy/internal/testenv"
)

const kindNodeImage = "kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5"

var certManagerRelease = struct{ url, sha string }{
	"https://github.com/cert-manager/cert-manager/releases/download/v1.22.0/cert-manager.yaml", "31988d40b809e2a07393c3fbcb954601bc262fb50e2c6bfb394f8acf57a348fd",
}

type kind struct {
	t          *testing.T
	name       string
	kubeconfig string
}

func (k *kind) try(args ...string) (string, error) {
	cmd := exec.Command("kubectl", args...)
	cmd.Env = append(os.Environ(), "KUBECONFIG="+k.kubeconfig)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (k *kind) run(args ...string) string {
	k.t.Helper()
	out, err := k.try(args...)
	if err != nil {
		k.t.Fatalf("kubectl %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return out
}

// apply applies a manifest from stdin, and retries while webhooks that start after their CRDs are not ready.
func (k *kind) apply(manifest string) {
	k.t.Helper()
	eventually(k.t, 3*time.Minute, func() error {
		cmd := exec.Command("kubectl", "apply", "-f", "-")
		cmd.Env = append(os.Environ(), "KUBECONFIG="+k.kubeconfig)
		cmd.Stdin = strings.NewReader(manifest)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("%w: %s", err, out)
		}
		return nil
	})
}

func (k *kind) json(args ...string) map[string]any {
	k.t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(k.run(append(args, "-o", "json")...)), &m); err != nil {
		k.t.Fatal(err)
	}
	return m
}

func getenv(t *testing.T, name string) string {
	t.Helper()
	v := os.Getenv(name)
	if v == "" {
		t.Fatalf("%s is not set; run make test-admission-kind", name)
	}
	return v
}

func readFile(t *testing.T, parts ...string) string {
	t.Helper()
	b, err := os.ReadFile(repoFile(parts...))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func setupKind(t *testing.T) *kind {
	k := &kind{t: t, name: getenv(t, "ADMISSION_KIND_CLUSTER"), kubeconfig: filepath.Join(t.TempDir(), "kubeconfig")}
	clusters, _ := exec.Command("kind", "get", "clusters").Output()
	if !strings.Contains(string(clusters), k.name+"\n") {
		if out, err := exec.Command("kind", "create", "cluster", "--name", k.name, "--image", kindNodeImage, "--wait", "180s").CombinedOutput(); err != nil {
			t.Fatalf("kind create cluster: %v\n%s", err, out)
		}
	}
	if os.Getenv("EPITAXY_KEEP_KIND") == "" {
		t.Cleanup(func() { _ = exec.Command("kind", "delete", "cluster", "--name", k.name).Run() })
	}
	cfg, err := exec.Command("kind", "get", "kubeconfig", "--name", k.name).Output()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(k.kubeconfig, cfg, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, img := range []string{getenv(t, "OPERATOR_IMAGE"), getenv(t, "APISERVER_IMAGE"), getenv(t, "OPENSSL_IMAGE"), getenv(t, "TLSPEER_IMAGE")} {
		if out, err := exec.Command("kind", "load", "docker-image", img, "--name", k.name).CombinedOutput(); err != nil {
			t.Fatalf("kind load %s: %v\n%s", img, err, out)
		}
	}
	cm, err := testenv.Download(certManagerRelease.url, certManagerRelease.sha)
	if err != nil {
		t.Fatal(err)
	}
	k.run("apply", "--server-side", "-f", cm)
	k.run("-n", "cert-manager", "wait", "--for=condition=Available", "deployment", "--all", "--timeout=300s")
	// The API server rejects the webhook certificate until cainjector writes the CA.
	k.run("wait", "--for=jsonpath={.webhooks[0].clientConfig.caBundle}", "--timeout=180s",
		"mutatingwebhookconfiguration/cert-manager-webhook", "validatingwebhookconfiguration/cert-manager-webhook")
	k.run("apply", "-f", repoFile("config", "crd"))
	k.apply("apiVersion: v1\nkind: Namespace\nmetadata: {name: epitaxy-system}\n")
	k.apply(readFile(t, "config", "rbac", "role.yaml"))
	k.apply(readFile(t, "internal", "admission", "testdata", "kind", "operator.yaml"))
	k.apply(readFile(t, "config", "samples", "emergency-bypass.yaml"))
	k.apply(readFile(t, "config", "samples", "operator-limits.yaml"))
	webhooks, err := testenv.WebhookManifest("--set=webhooks.sunset.failurePolicy=Fail")
	if err != nil {
		t.Fatal(err)
	}
	k.apply(webhooks)

	// epitaxy-apiserver with one replica and a signing key that verifies nothing: the test needs the aggregation path only.
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(key.Public())
	pub := filepath.Join(t.TempDir(), "cosign.pub")
	if err := os.WriteFile(pub, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	k.run("-n", "epitaxy-system", "create", "configmap", "epitaxy-cbom-signing-pub", "--from-file=cosign.pub="+pub)
	k.apply(readFile(t, "config", "apiserver", "rbac.yaml"))
	dep := readFile(t, "config", "apiserver", "deployment.yaml")
	dep = strings.Replace(strings.Replace(dep, "image: epitaxy-apiserver:dev", "image: "+getenv(t, "APISERVER_IMAGE"), 1), "replicas: 2", "replicas: 1", 1)
	k.apply(dep)
	k.run("-n", "epitaxy-system", "wait", "--for=condition=Available", "deployment/epitaxy-operator", "--timeout=300s")
	eventually(t, 5*time.Minute, func() error {
		if out, err := k.try("get", "livecboms", "-A"); err != nil {
			return fmt.Errorf("%w: %s", err, out)
		}
		return nil
	})
	k.run("-n", "epitaxy-system", "wait", "--for=condition=Available", "deployment/epitaxy-apiserver", "--timeout=300s")
	// One summary, so the LiveCBOM list has a row.
	k.apply(`apiVersion: epitaxy.isochore.github.io/v1alpha1
kind: WorkloadCryptoSummary
metadata: {name: deployment-demo, namespace: default}
spec: {workloadRef: {group: apps, kind: Deployment, name: demo}}
`)
	// Without a CBOM reference the API server lists no LiveCBOM for the summary.
	k.run("-n", "default", "patch", "wcs", "deployment-demo", "--subresource=status", "--type=merge", "-p",
		`{"status":{"minObservedKemQuantumLevel":0,"minObservedSignatureQuantumLevel":0,"latestCbomDigest":"sha256:`+strings.Repeat("0", 64)+`","latestCbomOciUri":"registry.invalid/cbom@sha256:`+strings.Repeat("0", 64)+`"}}`)
	return k
}

func policyYAML(ns, name string, groups ...string) string {
	g := ""
	if len(groups) > 0 {
		g = "\n    preferredTlsGroups: [" + strings.Join(groups, ", ") + "]"
	}
	return fmt.Sprintf(`apiVersion: epitaxy.isochore.github.io/v1alpha1
kind: CryptoMigrationPolicy
metadata: {name: %[2]s, namespace: %[1]s}
spec:
  workloadSelector: {matchLabels: {app: %[2]s}}
  targetProfile:
    targetSignatureAlgorithm: ML-DSA-65%[3]s
  rolloutStrategy: {executionMode: ReplicaCanary}
  credentialBindings:
    deliveryMode: ControlPlanePodCertificateRequest
    classicalFallbackIssuerRef: {name: pcr-ca, kind: ClusterIssuer, group: cert-manager.io}
    pqcIssuerRef: {name: pcr-ca, kind: ClusterIssuer, group: cert-manager.io}
`, ns, name, g)
}

// waitSelected waits until the rollout core resolved the policy, so the webhook selects its pods.
func (k *kind) waitSelected(ns, name string) {
	k.t.Helper()
	eventually(k.t, 2*time.Minute, func() error {
		out, err := k.try("-n", ns, "get", "cmp", name, "-o", "jsonpath={.status.targetPodSelector}")
		if err != nil || out == "" {
			return fmt.Errorf("policy %s/%s has no targetPodSelector yet: %w %s", ns, name, err, out)
		}
		return nil
	})
}

func parseChain(t *testing.T, s string) []*x509.Certificate {
	t.Helper()
	var out []*x509.Certificate
	for rest := []byte(s); ; {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			return out
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, c)
	}
}

// requests returns the PodCertificateRequests of a pod.
func (k *kind) requests(ns, pod string) []map[string]any {
	k.t.Helper()
	var out []map[string]any
	for _, it := range k.json("-n", ns, "get", "podcertificaterequests")["items"].([]any) {
		m := it.(map[string]any)
		if m["spec"].(map[string]any)["podName"] == pod {
			out = append(out, m)
		}
	}
	return out
}

func podName(k *kind, ns, app string) string {
	return strings.TrimSpace(k.run("-n", ns, "get", "pod", "-l", "app="+app, "--field-selector=status.phase=Running", "-o", "jsonpath={.items[0].metadata.name}"))
}

func TestKind(t *testing.T) {
	k := setupKind(t)

	// The renewal test needs two thirds of one hour, so its pod starts first.
	k.apply(readFile(t, "internal", "admission", "testdata", "kind", "pki.yaml"))
	for _, app := range []string{"pcrapp", "renew"} {
		k.apply(policyYAML("pki", app))
		k.waitSelected("pki", app)
		k.run("-n", "pki", "scale", "deployment", app, "--replicas=1")
	}
	k.run("-n", "pki", "wait", "--for=condition=Ready", "pod", "-l", "app in (pcrapp,renew)", "--timeout=300s")
	renewPod := podName(k, "pki", "renew")
	first := parseChain(t, k.run("-n", "pki", "exec", renewPod, "--", "cat", "/creds/tls.crt"))[0]
	var refreshAt time.Time
	for _, r := range k.requests("pki", renewPod) {
		st := r["status"].(map[string]any)
		if b, ok := st["beginRefreshAt"].(string); ok {
			refreshAt, _ = time.Parse(time.RFC3339, b)
			t.Logf("renew: notBefore %v, beginRefreshAt %v, notAfter %v", st["notBefore"], b, st["notAfter"])
		}
	}
	if refreshAt.IsZero() {
		t.Fatal("no issued PodCertificateRequest for the renew pod")
	}

	t.Run("PodCertificate", func(t *testing.T) { kindPodCertificate(t, k) })
	t.Run("Runtimes", func(t *testing.T) { kindRuntimes(t, k) })
	t.Run("ServingRotation", func(t *testing.T) { kindRotation(t, k) })
	t.Run("OperatorScaledToZero", func(t *testing.T) { kindScaledToZero(t, k) })
	t.Run("Renewal", func(t *testing.T) {
		wait := time.Until(refreshAt) + 3*time.Minute
		t.Logf("waiting %s for the kubelet to refresh at %s", wait.Round(time.Second), refreshAt.Format(time.RFC3339))
		time.Sleep(max(wait, 0))
		eventually(t, 5*time.Minute, func() error {
			now := parseChain(t, k.run("-n", "pki", "exec", renewPod, "--", "cat", "/creds/tls.crt"))[0]
			if now.SerialNumber.Cmp(first.SerialNumber) == 0 {
				return fmt.Errorf("the pod still has the first certificate")
			}
			if now.NotBefore.Before(refreshAt.Add(-time.Minute)) {
				return fmt.Errorf("the new certificate starts at %s, before beginRefreshAt %s", now.NotBefore, refreshAt)
			}
			t.Logf("renewed: serial %s, notBefore %s", now.SerialNumber, now.NotBefore)
			return nil
		})
	})
}

func kindPodCertificate(t *testing.T, k *kind) {
	pod := podName(k, "pki", "pcrapp")
	vol := k.run("-n", "pki", "get", "pod", pod, "-o", "jsonpath={.spec.volumes[?(@.name=='epitaxy-credentials')].projected.sources[0].podCertificate}")
	if !strings.Contains(vol, `"keyType":"ECDSAP256"`) || !strings.Contains(vol, "epitaxy.isochore.github.io/workload") {
		t.Fatalf("injected podCertificate source %s", vol)
	}
	chain := parseChain(t, k.run("-n", "pki", "exec", pod, "--", "cat", "/var/run/epitaxy/credentials/tls.crt"))
	if len(chain) < 2 {
		t.Fatalf("chain has %d certificates", len(chain))
	}
	leaf := chain[0]
	if len(leaf.URIs) != 1 || leaf.URIs[0].String() != "spiffe://cluster.local/ns/pki/sa/app" || strings.Join(leaf.DNSNames, ",") != "pcrapp.pki.svc,pcrapp.pki.svc.cluster.local" {
		t.Errorf("leaf names %v %v", leaf.URIs, leaf.DNSNames)
	}
	if d := leaf.NotAfter.Sub(leaf.NotBefore); d != 24*time.Hour {
		t.Errorf("leaf lifetime %s, want 24h (maxExpirationSeconds default 86400)", d)
	}
	k.run("-n", "pki", "wait", "--for=condition=Ready", "pod/verifier", "--timeout=180s")
	roots, inter := x509.NewCertPool(), x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(k.run("-n", "pki", "exec", "verifier", "--", "cat", "/trust/ca.crt"))) {
		t.Fatal("the ClusterTrustBundle projection of the verifier pod is empty")
	}
	for _, c := range chain[1:] {
		inter.AddCert(c)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
		t.Fatalf("the chain does not verify against the trust bundle of another pod: %v", err)
	}
	eventually(t, 2*time.Minute, func() error {
		for _, r := range k.requests("pki", "stranger") {
			for _, c := range r["status"].(map[string]any)["conditions"].([]any) {
				m := c.(map[string]any)
				if m["type"] == "Denied" && m["reason"] == "NotSelected" {
					t.Logf("stranger: Denied %s: %s", m["reason"], m["message"])
					return nil
				}
			}
		}
		return fmt.Errorf("no Denied request for the stranger pod")
	})
	if phase := k.run("-n", "pki", "get", "pod", "stranger", "-o", "jsonpath={.status.phase}"); phase == "Running" {
		t.Error("the stranger pod runs without a certificate")
	}
}

func kindRuntimes(t *testing.T, k *kind) {
	k.run("create", "namespace", "rt")
	k.run("-n", "rt", "create", "configmap", "jdk-server", "--from-file=Server.java="+repoFile("internal", "admission", "testdata", "kind", "jdk", "Server.java"))
	m := strings.ReplaceAll(readFile(t, "internal", "admission", "testdata", "kind", "runtimes.yaml"), "JDK_IMAGE", getenv(t, "JDK_IMAGE"))
	k.apply(m)
	apps := []string{"openssl", "jdk", "golang"}
	for _, app := range apps {
		k.apply(policyYAML("rt", app, "SecP384r1MLKEM1024", "MLKEM1024"))
		k.waitSelected("rt", app)
	}
	// Stand in for the soaked HybridCanary steps: the rollout core enters
	// HybridEnforced, restarts the Deployments, and the webhook injects the new pods.
	now := time.Now().UTC().Format(time.RFC3339)
	for _, app := range apps {
		k.run("-n", "rt", "patch", "cmp", app, "--subresource=status", "--type=merge",
			"-p", `{"status":{"currentStage":"HybridEnforced","stepIndex":0,"stageEnteredAt":"`+now+`"}}`)
	}
	for _, app := range apps {
		eventually(t, 5*time.Minute, func() error {
			out, err := k.try("-n", "rt", "get", "pod", "-l", "app="+app, "-o", `jsonpath={range .items[*]}{.metadata.annotations.epitaxy\.isochore\.github\.io/injected} {.status.phase} {.metadata.labels.epitaxy\.isochore\.github\.io/cohort}{"\n"}{end}`)
			lines := strings.Fields(strings.TrimSpace(out))
			if err != nil {
				return fmt.Errorf("pods of %s: %w: %s", app, err, out)
			}
			if len(lines) != 3 || lines[1] != "Running" || lines[2] != "canary" {
				return fmt.Errorf("pods of %s: %q, want one injected canary pod", app, out)
			}
			return nil
		})
	}
	k.run("-n", "rt", "wait", "--for=condition=Ready", "pod", "--all", "--timeout=300s")
	node := k.name + "-control-plane"
	if out, err := exec.Command("docker", "cp", getenv(t, "TLSPEER_BIN"), node+":/tlspeer").CombinedOutput(); err != nil {
		t.Fatalf("docker cp: %v\n%s", err, out)
	}
	dial := func(ip, groups string) string {
		args := []string{"exec", node, "/tlspeer", "dial", "-addr", ip + ":8443"}
		if groups != "" {
			args = append(args, "-groups", groups)
		}
		out, _ := exec.Command("docker", args...).CombinedOutput()
		return strings.TrimSpace(string(out))
	}
	ip := func(sel string) string {
		return strings.TrimSpace(k.run("-n", "rt", "get", "pod", sel, "-o", "jsonpath={.status.podIP}"))
	}
	// The group that only the injection enables: SecP384r1MLKEM1024 is not a default of OpenSSL 3.5 or JDK 27, and Go offers MLKEM1024 only when listed.
	target := map[string]string{"openssl": "SecP384r1MLKEM1024", "jdk": "SecP384r1MLKEM1024", "golang": "MLKEM1024"}
	for _, app := range apps {
		injected := ip(podName(k, "rt", app))
		plain := ip(app + "-plain")
		eventually(t, 2*time.Minute, func() error {
			if out := dial(injected, ""); !strings.HasPrefix(out, "group") {
				return fmt.Errorf("%s is not serving yet: %s", app, out)
			}
			return nil
		})
		eventually(t, 2*time.Minute, func() error {
			if out := dial(plain, ""); !strings.HasPrefix(out, "group") {
				return fmt.Errorf("%s-plain is not serving yet: %s", app, out)
			}
			return nil
		})
		res := map[string]string{
			"injected, " + target[app] + " only": dial(injected, target[app]),
			"plain, " + target[app] + " only":    dial(plain, target[app]),
			"injected, Go default client":        dial(injected, ""),
			"plain, Go default client":           dial(plain, ""),
		}
		for c, r := range res {
			t.Logf("%s %s: %s", app, c, r)
		}
		if got := res["injected, "+target[app]+" only"]; got != "group "+target[app] {
			t.Errorf("%s after injection: %s, want group %s", app, got, target[app])
		}
		if got := res["plain, "+target[app]+" only"]; strings.HasPrefix(got, "group") {
			t.Errorf("%s without injection negotiated %s; the test does not prove an effect", app, got)
		}
	}
	envOut := k.run("-n", "rt", "get", "pod", "-l", "serves=tls", "-o", `jsonpath={range .items[*]}{.metadata.name}: {.spec.containers[0].env}{"\n"}{end}`)
	t.Logf("injected environment:\n%s", envOut)
}

// kindRotation replaces the internal CA and checks that the webhooks and the
// LiveCBOM API answer during the whole rotation.
func kindRotation(t *testing.T, k *kind) {
	k.apply(`apiVersion: epitaxy.isochore.github.io/v1alpha1
kind: CryptoSunsetRule
metadata: {name: kind-probe}
spec:
  match: [{algorithmClasses: [RSA]}]
  action: Deny
  source: kind test probe
  confirmed: true
`)
	probeCert := func(i int) string {
		return fmt.Sprintf(`apiVersion: cert-manager.io/v1
kind: Certificate
metadata: {name: probe-%d, namespace: default}
spec: {secretName: probe, dnsNames: [a.example], privateKey: {algorithm: RSA}, issuerRef: {name: x}}
`, i)
	}
	create := func(manifest string) error {
		cmd := exec.Command("kubectl", "create", "-f", "-")
		cmd.Env = append(os.Environ(), "KUBECONFIG="+k.kubeconfig)
		cmd.Stdin = strings.NewReader(manifest)
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("%w: %s", err, out)
		}
		return nil
	}
	eventually(t, time.Minute, func() error {
		if err := create(probeCert(0)); err == nil || !strings.Contains(err.Error(), "kind-probe") {
			return fmt.Errorf("the rule does not deny yet: %w", err)
		}
		return nil
	})
	caOf := func() string {
		return k.run("-n", "epitaxy-system", "get", "secret", "epitaxy-operator-webhook-tls", "-o", "jsonpath={.data.ca\\.crt}")
	}
	oldCA := caOf()
	webhook := []string{"get", "validatingwebhookconfiguration", "epitaxy-sunset", "-o", "jsonpath={.webhooks[0].clientConfig.caBundle}"}
	bundle := []string{"-n", "epitaxy-system", "get", "secret", "epitaxy-serving-ca", "-o", "jsonpath={.data.ca\\.crt}"}
	holdsOldCA := func(in []string) bool {
		var pems [2][]byte
		for i, s := range []string{k.run(in...), oldCA} {
			var err error
			if pems[i], err = base64.StdEncoding.DecodeString(s); err != nil {
				t.Fatal(err)
			}
		}
		return bytes.Contains(pems[0], bytes.TrimSpace(pems[1]))
	}

	var stop atomic.Bool
	var mu sync.Mutex
	var failures []string
	var checks int
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 1; !stop.Load(); i++ {
			out, errList := k.try("get", "livecboms", "-A")
			if errList == nil && !strings.Contains(out, "deployment-demo") {
				errList = fmt.Errorf("no row for deployment-demo: %s", out)
			}
			errHook := create(probeCert(i))
			mu.Lock()
			checks++
			if errList != nil {
				failures = append(failures, "kubectl get livecboms: "+errList.Error())
			}
			if errHook == nil || !strings.Contains(errHook.Error(), "kind-probe") {
				failures = append(failures, fmt.Sprintf("webhook: %v", errHook))
			}
			mu.Unlock()
			time.Sleep(time.Second)
		}
	}()
	start := time.Now()
	k.run("-n", "epitaxy-system", "delete", "secret", "epitaxy-internal-ca")
	eventually(t, 10*time.Minute, func() error {
		if caOf() == oldCA {
			return fmt.Errorf("the servers still use the old CA")
		}
		return nil
	})
	t.Logf("servers moved to the new CA after %s", time.Since(start).Round(time.Second))
	if !holdsOldCA(webhook) {
		t.Errorf("the caBundle lost the old CA while the servers moved")
	}
	eventually(t, 6*time.Minute, func() error {
		if holdsOldCA(bundle) {
			return fmt.Errorf("the old CA is still in Secret epitaxy-serving-ca")
		}
		return nil
	})
	if !holdsOldCA(webhook) {
		t.Errorf("cert-manager removed a CA that is still valid; the documentation says that it does not")
	}
	t.Logf("old CA removed from the Secret after %s", time.Since(start).Round(time.Second))
	// The apiserver reloads its mounted Secret; keep probing after the old CA is gone.
	time.Sleep(90 * time.Second)
	stop.Store(true)
	<-done
	mu.Lock()
	defer mu.Unlock()
	t.Logf("%d probes of kubectl get livecboms and of the sunset webhook", checks)
	if len(failures) > 0 {
		t.Fatalf("%d failures during the rotation, first: %s", len(failures), failures[0])
	}
	t.Log(k.run("get", "livecboms", "-A"))
}

func kindScaledToZero(t *testing.T, k *kind) {
	k.run("-n", "epitaxy-system", "scale", "deployment", "epitaxy-operator", "--replicas=0")
	k.run("-n", "epitaxy-system", "wait", "--for=delete", "pod", "-l", "app.kubernetes.io/name=epitaxy-operator", "--timeout=120s")
	t.Cleanup(func() {
		k.run("-n", "epitaxy-system", "scale", "deployment", "epitaxy-operator", "--replicas=1")
		k.run("-n", "epitaxy-system", "wait", "--for=condition=Available", "deployment/epitaxy-operator", "--timeout=180s")
	})
	for _, ns := range []string{"kube-system", "default"} {
		start := time.Now()
		k.run("-n", ns, "run", "zero-"+ns, "--image=docker.io/library/busybox:1.38.0", "--restart=Never", "--command", "--", "true")
		t.Logf("pod in %s created in %s with the operator scaled to zero", ns, time.Since(start).Round(time.Millisecond))
		k.run("-n", ns, "delete", "pod", "zero-"+ns, "--wait=false")
	}
	// The operator Deployment stays writable, so it can come back.
	k.run("-n", "epitaxy-system", "annotate", "deployment", "epitaxy-operator", "epitaxy.test/touched=yes", "--overwrite")
	if out, err := k.try("-n", "default", "create", "deployment", "zero", "--image=docker.io/library/busybox:1.38.0"); err == nil {
		t.Errorf("failurePolicy Fail: a Deployment outside the protected namespaces must wait for the operator, got %s", out)
	} else {
		t.Logf("failurePolicy Fail, Deployment in default: %s", strings.TrimSpace(out))
	}
}
