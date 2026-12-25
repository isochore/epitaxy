// SPDX-License-Identifier: Apache-2.0

//go:build kind

// The kind test runs against a cluster with the real aggregation layer and
// the epitaxy-apiserver image loaded. make test-apiserver-kind creates both.
package apiserver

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
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"golang.org/x/crypto/bcrypt"
)

const (
	registryHost = "registry.epitaxy-e2e.svc:5000"
	registryPort = "30500"
	pullUser     = "epitaxy-pull"
)

func kubectl(stdin string, args ...string) (string, error) {
	cmd := exec.Command("kubectl", args...)
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func mustKubectl(t *testing.T, stdin string, args ...string) string {
	t.Helper()
	out, err := kubectl(stdin, args...)
	if err != nil {
		t.Fatalf("kubectl %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return out
}

// eventually polls f until it returns nil or the timeout ends.
func eventually(t *testing.T, timeout time.Duration, f func() error) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		err := f()
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("condition not met after %v: %v", timeout, err)
		}
		time.Sleep(time.Second)
	}
}

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

func newTestCA(t *testing.T) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "epitaxy-e2e-ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return &testCA{cert: cert, key: key, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

// issue writes a serving certificate and key for hosts into dir.
func (ca *testCA) issue(t *testing.T, dir string, hosts ...string) (certFile, keyFile string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: hosts[0]},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		DNSNames: hosts, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, key.Public(), ca.key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certFile, keyFile = filepath.Join(dir, hosts[0]+".crt"), filepath.Join(dir, hosts[0]+".key")
	writeFile(t, certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	writeFile(t, keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	return certFile, keyFile
}

func writeFile(t *testing.T, path string, b []byte) {
	t.Helper()
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

const registryManifest = `apiVersion: v1
kind: Namespace
metadata:
  name: epitaxy-e2e
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: registry
  namespace: epitaxy-e2e
spec:
  selector:
    matchLabels: {app: registry}
  template:
    metadata:
      labels: {app: registry}
    spec:
      containers:
      - name: registry
        image: registry:3@sha256:5899cc96578f6bebce9d7cf8a910ced5f15b42ca5914544d2552ba8e89cfb92a
        env:
        - {name: REGISTRY_HTTP_TLS_CERTIFICATE, value: /tls/tls.crt}
        - {name: REGISTRY_HTTP_TLS_KEY, value: /tls/tls.key}
        - {name: REGISTRY_AUTH, value: htpasswd}
        - {name: REGISTRY_AUTH_HTPASSWD_REALM, value: epitaxy-e2e}
        - {name: REGISTRY_AUTH_HTPASSWD_PATH, value: /auth/htpasswd}
        ports:
        - containerPort: 5000
        readinessProbe:
          httpGet: {path: /, port: 5000, scheme: HTTPS}
        volumeMounts:
        - {name: tls, mountPath: /tls}
        - {name: auth, mountPath: /auth}
      volumes:
      - name: tls
        secret: {secretName: registry-tls}
      - name: auth
        secret: {secretName: registry-htpasswd}
---
apiVersion: v1
kind: Service
metadata:
  name: registry
  namespace: epitaxy-e2e
spec:
  type: NodePort
  selector: {app: registry}
  ports:
  - {port: 5000, targetPort: 5000, nodePort: ` + registryPort + `}
`

type kindEnv struct {
	roots *x509.CertPool
	pub   publisher
	other publisher
	docs  map[string][]byte
}

func setupKind(t *testing.T) *kindEnv {
	t.Helper()
	t.Cleanup(func() {
		if t.Failed() {
			out, _ := kubectl("", "-n", "epitaxy-system", "describe", "pods")
			logs, _ := kubectl("", "-n", "epitaxy-system", "logs", "-l", "app.kubernetes.io/name=epitaxy-apiserver", "--tail=50", "--prefix")
			all, _ := kubectl("", "get", "pods", "-A", "-o", "wide")
			proxy, _ := kubectl("", "-n", "kube-system", "logs", "-l", "k8s-app=kube-proxy", "--tail=30")
			t.Logf("epitaxy-apiserver pods:\n%s\n%s\nall pods:\n%s\nkube-proxy:\n%s", out, logs, all, proxy)
		}
	})
	dir := t.TempDir()
	ca := newTestCA(t)
	signer, other := ecdsaKey(t), ecdsaKey(t)
	password := rand.Text()

	// Registry with TLS and htpasswd authentication.
	regCert, regKey := ca.issue(t, dir, "registry.epitaxy-e2e.svc", "registry.epitaxy-e2e.svc.cluster.local")
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		t.Fatal(err)
	}
	htpasswd := filepath.Join(dir, "htpasswd")
	writeFile(t, htpasswd, fmt.Appendf(nil, "%s:%s\n", pullUser, hash))
	mustKubectl(t, "", "create", "namespace", "epitaxy-e2e")
	mustKubectl(t, "", "-n", "epitaxy-e2e", "create", "secret", "tls", "registry-tls", "--cert", regCert, "--key", regKey)
	mustKubectl(t, "", "-n", "epitaxy-e2e", "create", "secret", "generic", "registry-htpasswd", "--from-file=htpasswd="+htpasswd)
	mustKubectl(t, registryManifest, "apply", "-f", "-")

	// epitaxy-apiserver with its serving certificate, key, credential and registry CA.
	mustKubectl(t, "", "create", "namespace", "epitaxy-system")
	apiCert, apiKey := ca.issue(t, dir, "epitaxy-apiserver.epitaxy-system.svc")
	keyFile, caFile := filepath.Join(dir, "cosign.pub"), filepath.Join(dir, "ca.crt")
	writeFile(t, keyFile, publicKeyPEM(t, signer))
	writeFile(t, caFile, ca.pem)
	dockerConfig := filepath.Join(dir, ".dockerconfigjson")
	writeFile(t, dockerConfig, fmt.Appendf(nil, `{"auths":{%q:{"auth":%q}}}`, registryHost, base64.StdEncoding.EncodeToString([]byte(pullUser+":"+password))))
	mustKubectl(t, "", "-n", "epitaxy-system", "create", "secret", "tls", "epitaxy-apiserver-tls", "--cert", apiCert, "--key", apiKey)
	mustKubectl(t, "", "-n", "epitaxy-system", "create", "configmap", "epitaxy-cbom-signing-pub", "--from-file=cosign.pub="+keyFile)
	mustKubectl(t, "", "-n", "epitaxy-system", "create", "configmap", "epitaxy-cbom-registry-ca", "--from-file=ca.crt="+caFile)
	mustKubectl(t, "", "-n", "epitaxy-system", "create", "secret", "generic", "epitaxy-cbom-registry-pull",
		"--type=kubernetes.io/dockerconfigjson", "--from-file=.dockerconfigjson="+dockerConfig)
	mustKubectl(t, "", "apply", "-f", filepath.Join("..", "..", "config", "crd"), "-f", filepath.Join("..", "..", "config", "apiserver"))
	mustKubectl(t, "", "patch", "apiservice", "v1alpha1.agility.epitaxy.isochore.github.io", "--type=merge",
		"-p", fmt.Sprintf(`{"spec":{"caBundle":%q}}`, base64.StdEncoding.EncodeToString(ca.pem)))
	mustKubectl(t, "", "-n", "epitaxy-e2e", "rollout", "status", "deployment/registry", "--timeout=180s")
	mustKubectl(t, "", "-n", "epitaxy-system", "rollout", "status", "deployment/epitaxy-apiserver", "--timeout=180s")
	mustKubectl(t, "", "wait", "--for=condition=Available", "apiservice/v1alpha1.agility.epitaxy.isochore.github.io", "--timeout=120s")

	// The publisher reaches the registry through the node port, under the in-cluster name.
	nodeIP := strings.TrimSpace(mustKubectl(t, "", "get", "nodes", "-o", `jsonpath={.items[0].status.addresses[?(@.type=="InternalIP")].address}`))
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(ca.pem)
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort(nodeIP, registryPort))
		},
	}
	// kube-proxy programs the node port after the Service exists.
	eventually(t, 60*time.Second, func() error {
		resp, err := (&http.Client{Transport: tr}).Get("https://" + registryHost + "/v2/")
		if err == nil {
			_ = resp.Body.Close()
		}
		return err
	})
	opts := []remote.Option{remote.WithTransport(tr), remote.WithAuth(&authn.Basic{Username: pullUser, Password: password})}
	return &kindEnv{
		roots: roots,
		pub:   publisher{signer: signer, opts: opts},
		other: publisher{signer: other, opts: opts},
		docs:  map[string][]byte{},
	}
}

// summary creates a WorkloadCryptoSummary for a Deployment and, unless
// publish is nil, a document published with it.
func (e *kindEnv) summary(t *testing.T, ns, workload string, publish func(testing.TB, name.Repository, []byte) artifact) {
	t.Helper()
	if _, err := kubectl("", "get", "namespace", ns); err != nil {
		mustKubectl(t, "", "create", "namespace", ns)
	}
	mustKubectl(t, fmt.Sprintf(`apiVersion: epitaxy.isochore.github.io/v1alpha1
kind: WorkloadCryptoSummary
metadata: {name: deployment-%s, namespace: %s, labels: {app: %s}}
spec: {workloadRef: {group: apps, kind: Deployment, name: %s}}
`, workload, ns, workload, workload), "apply", "-f", "-")
	if publish == nil {
		return
	}
	digest := posture(ns + "/" + workload)
	doc := testDocument(ns, "Deployment", workload, digest)
	repo, err := name.NewRepository(registryHost+"/epitaxy/kind/"+ns+"/deployment-"+workload, name.StrictValidation)
	if err != nil {
		t.Fatal(err)
	}
	a := publish(t, repo, doc)
	mustKubectl(t, "", "-n", ns, "patch", "workloadcryptosummary", "deployment-"+workload, "--subresource=status", "--type=merge",
		"-p", fmt.Sprintf(`{"status":{"minObservedKemQuantumLevel":3,"minObservedSignatureQuantumLevel":0,"latestCbomDigest":%q,"latestCbomOciUri":%q}}`, digest, a.ref.String()))
	e.docs[ns+"/deployment-"+workload] = doc
}

// direct sends a GET with a bearer token to one epitaxy-apiserver pod at addr.
func (e *kindEnv) direct(t *testing.T, addr, token, path string) string {
	t.Helper()
	c := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: e.roots, ServerName: "epitaxy-apiserver.epitaxy-system.svc", MinVersion: tls.VersionTLS12,
	}}}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+addr+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s from %s: %v %d %s", path, addr, err, resp.StatusCode, b)
	}
	return string(b)
}

// portForward forwards a local port to port 6443 of pod and returns the local address.
func portForward(t *testing.T, pod string) string {
	t.Helper()
	cmd := exec.Command("kubectl", "-n", "epitaxy-system", "port-forward", pod, ":6443")
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	sc := bufio.NewScanner(out)
	re := regexp.MustCompile(`Forwarding from (127\.0\.0\.1:\d+)`)
	for sc.Scan() {
		if m := re.FindStringSubmatch(sc.Text()); m != nil {
			go func() {
				for sc.Scan() {
				}
			}()
			return m[1]
		}
	}
	t.Fatalf("port-forward to %s printed no local address: %v", pod, sc.Err())
	return ""
}

func rawPath(ns, name string) string {
	return "/apis/agility.epitaxy.isochore.github.io/v1alpha1/namespaces/" + ns + "/livecboms/" + name
}

func TestKind(t *testing.T) {
	e := setupKind(t)
	e.summary(t, "team-a", "api", e.pub.publish)
	e.summary(t, "team-a", "web", e.pub.publish)
	e.summary(t, "team-a", "pending", nil)
	e.summary(t, "team-b", "api", e.pub.publish)

	t.Run("discovery lists only get and list", func(t *testing.T) {
		out := mustKubectl(t, "", "api-resources", "--api-group=agility.epitaxy.isochore.github.io", "-o", "wide")
		if !regexp.MustCompile(`livecboms\s+agility\.epitaxy\.isochore\.github\.io/v1alpha1\s+true\s+LiveCBOM\s+get,list`).MatchString(out) &&
			!regexp.MustCompile(`livecboms\s.*\[get list\]`).MatchString(out) {
			t.Errorf("api-resources:\n%s", out)
		}
		if out, err := kubectl("", "-n", "team-a", "get", "livecboms", "--watch", "--request-timeout=10s"); err == nil {
			t.Errorf("watch succeeded:\n%s", out)
		}
	})

	t.Run("get table", func(t *testing.T) {
		out := mustKubectl(t, "", "-n", "team-a", "get", "livecboms")
		for _, want := range []string{"NAME", "VERIFIED", "REASON", "DIGEST", "COMPONENTS", "GENERATED", "deployment-api", "Verified", posture("team-a/web")[7:19]} {
			if !strings.Contains(out, want) {
				t.Errorf("table has no %q:\n%s", want, out)
			}
		}
		if strings.Contains(out, "deployment-pending") {
			t.Errorf("table lists the unpublished summary:\n%s", out)
		}
	})

	t.Run("get json serves the published bytes", func(t *testing.T) {
		var obj struct {
			Kind     string                `json:"kind"`
			Metadata struct{ Name string } `json:"metadata"`
			Bom      json.RawMessage       `json:"bom"`
			Status   struct{ Digest, OciUri string }
		}
		if err := json.Unmarshal([]byte(mustKubectl(t, "", "get", "--raw", rawPath("team-a", "deployment-api"))), &obj); err != nil {
			t.Fatal(err)
		}
		if obj.Kind != "LiveCBOM" || obj.Status.Digest != posture("team-a/api") || !bytes.Equal(obj.Bom, e.docs["team-a/deployment-api"]) {
			t.Errorf("got %s %+v with bom %s", obj.Kind, obj.Status, obj.Bom)
		}
		if err := json.Unmarshal([]byte(mustKubectl(t, "", "-n", "team-a", "get", "livecbom", "deployment-api", "-o", "json")), &obj); err != nil || obj.Metadata.Name != "deployment-api" {
			t.Errorf("kubectl get -o json: %v %+v", err, obj)
		}
	})

	t.Run("list across namespaces", func(t *testing.T) {
		out := mustKubectl(t, "", "get", "livecboms", "-A", "-o", "name")
		got := strings.Fields(out)
		if len(got) != 3 {
			t.Errorf("got %v, want the three published documents", got)
		}
		out = mustKubectl(t, "", "get", "livecboms", "-A", "-l", "app=api", "-o", "name")
		if len(strings.Fields(out)) != 2 {
			t.Errorf("label selector app=api: %s", out)
		}
		if out, err := kubectl("", "get", "livecboms", "-A", "--field-selector=status.digest=x"); err == nil || !strings.Contains(out, "not a known field selector") {
			t.Errorf("unsupported field selector: %v\n%s", err, out)
		}
	})

	t.Run("explain", func(t *testing.T) {
		out := mustKubectl(t, "", "explain", "livecbom.status.digest")
		if !strings.Contains(out, "Posture digest") {
			t.Errorf("explain:\n%s", out)
		}
	})

	t.Run("summary without a digest", func(t *testing.T) {
		out, err := kubectl("", "-n", "team-a", "get", "livecbom", "deployment-pending")
		if err == nil || !strings.Contains(out, "NotFound") || !strings.Contains(out, "no published CBOM") {
			t.Errorf("got %v:\n%s", err, out)
		}
	})

	t.Run("RBAC", func(t *testing.T) {
		if out, err := kubectl("", "-n", "team-a", "get", "livecboms", "--as=alice"); err == nil || !strings.Contains(out, "Forbidden") {
			t.Errorf("alice without a binding: %v\n%s", err, out)
		}
		mustKubectl(t, "", "-n", "team-a", "create", "rolebinding", "alice-livecbom", "--clusterrole=epitaxy-livecbom-reader", "--user=alice")
		// The delegated authorizer caches a denial for 10 s.
		eventually(t, 30*time.Second, func() error {
			out, err := kubectl("", "-n", "team-a", "get", "livecboms", "--as=alice", "-o", "name")
			if err != nil {
				return fmt.Errorf("%w: %s", err, out)
			}
			return nil
		})
		if out, err := kubectl("", "get", "livecboms", "-A", "--as=alice"); err == nil || !strings.Contains(out, "Forbidden") {
			t.Errorf("alice across namespaces: %v\n%s", err, out)
		}
	})

	t.Run("unverified documents", func(t *testing.T) {
		metric := `epitaxy_apiserver_cbom_verification_failures_total{reason="SignatureNotVerified"}`
		before := podMetric(t, metric)
		e.summary(t, "team-bad", "unsigned", e.pub.push)
		e.summary(t, "team-bad", "wrongkey", e.other.publish)
		for workload, want := range map[string]string{"unsigned": "NoAttestation", "wrongkey": "SignatureNotVerified"} {
			var obj struct {
				Bom    json.RawMessage `json:"bom"`
				Status struct {
					Conditions []struct{ Type, Status, Reason, Message string }
				}
			}
			out := mustKubectl(t, "", "-n", "team-bad", "get", "livecbom", "deployment-"+workload, "-o", "json")
			if err := json.Unmarshal([]byte(out), &obj); err != nil {
				t.Fatal(err)
			}
			if len(obj.Bom) != 0 || len(obj.Status.Conditions) != 1 || obj.Status.Conditions[0].Type != "Verified" ||
				obj.Status.Conditions[0].Status != "False" || obj.Status.Conditions[0].Reason != want {
				t.Errorf("%s: got %s, want no bom and Verified=False with reason %s", workload, out, want)
			}
		}
		out := mustKubectl(t, "", "get", "livecboms", "-A")
		if !regexp.MustCompile(`team-bad\s+deployment-wrongkey\s+False\s+SignatureNotVerified`).MatchString(out) ||
			!regexp.MustCompile(`team-a\s+deployment-api\s+True\s+Verified`).MatchString(out) {
			t.Errorf("list across namespaces does not show each item with its own result:\n%s", out)
		}
		if after := podMetric(t, metric); after <= before {
			t.Errorf("signature failure counter is %v, was %v", after, before)
		}
	})

	t.Run("replicas give the same answers", func(t *testing.T) {
		// The aggregator keeps one connection to the Service, so ask each pod directly.
		mustKubectl(t, "", "-n", "team-a", "create", "serviceaccount", "e2e-reader")
		mustKubectl(t, "", "-n", "team-a", "create", "rolebinding", "e2e-reader", "--clusterrole=epitaxy-livecbom-reader", "--serviceaccount=team-a:e2e-reader")
		token := strings.TrimSpace(mustKubectl(t, "", "-n", "team-a", "create", "token", "e2e-reader"))
		pods := strings.Fields(mustKubectl(t, "", "-n", "epitaxy-system", "get", "pods", "-l", "app.kubernetes.io/name=epitaxy-apiserver", "-o", "name"))
		if len(pods) != 2 {
			t.Fatalf("pods %v, want 2", pods)
		}
		list := "/apis/agility.epitaxy.isochore.github.io/v1alpha1/namespaces/team-a/livecboms"
		var meta struct {
			Metadata struct{ ResourceVersion string } `json:"metadata"`
		}
		if err := json.Unmarshal([]byte(mustKubectl(t, "", "get", "--raw", list)), &meta); err != nil {
			t.Fatal(err)
		}
		// The list resourceVersion is the etcd revision, so pin it to compare whole responses.
		pinned := list + "?resourceVersionMatch=Exact&resourceVersion=" + meta.Metadata.ResourceVersion
		for _, path := range []string{rawPath("team-a", "deployment-web"), pinned} {
			want := strings.TrimSpace(mustKubectl(t, "", "get", "--raw", path))
			for _, pod := range pods {
				if got := strings.TrimSpace(e.direct(t, portForward(t, pod), token, path)); got != want {
					t.Errorf("%s from %s differs from the aggregated answer:\n%s\n%s", path, pod, got, want)
				}
			}
		}
	})

	t.Run("replica killed", func(t *testing.T) {
		pods := strings.Fields(mustKubectl(t, "", "-n", "epitaxy-system", "get", "pods", "-l", "app.kubernetes.io/name=epitaxy-apiserver", "-o", "name"))
		if len(pods) != 2 {
			t.Fatalf("pods %v, want 2", pods)
		}
		var failures, total atomic.Int64
		stop := make(chan struct{})
		var wg sync.WaitGroup
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				total.Add(1)
				if out, err := kubectl("", "get", "--raw", rawPath("team-a", "deployment-api")); err != nil {
					failures.Add(1)
					t.Logf("request failed during graceful shutdown: %s", out)
				}
			}
		})
		// Graceful deletion: readyz fails, endpoints drop the pod, then it stops.
		mustKubectl(t, "", "-n", "epitaxy-system", "delete", pods[0], "--wait=true", "--timeout=60s")
		close(stop)
		wg.Wait()
		if failures.Load() != 0 {
			t.Errorf("%d of %d requests failed while a replica shut down", failures.Load(), total.Load())
		}

		// Hard kill: the remaining and the new replica take over.
		mustKubectl(t, "", "-n", "epitaxy-system", "delete", pods[1], "--grace-period=0", "--force")
		eventually(t, 90*time.Second, func() error {
			for range 10 {
				if out, err := kubectl("", "get", "--raw", rawPath("team-a", "deployment-api")); err != nil {
					return fmt.Errorf("%w: %s", err, out)
				}
			}
			return nil
		})
		mustKubectl(t, "", "-n", "epitaxy-system", "rollout", "status", "deployment/epitaxy-apiserver", "--timeout=120s")
	})
}

// podMetrics sums the samples that start with prefix and contain match, per pod.
func podMetrics(t *testing.T, prefix, match string) map[string]float64 {
	t.Helper()
	sums := map[string]float64{}
	for _, pod := range strings.Fields(mustKubectl(t, "", "-n", "epitaxy-system", "get", "pods",
		"-l", "app.kubernetes.io/name=epitaxy-apiserver", "--field-selector=status.phase=Running", "-o", "jsonpath={.items[*].metadata.name}")) {
		out := mustKubectl(t, "", "get", "--raw", "/api/v1/namespaces/epitaxy-system/pods/"+pod+":9090/proxy/metrics")
		for _, line := range strings.Split(out, "\n") {
			if !strings.HasPrefix(line, prefix) || !strings.Contains(line, match) {
				continue
			}
			v, err := strconv.ParseFloat(line[strings.LastIndex(line, " ")+1:], 64)
			if err != nil {
				t.Fatal(err)
			}
			sums[pod] += v
		}
	}
	return sums
}

func podMetric(t *testing.T, sample string) float64 {
	t.Helper()
	var total float64
	for _, v := range podMetrics(t, sample, "") {
		total += v
	}
	return total
}
