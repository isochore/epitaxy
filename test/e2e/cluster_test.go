// SPDX-License-Identifier: Apache-2.0

//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"text/template"
	"time"

	"golang.org/x/crypto/bcrypt"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/clientcmd"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/isochore/valence/internal/operator"
)

const (
	system    = "valence-system"
	chart     = "../../charts/valence"
	envoyGW   = "v1.10.1"
	imageVals = "../../bin/e2e-images.yaml"
)

// cluster is the cluster under test, with the namespace of one scenario.
type cluster struct {
	client.Client
	ns   string
	peer string // image of the test application
}

func connect(t *testing.T) *cluster {
	t.Helper()
	cfg, err := clientcmd.BuildConfigFromFlags("", os.Getenv("KUBECONFIG"))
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
	peer, err := os.ReadFile("../../bin/e2e-peer-image")
	if err != nil {
		t.Fatal(err)
	}
	return &cluster{Client: c, peer: strings.TrimSpace(string(peer))}
}

// in gives the scenario an empty namespace and collects its state when it fails.
func (c *cluster) in(t *testing.T, ns string) *cluster {
	t.Helper()
	s := *c
	s.ns = ns
	s.deleteNamespace(t)
	s.kubectl(t, "create", "namespace", ns)
	t.Cleanup(func() {
		if t.Failed() {
			s.collect(t)
			return
		}
		s.deleteNamespace(t)
	})
	return &s
}

// deleteNamespace deletes the policies first: the operator restores the data plane and removes
// their finalizers while the workloads still exist.
func (c *cluster) deleteNamespace(t *testing.T) {
	t.Helper()
	if _, err := c.try("get", "namespace", c.ns); err != nil {
		return
	}
	if _, err := c.try("get", "crd", "cryptomigrationpolicies.valence.isochore.github.io"); err == nil {
		c.kubectl(t, "delete", "cryptomigrationpolicies", "--all", "-n", c.ns, "--timeout=120s")
	}
	c.kubectl(t, "delete", "namespace", c.ns, "--timeout=180s")
}

func run(stdin []byte, name string, args ...string) (string, error) {
	var stdout, stderr bytes.Buffer
	cmd := exec.Command(name, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = bytes.NewReader(stdin), &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return stdout.String(), fmt.Errorf("%s %s: %w\n%s", name, strings.Join(args, " "), err, stderr.String())
	}
	return stdout.String(), nil
}

func (c *cluster) try(args ...string) (string, error) { return run(nil, "kubectl", args...) }

func (c *cluster) kubectl(t *testing.T, args ...string) string {
	t.Helper()
	out, err := c.try(args...)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func helm(t *testing.T, args ...string) {
	t.Helper()
	if _, err := run(nil, "helm", args...); err != nil {
		t.Fatal(err)
	}
}

// render fills a manifest of testdata. Peer is the test image and NS the namespace.
func (c *cluster) render(t *testing.T, file string, vars map[string]any) []byte {
	t.Helper()
	tpl, err := template.New(file).Option("missingkey=error").Funcs(template.FuncMap{"list": func(a ...string) []string { return a }}).ParseFiles(filepath.Join("testdata", file))
	if err != nil {
		t.Fatal(err)
	}
	all := map[string]any{"NS": c.ns, "Peer": c.peer}
	for k, v := range vars {
		all[k] = v
	}
	var b bytes.Buffer
	if err := tpl.Execute(&b, all); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func (c *cluster) apply(t *testing.T, file string, vars map[string]any) {
	t.Helper()
	b := c.render(t, file, vars)
	// A webhook of cert-manager or Envoy Gateway can still be starting.
	eventually(t, time.Minute, "apply "+file, func() error {
		_, err := run(b, "kubectl", "apply", "--server-side", "--force-conflicts", "-f", "-")
		return err
	})
}

// classicalCA is the CA certificate of ClusterIssuer e2e-ecdsa-ca.
func (c *cluster) classicalCA() (string, error) {
	ca, err := c.try("get", "secret", "-n", "cert-manager", "e2e-ecdsa-ca", "-o", "jsonpath={.data.tls\\.crt}")
	if err == nil && ca == "" {
		err = errors.New("the Secret has no certificate yet")
	}
	if err != nil {
		return "", err
	}
	pem, err := base64.StdEncoding.DecodeString(ca)
	return string(pem), err
}

// trust gives the clients of the scenario the CA of the platform.
func (c *cluster) trust(t *testing.T) {
	t.Helper()
	ca, err := c.classicalCA()
	if err != nil {
		t.Fatal(err)
	}
	c.kubectl(t, "create", "configmap", "e2e-ca", "-n", c.ns, "--from-literal=ca.crt="+ca)
}

func (c *cluster) rolledOut(t *testing.T, ns string, workloads ...string) {
	t.Helper()
	for _, w := range workloads {
		c.kubectl(t, "rollout", "status", "-n", ns, w, "--timeout=300s")
	}
}

// probePins compares the nodes that hold the pinned programs of the probe with all nodes or none.
// Only the nodes of kind have a shell for the test.
func (c *cluster) probePins(t *testing.T, want bool) {
	t.Helper()
	var nodes corev1.NodeList
	if err := c.List(context.Background(), &nodes); err != nil {
		t.Fatal(err)
	}
	for _, n := range nodes.Items {
		if !strings.HasPrefix(n.Spec.ProviderID, "kind://") {
			t.Log("not a kind cluster: the pins of the probe are not examined")
			return
		}
		out, err := run(nil, "docker", "exec", n.Name, "find", "/sys/fs/bpf", "-path", "*/valence/links/*")
		if err != nil {
			t.Fatal(err)
		}
		if got := out != ""; got != want {
			t.Errorf("node %s has pinned links of the probe: %t, want %t\n%s", n.Name, got, want, out)
		}
	}
}

func eventually(t *testing.T, timeout time.Duration, what string, cond func() error) {
	t.Helper()
	var err error
	for end := time.Now().Add(timeout); time.Now().Before(end); time.Sleep(time.Second) {
		if err = cond(); err == nil {
			return
		}
	}
	t.Fatalf("%s: not within %s: %v", what, timeout, err)
}

// install installs the prerequisites of a user and Valence through its chart. A second run changes
// only what differs.
func (c *cluster) install(t *testing.T) {
	t.Helper()
	start := time.Now()
	helm(t, "upgrade", "--install", "cert-manager", "oci://quay.io/jetstack/charts/cert-manager", "--version", os.Getenv("CERT_MANAGER_VERSION"),
		"--namespace", "cert-manager", "--create-namespace", "--wait", "--timeout", "5m",
		"--set", "crds.enabled=true,featureGates=MLDSAPrivateKeys=true,webhook.featureGates=MLDSAPrivateKeys=true")
	helm(t, "upgrade", "--install", "eg", "oci://docker.io/envoyproxy/gateway-helm", "--version", envoyGW,
		"--namespace", "envoy-gateway-system", "--create-namespace", "--wait", "--timeout", "5m",
		"--set", "config.envoyGateway.extensionApis.enableEnvoyPatchPolicy=true,config.envoyGateway.extensionApis.enableSDSSecretRef=true")
	c.apply(t, "platform.yaml", nil)
	c.credentials(t)
	t.Logf("prerequisites took %s", time.Since(start).Round(time.Second))
	start = time.Now()
	c.valence(t)
	t.Logf("helm upgrade --install valence took %s", time.Since(start).Round(time.Second))
	c.kubectl(t, "wait", "--for=create", "apiservice/v1alpha1.agility.valence.isochore.github.io", "--timeout=180s")
	c.kubectl(t, "wait", "--for=condition=Available", "apiservice/v1alpha1.agility.valence.isochore.github.io", "--timeout=180s")
	c.kubectl(t, "wait", "--for=create", "mutatingwebhookconfiguration/valence-pods", "--timeout=60s")
}

// valence installs or upgrades the chart.
func (c *cluster) valence(t *testing.T, args ...string) {
	t.Helper()
	c.valenceFrom(t, chart, args...)
}

func (c *cluster) valenceFrom(t *testing.T, chart string, args ...string) {
	t.Helper()
	helm(t, append([]string{
		"upgrade", "--install", "valence", chart, "--namespace", system, "--create-namespace", "--wait", "--timeout", "10m",
		"--values", imageVals, "--values", "testdata/values.yaml",
	}, args...)...)
}

// credentials creates the Secrets and the ConfigMap of the private registry.
func (c *cluster) credentials(t *testing.T) {
	t.Helper()
	const host, user = "registry.valence-e2e.svc:5000", "valence"
	apply := func(ns string, args ...string) {
		t.Helper()
		out := c.kubectl(t, append([]string{"create", "--dry-run=client", "-o", "yaml", "-n", ns}, args...)...)
		if _, err := run([]byte(out), "kubectl", "apply", "-f", "-"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := c.try("get", "namespace", system); err != nil {
		c.kubectl(t, "create", "namespace", system)
	}
	if _, err := c.try("get", "secret", "-n", system, "valence-cbom-registry-pull"); err != nil {
		password := rand.Text()
		hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
		if err != nil {
			t.Fatal(err)
		}
		apply("valence-e2e", "secret", "generic", "registry-htpasswd", "--from-literal=htpasswd="+user+":"+string(hash))
		for _, s := range []string{"valence-cbom-registry", "valence-cbom-registry-pull"} {
			apply(system, "secret", "docker-registry", s, "--docker-server="+host, "--docker-username="+user, "--docker-password="+password)
		}
	}
	eventually(t, time.Minute, "the CA of the registry", func() error {
		ca, err := c.classicalCA()
		if err != nil {
			return err
		}
		apply(system, "configmap", "valence-cbom-registry-ca", "--from-literal=ca.crt="+ca)
		return nil
	})
	c.rolledOut(t, "valence-e2e", "deployment/registry")
}

// collect writes the state of the installation and of the scenario into one directory.
func (c *cluster) collect(t *testing.T) {
	root := os.Getenv("E2E_ARTIFACTS")
	if root == "" {
		root = "../../bin/e2e-artifacts"
	}
	dir := filepath.Join(root, c.ns)
	if err := errors.Join(os.RemoveAll(dir), os.MkdirAll(dir, 0o755)); err != nil {
		t.Error(err)
		return
	}
	save := func(name string, args ...string) {
		out, err := c.try(args...)
		if err != nil {
			out += err.Error()
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(out), 0o644); err != nil {
			t.Error(err)
		}
	}
	save("nodes.txt", "get", "nodes", "-o", "wide")
	save("pods.txt", "get", "pods", "-A", "-o", "wide")
	save("events.txt", "get", "events", "-A", "--sort-by=.metadata.creationTimestamp")
	save("valence.yaml", "get", "cryptomigrationpolicies,workloadcryptosummaries,cryptosunsetrules", "-A", "-o", "yaml")
	save("livecboms.yaml", "get", "livecboms", "-n", c.ns, "-o", "yaml")
	save("workloads.yaml", "get", "all,certificaterequests,envoypatchpolicies,gateways,httproutes", "-n", c.ns, "-o", "yaml")
	save("admission.yaml", "get", "mutatingwebhookconfigurations,validatingwebhookconfigurations,apiservices", "-o", "yaml")
	for _, ns := range []string{system, c.ns, "envoy-gateway-system"} {
		var pods corev1.PodList
		if err := c.List(context.Background(), &pods, client.InNamespace(ns)); err != nil {
			t.Error(err)
			continue
		}
		for _, p := range pods.Items {
			save(ns+"_"+p.Name+".log", "logs", "-n", ns, p.Name, "--all-containers", "--tail=5000")
			for _, s := range p.Status.ContainerStatuses {
				if s.RestartCount > 0 {
					save(ns+"_"+p.Name+"_"+s.Name+".previous.log", "logs", "-n", ns, p.Name, "-c", s.Name, "--previous", "--tail=5000")
				}
			}
		}
	}
	abs, _ := filepath.Abs(dir)
	t.Logf("the state of the failed scenario is in %s", abs)
}

// json reads an object of the API server into v.
func (c *cluster) json(v any, args ...string) error {
	out, err := c.try(append([]string{"get", "-o", "json"}, args...)...)
	if err != nil {
		return err
	}
	return json.Unmarshal([]byte(out), v)
}
