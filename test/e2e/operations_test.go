// SPDX-License-Identifier: Apache-2.0

//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1alpha1 "github.com/isochore/valence/api/v1alpha1"
	"github.com/isochore/valence/internal/rollout"
	"github.com/isochore/valence/internal/testenv"
)

// The release archive of any platform holds the same charts.
const (
	istioVersion = "1.32.2"
	istioRelease = "https://github.com/istio/istio/releases/download/" + istioVersion + "/istio-" + istioVersion + "-linux-arm64.tar.gz"
	istioSHA256  = "f8d1c9cc17e7177989440df8a8fdb0f95533dcf747dabd25918a9d2c1db7c8a4"
)

// create applies a manifest once and returns the answer of the API server.
func (c *cluster) create(t *testing.T, file string, vars map[string]any, args ...string) error {
	t.Helper()
	_, err := run(c.render(t, file, vars), "kubectl", append([]string{"apply", "-f", "-"}, args...)...)
	return err
}

func allowed(t *testing.T, what string, err error) {
	t.Helper()
	if err != nil {
		t.Errorf("%s: %v", what, err)
	}
}

func denied(t *testing.T, what, by string, err error) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), by) {
		t.Errorf("%s: got %v, want a denial by %s", what, err, by)
	}
}

func (c *cluster) sunsetRule(t *testing.T, name, classes, namespace string, confirmed bool) {
	t.Helper()
	c.apply(t, "sunset-rule.yaml", map[string]any{"Name": name, "Classes": classes, "Namespace": namespace, "Confirmed": confirmed})
	t.Cleanup(func() { _, _ = c.try("delete", "cryptosunsetrule", name, "--ignore-not-found") })
}

// sunset: a confirmed rule past its date denies a new use and nothing else, and only the
// break-glass group passes with the annotation.
func sunset(t *testing.T, c *cluster) {
	rsa := func(name string, bypass bool) map[string]any {
		return map[string]any{"Name": name, "Namespace": c.ns, "Algorithm": "RSA", "Size": 2048, "Bypass": bypass}
	}
	c.sunsetRule(t, c.ns, "[RSA]", c.ns, false)
	allowed(t, "an RSA certificate under an unconfirmed rule", c.create(t, "certificate.yaml", rsa("old", false)))
	c.sunsetRule(t, c.ns, "[RSA]", c.ns, true)
	eventually(t, 30*time.Second, "the confirmed rule denies", func() error {
		switch err := c.create(t, "certificate.yaml", rsa("new", false), "--dry-run=server"); {
		case err == nil:
			return errors.New("a new RSA certificate passed")
		case !strings.Contains(err.Error(), "sunset.valence.isochore.github.io"):
			return err
		}
		return nil
	})
	ecdsa := rsa("new", false)
	ecdsa["Algorithm"], ecdsa["Size"] = "ECDSA", 256
	allowed(t, "a new ECDSA certificate", c.create(t, "certificate.yaml", ecdsa, "--dry-run=server"))
	_, err := c.try("label", "certificate", "old", "-n", c.ns, "team=pay")
	allowed(t, "a label on the old RSA certificate", err)

	// A developer with edit rights, with and without the break-glass group.
	c.kubectl(t, "create", "rolebinding", "developers", "-n", c.ns, "--clusterrole=edit", "--group=developers")
	as := []string{"--dry-run=server", "--as=dev", "--as-group=developers", "--as-group=system:authenticated"}
	denied(t, "the annotation without the group", "valence-emergency-bypass", c.create(t, "certificate.yaml", rsa("urgent", true), as...))
	allowed(t, "the annotation with the group", c.create(t, "certificate.yaml", rsa("urgent", true), append(as, "--as-group=valence:break-glass")...))
}

// lockout: neither a stopped operator nor expired rules for every algorithm stop the namespaces
// that keep the cluster running.
func lockout(t *testing.T, c *cluster) {
	infra := []string{"kube-system", "cert-manager", system}
	create := func(file, ns string, vars map[string]any) error {
		all := map[string]any{"Name": "e2e-lockout", "Namespace": ns, "Bypass": false}
		for k, v := range vars {
			all[k] = v
		}
		return c.create(t, file, all, "--dry-run=server")
	}
	rsa := map[string]any{"Algorithm": "RSA", "Size": 2048}
	pod := func(ns string) error {
		_, err := c.try("run", "e2e-lockout", "-n", ns, "--image="+c.peer, "--dry-run=server")
		return err
	}
	t.Cleanup(func() {
		c.kubectl(t, "scale", "-n", system, "deployment/valence-operator", "--replicas=2")
		c.valence(t)
	})
	for _, policy := range []string{"Ignore", "Fail"} {
		t.Run(policy, func(t *testing.T) {
			webhook := func(field string) string {
				return c.kubectl(t, "get", "validatingwebhookconfiguration", "valence-sunset", "-o", "jsonpath={.webhooks[0]."+field+"}")
			}
			bundle := webhook("clientConfig.caBundle")
			c.valence(t, "--set=webhooks.sunset.failurePolicy="+policy)
			if got := webhook("failurePolicy"); got != policy {
				t.Fatalf("failurePolicy = %s, want %s", got, policy)
			}
			if webhook("clientConfig.caBundle") != bundle || bundle == "" {
				t.Error("helm upgrade changed the caBundle that cert-manager wrote")
			}
			c.sunsetRule(t, "e2e-lockout", "[RSA, ECDSA, EdDSA, ECDH, FFDH]", "", true)
			eventually(t, 30*time.Second, "the rule denies outside the protected namespaces", func() error {
				if err := create("certificate.yaml", c.ns, rsa); err == nil {
					return fmt.Errorf("an RSA certificate passed")
				}
				return nil
			})
			for _, ns := range infra {
				allowed(t, "an RSA certificate in "+ns, create("certificate.yaml", ns, rsa))
			}

			c.kubectl(t, "scale", "-n", system, "deployment/valence-operator", "--replicas=0")
			c.kubectl(t, "wait", "--for=delete", "pod", "-l", "app.kubernetes.io/name=valence-operator", "-n", system, "--timeout=60s")
			for _, ns := range append(infra, c.ns) {
				allowed(t, "a pod in "+ns+" without the operator", pod(ns))
			}
			for _, ns := range infra {
				allowed(t, "a Deployment in "+ns+" without the operator", create("workload.yaml", ns, nil))
				allowed(t, "a certificate in "+ns+" without the operator", create("certificate.yaml", ns, rsa))
			}
			if err := create("workload.yaml", c.ns, nil); (err == nil) != (policy == "Ignore") {
				t.Errorf("a Deployment in a user namespace without the operator and failurePolicy %s: %v", policy, err)
			}
			// The operator comes back through the same API that the webhook guards.
			c.kubectl(t, "scale", "-n", system, "deployment/valence-operator", "--replicas=2")
			c.rolledOut(t, system, "deployment/valence-operator")
			eventually(t, 30*time.Second, "the webhook decides again", func() error { return create("workload.yaml", c.ns, nil) })
		})
	}
}

// canaryUnder runs a rollout, calls disturb during its first canary step, and expects the rollout
// to finish without a trip and without a failed connection.
func (c *cluster) canaryUnder(t *testing.T, disturb func()) {
	t.Helper()
	c.trust(t)
	c.apply(t, "pod-certificates.yaml", nil)
	c.kubectl(t, "patch", "-n", c.ns, "cryptomigrationpolicy/shop", "--type=merge", "-p", `{"spec":{"downgradeProtection":{"mode":"AuditAndAlert"}}}`)
	c.reaches(t, "shop", "a resolved target", time.Minute, func(p *v1alpha1.CryptoMigrationPolicy) bool { return p.Status.TargetPodSelector != nil })
	c.kubectl(t, "scale", "-n", c.ns, "deployment/shop", "--replicas=4")
	c.rolledOut(t, c.ns, "deployment/shop")
	c.clients(t, "callers", "get", 2, 15, "-addr=shop."+c.ns+".svc:8443")
	serving := c.serving(t, "callers")
	before := c.reaches(t, "shop", "the canary", 6*time.Minute, inStage(rollout.HybridCanary)).Status
	disturb()
	if now := c.policy(t, "shop").Status; now.RolloutGeneration < before.RolloutGeneration || now.CohortHash.Seed != before.CohortHash.Seed {
		t.Errorf("the rollout started again: generation %d, then %d", before.RolloutGeneration, now.RolloutGeneration)
	}
	p := c.reaches(t, "shop", "the terminal stage", 8*time.Minute, complete(rollout.HybridEnforced))
	if p.Status.Breaker.TrippedGeneration != 0 {
		t.Errorf("the disturbance tripped the breaker: %+v", p.Status.Breaker)
	}
	c.healthy(t, "callers", serving)
}

func (c *cluster) leader(t *testing.T, lease string) string {
	t.Helper()
	// The operator adds a random suffix to the pod name.
	name, _, _ := strings.Cut(c.kubectl(t, "get", "lease", lease, "-n", system, "-o", "jsonpath={.spec.holderIdentity}"), "_")
	return name
}

// operatorOutage: a proxy that starts while nothing can issue its certificate takes no traffic until
// the operator is back.
func operatorOutage(t *testing.T, c *cluster) {
	c.trust(t)
	c.apply(t, "gateway.yaml", map[string]any{"Keep": false})
	c.clients(t, "modern", "get", 2, 5, "-addr="+c.ns+".envoy-gateway-system.svc:443", "-name=edge.example.com")
	c.serving(t, "modern")
	// The start time of the Envoy container and the readiness of each proxy.
	type proxy struct {
		started time.Time
		ready   bool
	}
	proxies := func() map[string]proxy {
		var pods corev1.PodList
		if err := c.List(context.Background(), &pods, client.InNamespace("envoy-gateway-system"),
			client.MatchingLabels{"gateway.envoyproxy.io/owning-gateway-namespace": c.ns}); err != nil {
			t.Fatal(err)
		}
		out := map[string]proxy{}
		for _, p := range pods.Items {
			var x proxy
			for _, s := range p.Status.ContainerStatuses {
				if s.Name == "envoy" && s.State.Running != nil {
					x = proxy{s.State.Running.StartedAt.Time, s.Ready}
				}
			}
			out[p.Name] = x
		}
		return out
	}
	old := proxies()

	t.Cleanup(func() { c.kubectl(t, "scale", "-n", system, "deployment/valence-operator", "--replicas=2") })
	c.kubectl(t, "scale", "-n", system, "deployment/valence-operator", "--replicas=0")
	c.kubectl(t, "wait", "--for=delete", "pod", "-l", "app.kubernetes.io/name=valence-operator", "-n", system, "--timeout=60s")
	for name := range old {
		c.kubectl(t, "delete", "pod", "-n", "envoy-gateway-system", name, "--timeout=2m")
		break
	}
	since := time.Now()
	// Envoy waits 15 s for a secret by default, and the startup probe runs each 10 s.
	eventually(t, 3*time.Minute, "a new Envoy that runs for 40 s", func() error {
		now := proxies()
		for name, p := range now {
			if _, known := old[name]; !known && !p.started.IsZero() && (p.ready || time.Since(p.started) > 40*time.Second) {
				if p.ready {
					t.Errorf("proxy %s is ready without a certificate", name)
				}
				return nil
			}
		}
		return fmt.Errorf("proxies %v", now)
	})

	c.kubectl(t, "scale", "-n", system, "deployment/valence-operator", "--replicas=2")
	c.rolledOut(t, system, "deployment/valence-operator")
	eventually(t, 2*time.Minute, "two ready proxies", func() error {
		now := proxies()
		for _, p := range now {
			if !p.ready {
				return fmt.Errorf("proxies %v", now)
			}
		}
		if len(now) != 2 {
			return fmt.Errorf("proxies %v", now)
		}
		return nil
	})
	time.Sleep(10 * time.Second)
	c.healthy(t, "modern", since)
}

// failover: both leaders and every node pod of Valence go away during a canary. The leaders stop on
// SIGTERM and release their Leases, as in a node drain. The loss of a node, where the Lease must
// expire, needs a cluster whose nodes the test can stop.
func failover(t *testing.T, c *cluster) {
	c.canaryUnder(t, func() {
		for _, lease := range []string{"valence-cbom-engine", "valence-operator"} {
			old, start := c.leader(t, lease), time.Now()
			c.kubectl(t, "delete", "pod", "-n", system, old, "--wait=false")
			eventually(t, time.Minute, "a new leader of "+lease, func() error {
				if l := c.leader(t, lease); l == "" || l == old {
					return fmt.Errorf("the leader is %q", l)
				}
				return nil
			})
			t.Logf("%s: new leader after %s", lease, time.Since(start).Round(time.Second))
		}
		c.kubectl(t, "rollout", "restart", "-n", system, "daemonset/valence-credential-agent", "daemonset/valence-probe")
		c.rolledOut(t, system, "daemonset/valence-credential-agent", "daemonset/valence-probe")
	})
}

// namespaces: with operator.namespaces, the operator needs only the RoleBinding of a namespace for a
// complete rollout, and it cannot change a workload in another namespace.
func namespaces(t *testing.T, c *cluster) {
	t.Cleanup(func() { c.valence(t) })
	c.valence(t, "--set=operator.namespaces={"+c.ns+"}")
	other := c.in(t, c.ns+"-other")
	other.apply(t, "replica.yaml", map[string]any{"Steps": "[50]", "Keep": true})
	other.reaches(t, "shop", "NamespaceNotListed", time.Minute, func(p *v1alpha1.CryptoMigrationPolicy) bool {
		resolved := meta.FindStatusCondition(p.Status.Conditions, "TargetResolved")
		return resolved != nil && resolved.Reason == "NamespaceNotListed"
	})
	for ns, want := range map[string]string{c.ns: "yes", other.ns: "no", "kube-system": "no"} {
		// kubectl exits with 1 for "no".
		out, err := c.try("auth", "can-i", "patch", "deployments.apps", "-n", ns, "--as=system:serviceaccount:"+system+":valence-operator")
		if strings.TrimSpace(out) != want {
			t.Errorf("the operator can patch Deployments in %s: got %q (%v), want %q", ns, out, err, want)
		}
	}
	c.canaryUnder(t, func() {})
}

// upgrade: helm upgrade from the previous chart replaces every component during a canary and
// updates the CRDs. E2E_PREVIOUS_CHART names a released chart. Without it, the previous chart is
// this one with an older CRD and other pod templates.
func upgrade(t *testing.T, c *cluster) {
	previous := os.Getenv("E2E_PREVIOUS_CHART")
	if previous == "" {
		previous = filepath.Join(t.TempDir(), "valence")
		if err := os.CopyFS(previous, os.DirFS(chart)); err != nil {
			t.Fatal(err)
		}
		replace := func(file, from, to string) {
			b, err := os.ReadFile(filepath.Join(previous, file))
			if err != nil || !bytes.Contains(b, []byte(from)) {
				t.Fatalf("%s does not hold %q: %v", file, from, err)
			}
			if err := os.WriteFile(filepath.Join(previous, file), bytes.ReplaceAll(b, []byte(from), []byte(to)), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		replace("Chart.yaml", "version: 0.1.0", "version: 0.0.9")
		replace("files/valence.isochore.github.io_workloadcryptosummaries.yaml", "    - wcs\n", "    - wcsold\n")
	}
	c.valenceFrom(t, previous, "--set=operator.resources.requests.cpu=49m,apiserver.resources.requests.cpu=49m,engine.resources.requests.cpu=99m,agent.resources.requests.cpu=19m,probe.resources.requests.cpu=49m")
	c.canaryUnder(t, func() {
		c.valence(t)
		c.rolledOut(t, system, "deployment/valence-operator", "deployment/valence-cbom-engine", "deployment/valence-apiserver",
			"daemonset/valence-credential-agent", "daemonset/valence-probe")
	})
	if names := c.kubectl(t, "get", "crd", "workloadcryptosummaries.valence.isochore.github.io", "-o", "jsonpath={.spec.names.shortNames}"); names != `["wcs"]` {
		t.Errorf("the upgrade did not update the CRD: short names %s", names)
	}
}

// uninstall: the chart refuses while a workload depends on it, and then leaves nothing that
// answers for a deleted Service. A new install adopts the CRDs that stayed.
func uninstall(t *testing.T, c *cluster) {
	uninstall := func() error {
		out, err := run(nil, "helm", "uninstall", "valence", "--namespace", system, "--wait", "--timeout", "3m")
		if err != nil {
			err = fmt.Errorf("%w\n%s", err, out)
		}
		return err
	}
	// A failed scenario leaves its namespace, and its policy would stop the uninstall. Its state is collected.
	for line := range strings.Lines(c.kubectl(t, "get", "namespaces", "-o", "name")) {
		if other := strings.TrimPrefix(strings.TrimSpace(line), "namespace/"); strings.HasPrefix(other, "e2e-") && other != c.ns {
			(&cluster{Client: c.Client, ns: other}).deleteNamespace(t)
		}
	}
	c.trust(t)
	c.apply(t, "replica.yaml", map[string]any{"Steps": "[50]", "Keep": false})
	c.rolledOut(t, c.ns, "deployment/shop")
	err := uninstall()
	if err == nil {
		t.Fatal("the uninstall went through while a policy and csi.valence.isochore.github.io volumes were in use")
	}
	// A user who changes their mind follows the message, and the release works again.
	keep := regexp.MustCompile(`helm rollback valence \d+ --namespace valence-system`).FindString(err.Error())
	if keep == "" || !strings.Contains(err.Error(), "CryptoMigrationPolicy "+c.ns+"/shop") {
		t.Fatalf("the refusal does not tell what is in use and how to keep the release: %v", err)
	}
	helm(t, append(strings.Fields(keep)[1:], "--wait", "--timeout", "5m")...)
	c.valence(t)
	c.rolledOut(t, system, "deployment/valence-operator", "daemonset/valence-credential-agent")
	c.kubectl(t, "delete", "cryptomigrationpolicy", "--all", "-n", c.ns, "--timeout=60s")
	if err := uninstall(); err == nil {
		t.Fatal("the uninstall went through while csi.valence.isochore.github.io volumes were in use")
	}
	c.kubectl(t, "delete", "deployment", "--all", "-n", c.ns, "--timeout=120s")
	c.kubectl(t, "wait", "--for=delete", "pod", "--all", "-n", c.ns, "--timeout=120s")
	c.probePins(t, true)
	eventually(t, time.Minute, "helm uninstall", uninstall)
	c.probePins(t, false)

	eventually(t, time.Minute, "no webhook and no APIService stays", func() error {
		out, err := c.try("get", "mutatingwebhookconfigurations,validatingwebhookconfigurations,apiservices", "-o", "name")
		if err != nil {
			return err
		}
		for line := range strings.Lines(out) {
			if strings.Contains(line, "/valence-") || strings.Contains(line, "agility.valence.isochore.github.io") {
				return fmt.Errorf("%s is still there", strings.TrimSpace(line))
			}
		}
		return nil
	})
	eventually(t, time.Minute, "no pod stays", func() error {
		var pods corev1.PodList
		if err := c.List(context.Background(), &pods, client.InNamespace(system)); err != nil {
			return err
		}
		for _, p := range pods.Items {
			if p.DeletionTimestamp == nil {
				return fmt.Errorf("pod %s", p.Name)
			}
		}
		return nil
	})
	// Namespace deletion needs complete discovery, and pod creation needs a working admission chain.
	allowed(t, "a Deployment after the uninstall", c.create(t, "workload.yaml", map[string]any{"Name": "after", "Namespace": c.ns}))
	c.rolledOut(t, c.ns, "deployment/after")
	c.kubectl(t, "delete", "namespace", c.ns, "--timeout=60s")
	c.probePins(t, false)
	c.kubectl(t, "get", "crd", "cryptomigrationpolicies.valence.isochore.github.io", "workloadcryptosummaries.valence.isochore.github.io", "cryptosunsetrules.valence.isochore.github.io")

	c.install(t)
}

// ambient: ztunnel carries the traffic of the pods, and the summary names the workload and the tunnel.
func ambient(t *testing.T, c *cluster) {
	archive, err := testenv.Download(istioRelease, istioSHA256)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if _, err := run(nil, "tar", "-xzf", archive, "-C", dir, "--strip-components=3", "istio-"+istioVersion+"/manifests/charts"); err != nil {
		t.Fatal(err)
	}
	// Platform gke adds the quota that GKE needs and detects the CNI directory, so it also works on kind.
	for _, r := range []struct{ name, chart, set string }{
		{"istio-base", "base", "global.hub=docker.io/istio"},
		{"istiod", "istio-control/istio-discovery", "global.hub=docker.io/istio,profile=ambient,resources.requests.cpu=10m,resources.requests.memory=64Mi"},
		{"istio-cni", "istio-cni", "global.hub=docker.io/istio,profile=ambient,global.platform=gke,resources.requests.cpu=10m,resources.requests.memory=32Mi"},
		{"ztunnel", "ztunnel", "hub=docker.io/istio,global.platform=gke,resources.requests.cpu=10m,resources.requests.memory=64Mi"},
	} {
		helm(t, "upgrade", "--install", r.name, filepath.Join(dir, r.chart), "--namespace", "istio-system", "--create-namespace",
			"--wait", "--timeout", "5m", "--set", r.set)
	}
	c.kubectl(t, "label", "namespace", c.ns, "istio.io/dataplane-mode=ambient")
	c.trust(t)
	c.apply(t, "ambient.yaml", nil)
	c.rolledOut(t, c.ns, "deployment/web")
	c.clients(t, "callers", "get", 2, 5, "-addr=web."+c.ns+".svc:8443")
	c.rolledOut(t, c.ns, "deployment/callers")
	eventually(t, 2*time.Minute, "an HBONE edge on the workload", func() error {
		var s v1alpha1.WorkloadCryptoSummary
		if err := c.json(&s, "workloadcryptosummaries", "-n", c.ns, "deployment-web"); err != nil {
			return err
		}
		for _, tun := range s.Status.Tunnels {
			if tun.Type == "HBONE" && tun.Edges > 0 {
				t.Logf("deployment-web: %d HBONE edges, KEM level %d", tun.Edges, tun.KemQuantumLevel)
				return nil
			}
		}
		return fmt.Errorf("tunnels %+v", s.Status.Tunnels)
	})
	c.healthy(t, "callers", time.Now().Add(-20*time.Second))
}
