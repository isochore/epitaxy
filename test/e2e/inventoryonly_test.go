// SPDX-License-Identifier: Apache-2.0

//go:build e2e

package e2e

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	v1alpha1 "github.com/isochore/valence/api/v1alpha1"
)

// TestInventoryOnly installs only the inventory in a cluster that has neither cert-manager nor a
// registry (make test-inventory-kind). On a Kubernetes version of the full installation it then
// changes to that.
func TestInventoryOnly(t *testing.T) {
	platform := connect(t)
	install := func(args ...string) error {
		_, err := run(nil, "helm", append([]string{
			"upgrade", "--install", "valence", chart, "--namespace", system, "--create-namespace", "--wait", "--timeout", "5m",
			"--values", imageVals, "--set=inventoryOnly=true", "--set=engine.extraArgs={--summary-interval=5s,--summary-window=1m}",
		}, args...)...)
		return err
	}
	if err := install(); err != nil {
		t.Fatal(err)
	}
	c := platform.in(t, "e2e-inventory-only")
	c.apply(t, "inventory-only.yaml", map[string]any{"Clients": map[string]string{"hybrid": "X25519MLKEM768,x25519", "classical": "x25519"}})
	c.rolledOut(t, c.ns, "deployment/server", "deployment/hybrid", "deployment/classical")

	caller := "spiffe://cluster.local/ns/" + c.ns + "/sa/classical"
	summary := func() (v1alpha1.WorkloadCryptoSummaryStatus, error) {
		var s v1alpha1.WorkloadCryptoSummary
		err := c.json(&s, "workloadcryptosummaries", "-n", c.ns, "deployment-server")
		return s.Status, err
	}
	eventually(t, 2*time.Minute, "the summary names the classical caller", func() error {
		s, err := summary()
		if err != nil {
			return err
		}
		classes, blocking := s.HandshakesByGroupClass, s.TopBlockingLegacyCallers
		if classes == nil || classes.HybridMLKEM == 0 || classes.Classical == 0 || s.MinObservedKemQuantumLevel != 0 ||
			len(blocking) != 1 || blocking[0].Identity != caller || blocking[0].NamedGroup != 29 || blocking[0].WithoutHybridOffer == 0 {
			return fmt.Errorf("group classes %+v, blocking callers %+v; want both classes and only %s with group 29", classes, blocking, caller)
		}
		return nil
	})
	t.Logf("\n%s", c.kubectl(t, "get", "workloadcryptosummaries", "-n", c.ns))

	policy := `{"apiVersion": "valence.isochore.github.io/v1alpha1", "kind": "CryptoMigrationPolicy", "metadata": {"name": "server", "namespace": "` + c.ns + `"}}`
	if _, err := run([]byte(policy), "kubectl", "apply", "-f", "-"); err == nil || !strings.Contains(err.Error(), `no matches for kind "CryptoMigrationPolicy"`) {
		t.Errorf("a policy that nothing acts on: got %v", err)
	}

	// The documented renewal, and a new leader that has only the status: the classical client is
	// gone, and the probes must accept the new certificate.
	c.kubectl(t, "scale", "deployment/classical", "-n", c.ns, "--replicas=0")
	c.kubectl(t, "wait", "--for=delete", "pod", "-l", "app=classical", "-n", c.ns, "--timeout=60s")
	const engine = "app.kubernetes.io/name=valence-cbom-engine"
	c.kubectl(t, "delete", "secret", "valence-cbom-engine-tls", "-n", system)
	if err := install(); err != nil {
		t.Fatal(err)
	}
	c.kubectl(t, "delete", "pod", "-n", system, "-l", engine)
	restarted := time.Now()
	c.rolledOut(t, system, "deployment/valence-cbom-engine")
	eventually(t, 4*time.Minute, "flows with the new certificate, and the caller of before", func() error {
		s, err := summary()
		if err != nil {
			return err
		}
		if s.ObservedAt == nil || s.ObservedAt.Before(&metav1.Time{Time: restarted}) || s.HandshakesByGroupClass == nil || s.HandshakesByGroupClass.HybridMLKEM == 0 {
			return fmt.Errorf("no flow after %s: %+v", restarted.Format(time.RFC3339), s)
		}
		if e := s.CallerEvidence; e == nil || len(e.Callers) == 0 || e.Callers[0].Identity != caller {
			t.Fatalf("caller evidence %+v, want %s", e, caller)
		}
		return nil
	})
	absent := regexp.MustCompile(`"level":"(WARN|ERROR)".*(agent|polic|discovery)`)
	for _, app := range []string{engine, "app.kubernetes.io/name=valence-probe"} {
		for line := range strings.Lines(c.kubectl(t, "logs", "-n", system, "-l", app, "--tail=-1")) {
			if absent.MatchString(line) {
				t.Errorf("%s: %s", app, line)
			}
		}
	}

	var version struct{ Minor string }
	if err := json.Unmarshal([]byte(c.kubectl(t, "get", "--raw", "/version")), &version); err != nil {
		t.Fatal(err)
	}
	minor, err := strconv.Atoi(strings.TrimRight(version.Minor, "+"))
	if err != nil {
		t.Fatal(err)
	}
	if minor < 36 {
		if err := install("--set=inventoryOnly=false,cbom.ociRepository=registry.example.com/valence"); err == nil || !strings.Contains(err.Error(), "needs Kubernetes 1.36") {
			t.Errorf("the full installation on Kubernetes 1.%d: got %v", minor, err)
		}
		silentNode(t, c, summary)
		c.probePins(t, true)
		helm(t, "uninstall", "valence", "--namespace", system, "--wait", "--timeout", "5m")
		c.probePins(t, false)
		return
	}
	platform.install(t)
	inventory(t, platform.in(t, "e2e-inventory"))
}

// silentNode stops the probes. The summary must name the node that nobody observes, and the time
// without evidence of a classical caller must start again after the gap.
func silentNode(t *testing.T, c *cluster, summary func() (v1alpha1.WorkloadCryptoSummaryStatus, error)) {
	evidence := func(want string, ok func(*v1alpha1.CallerEvidence) bool) *v1alpha1.CallerEvidence {
		t.Helper()
		var e *v1alpha1.CallerEvidence
		eventually(t, 5*time.Minute, want, func() error {
			s, err := summary()
			if err != nil {
				return err
			}
			if e = s.CallerEvidence; e == nil || !ok(e) {
				return fmt.Errorf("caller evidence %+v", e)
			}
			return nil
		})
		return e
	}
	node := c.kubectl(t, "get", "pod", "-n", c.ns, "-l", "app=server", "-o", "jsonpath={.items[0].spec.nodeName}")
	selector := func(op string) {
		c.kubectl(t, "patch", "daemonset", "valence-probe", "-n", system, "--type=json",
			`-p=[{"op": "`+op+`", "path": "/spec/template/spec/nodeSelector/valence-e2e~1none", "value": "true"}]`)
	}
	selector("add")
	evidence("the summary names the silent node", func(e *v1alpha1.CallerEvidence) bool { return slices.Contains(e.UnobservedNodes, node) })
	back := time.Now()
	selector("remove")
	e := evidence("the node is observed again", func(e *v1alpha1.CallerEvidence) bool { return len(e.UnobservedNodes) == 0 })
	if e.LastGap == nil || e.LastGap.Time.Before(back.Add(-time.Minute)) {
		t.Errorf("last gap %v, want the end of the silence after %s", e.LastGap, back.Format(time.RFC3339))
	}
}
