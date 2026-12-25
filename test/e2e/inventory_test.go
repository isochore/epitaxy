// SPDX-License-Identifier: Apache-2.0

//go:build e2e

package e2e

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	agilityv1alpha1 "github.com/isochore/epitaxy/api/agility/v1alpha1"
	v1alpha1 "github.com/isochore/epitaxy/api/v1alpha1"
)

// clients starts traffic of the peer application. A replica count of 0 means one pod per node.
func (c *cluster) clients(t *testing.T, name, command string, replicas, rate int, args ...string) {
	t.Helper()
	c.apply(t, "clients.yaml", map[string]any{"Name": name, "Command": command, "Replicas": replicas, "Rate": rate, "Args": args})
}

// inventory: a mixed set of workloads without a policy appears in the summaries and in the verified
// LiveCBOM documents, and cosign accepts a published document.
func inventory(t *testing.T, c *cluster) {
	c.trust(t)
	c.apply(t, "inventory.yaml", nil)
	c.rolledOut(t, c.ns, "deployment/hybrid", "deployment/classical", "deployment/quic", "deployment/ssh", "deployment/legacy-clients", "deployment/egress")
	c.clients(t, "tls-clients", "get", 1, 2, "-addr=hybrid."+c.ns+".svc:8443")
	c.clients(t, "quic-clients", "quic-get", 1, 2, "-addr=quic."+c.ns+".svc:8443")

	fingerprint := func(secret string) string {
		b, err := base64.StdEncoding.DecodeString(c.kubectl(t, "get", "secret", "-n", c.ns, secret, "-o", `jsonpath={.data.tls\.crt}`))
		if err != nil {
			t.Fatal(err)
		}
		block, _ := pem.Decode(b)
		if block == nil {
			t.Fatalf("Secret %s has no certificate", secret)
		}
		return fmt.Sprintf("%x", sha256.Sum256(block.Bytes))
	}
	type want struct {
		kem   int32
		quic  bool
		terms []string // of the CycloneDX document
	}
	wants := map[string]want{
		"deployment-hybrid":    {3, false, []string{"X25519MLKEM768", "ML-KEM-768", `"1.3"`, fingerprint("hybrid-tls")}},
		"deployment-classical": {0, false, []string{`"1.2"`, fingerprint("classical-tls")}},
		"deployment-quic":      {3, true, []string{"X25519MLKEM768"}},
		"deployment-ssh":       {3, false, []string{"mlkem768x25519-sha256"}},
	}
	for name, w := range wants {
		var s v1alpha1.WorkloadCryptoSummary
		eventually(t, 2*time.Minute, "summary "+name, func() error {
			if err := c.json(&s, "workloadcryptosummaries", "-n", c.ns, name); err != nil {
				return err
			}
			if s.Status.MinObservedKemQuantumLevel != w.kem || s.Status.HasQuicListener != w.quic {
				return fmt.Errorf("KEM level %d, QUIC %t; want %d, %t", s.Status.MinObservedKemQuantumLevel, s.Status.HasQuicListener, w.kem, w.quic)
			}
			return nil
		})
		eventually(t, 2*time.Minute, "LiveCBOM "+name, func() error {
			var l agilityv1alpha1.LiveCBOM
			if err := c.json(&l, "livecboms", "-n", c.ns, name); err != nil {
				return err
			}
			if len(l.Status.Conditions) != 1 || l.Status.Conditions[0].Status != "True" {
				return fmt.Errorf("conditions %+v", l.Status.Conditions)
			}
			b, err := json.Marshal(l)
			if err != nil {
				return err
			}
			for _, term := range w.terms {
				if !strings.Contains(string(b), term) {
					return fmt.Errorf("the document does not name %s: %s", term, b)
				}
			}
			return nil
		})
	}
	eventually(t, 2*time.Minute, "outbound posture of deployment-egress", func() error {
		var s v1alpha1.WorkloadCryptoSummary
		if err := c.json(&s, "workloadcryptosummaries", "-n", c.ns, "deployment-egress"); err != nil {
			return err
		}
		level, to := s.Status.MinOutboundKemQuantumLevel, s.Status.TopClassicalDestinations
		if level == nil || *level != 0 || len(to) == 0 || to[0].NamedGroup != 29 {
			return fmt.Errorf("outbound KEM level %v, destinations %+v; want level 0 and a destination with X25519", level, to)
		}
		t.Logf("outbound destinations: %+v", to)
		return nil
	})
	// All runs of a CronJob are one workload.
	eventually(t, 3*time.Minute, "summary cronjob-backup", func() error {
		var s v1alpha1.WorkloadCryptoSummary
		if err := c.json(&s, "workloadcryptosummaries", "-n", c.ns, "cronjob-backup"); err != nil {
			return err
		}
		if len(s.OwnerReferences) != 1 || s.OwnerReferences[0].Kind != "CronJob" || s.OwnerReferences[0].Name != "backup" {
			return fmt.Errorf("owners %+v", s.OwnerReferences)
		}
		return nil
	})
	if out := c.kubectl(t, "get", "workloadcryptosummaries", "-n", c.ns, "-o", "name"); strings.Contains(out, "/job-backup-") {
		t.Errorf("a run of the CronJob has a summary of its own:\n%s", out)
	}

	// The lists that a user reads first.
	for _, kind := range []string{"workloadcryptosummaries", "livecboms"} {
		out := c.kubectl(t, "get", kind, "-n", c.ns)
		t.Logf("kubectl get %s\n%s", kind, out)
		for name := range wants {
			if !strings.Contains(out, name) {
				t.Errorf("kubectl get %s does not list %s", kind, name)
			}
		}
	}

	var s v1alpha1.WorkloadCryptoSummary
	if err := c.json(&s, "workloadcryptosummaries", "-n", c.ns, "deployment-hybrid"); err != nil {
		t.Fatal(err)
	}
	c.cosign(t, s.Status.LatestCbomOciUri, s.Status.LatestCbomDigest)
}

// cosign verifies a published document in the cluster, where the registry is, and compares its
// posture digest with the summary.
func (c *cluster) cosign(t *testing.T, uri, posture string) {
	t.Helper()
	const job = "e2e-cosign"
	_, _ = c.try("delete", "job,configmap", job, "-n", system, "--ignore-not-found")
	c.apply(t, "cosign.yaml", map[string]any{"Version": os.Getenv("COSIGN_VERSION"), "URI": uri})
	t.Cleanup(func() { _, _ = c.try("delete", "job,configmap", job, "-n", system) })
	eventually(t, 3*time.Minute, "cosign", func() error {
		phase, err := c.try("get", "job", job, "-n", system, "-o", "jsonpath={.status.succeeded}/{.status.failed}")
		if err != nil {
			return err
		}
		if phase == "/1" {
			t.Fatalf("cosign rejects %s:\n%s", uri, c.kubectl(t, "logs", "-n", system, "job/"+job))
		}
		if phase != "1/" {
			return errors.New("the job runs")
		}
		return nil
	})
	for line := range strings.Lines(c.kubectl(t, "logs", "-n", system, "job/"+job)) {
		var envelope struct{ Payload string }
		if json.Unmarshal([]byte(line), &envelope) != nil || envelope.Payload == "" {
			continue
		}
		b, err := base64.StdEncoding.DecodeString(envelope.Payload)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), posture) {
			t.Fatalf("the verified statement of %s does not hold posture digest %s", uri, posture)
		}
		t.Logf("cosign verified %s", uri)
		return
	}
	t.Fatal("cosign printed no statement")
}
