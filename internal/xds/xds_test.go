// SPDX-License-Identifier: Apache-2.0

package xds

import (
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

var update = flag.Bool("update", false, "rewrite the golden files")

func baseConfig() Config {
	return Config{
		Namespace: "payments", Policy: "gw", Gateway: "edge",
		Listeners: []Listener{{
			Name:   "payments/edge/https",
			Chains: []Chain{{Name: "payments/edge/https", Hostname: "pay.example.com", Target: true}},
		}},
		BaselineSecret: "valence/payments/gw/baseline",
		Seed:           0x9e3779b97f4a7c15,
		SDSURL:         "unix:///var/run/valence/sds/sds.sock",
		TelemetryHost:  "valence-cbom-engine.valence-system.svc",
		TelemetryPort:  4317,
	}
}

func TestEnvoyPatchPolicyGolden(t *testing.T) {
	tests := map[string]func(*Config){
		"weight-0": func(c *Config) {},
		"weight-500": func(c *Config) {
			c.WeightBps = 500
			c.CanaryCurves = []string{"X25519MLKEM768", "X25519", "P-256"}
		},
		"weight-2500-exemptions-two-listeners": func(c *Config) {
			c.WeightBps = 2500
			c.Listeners[0].Chains = []Chain{
				{Name: "payments/edge/https", Hostname: "*.example.com", Target: true},
				{Name: "payments/edge/admin", Hostname: "admin.example.com"},
				{Name: "payments/edge/default"},
			}
			c.CanaryCurves = []string{"X25519MLKEM768", "MLKEM1024"}
			c.MinTLS13 = true
			c.Exemptions = []Exemption{{SourceCIDRs: []string{"203.0.113.7/24", "2001:db8::/48"}}, {ServerNames: []string{"legacy.example.com"}}}
			c.ExemptionCurves = []string{"X25519MLKEM768", "X25519", "P-256"}
		},
		"weight-500-existing-certificate": func(c *Config) {
			c.KeepCertificate = true
			c.WeightBps = 500
			c.CanaryCurves = []string{"X25519MLKEM768", "X25519", "P-256"}
		},
		"weight-10000-stek": func(c *Config) {
			c.WeightBps = 10000
			c.CanaryCurves = []string{"X25519MLKEM768", "X25519", "P-256"}
			c.STEK = true
		},
		"weight-9800-http3-baseline-curves": func(c *Config) {
			c.WeightBps = 9800
			c.Listeners = append(c.Listeners, Listener{
				Name: "payments/edge/https-quic", QUIC: true,
				Chains: []Chain{{Name: "payments/edge/https", Hostname: "pay.example.com", Target: true}},
			})
			c.CanaryCurves = []string{"X25519MLKEM768"}
			c.BaselineCurves = []string{"X25519MLKEM768", "X25519", "P-256"}
			c.STEK = true
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			c := baseConfig()
			mutate(&c)
			u, err := EnvoyPatchPolicy(c)
			if err != nil {
				t.Fatal(err)
			}
			got, err := json.MarshalIndent(u.Object, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join("testdata", name+".json")
			if *update {
				if err := os.WriteFile(path, append(got, '\n'), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if d := cmp.Diff(strings.TrimSpace(string(want)), string(got)); d != "" {
				t.Fatalf("golden mismatch (-want +got):\n%s", d)
			}
		})
	}
}

func TestEnvoyPatchPolicyRules(t *testing.T) {
	c := baseConfig()
	c.WeightBps = 10001
	if _, err := EnvoyPatchPolicy(c); err == nil {
		t.Fatal("weight above 10000 was accepted")
	}
	c = baseConfig()
	c.WeightBps = 100
	c.Exemptions = []Exemption{{SourceCIDRs: []string{"203.0.113.0/33"}}}
	if _, err := EnvoyPatchPolicy(c); err == nil {
		t.Fatal("an invalid exemption CIDR was accepted")
	}
	c = baseConfig()
	c.Listeners[0].Chains[0].Target = false
	if _, err := EnvoyPatchPolicy(c); err == nil {
		t.Fatal("a listener without a target chain was accepted")
	}

	// At weight 0 the canary match and the canary copies are absent.
	c = baseConfig()
	u, err := EnvoyPatchPolicy(c)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(u.Object)
	for _, s := range []string{"filter_chain_matcher", "consistent_hashing", "valence-canary-"} {
		if strings.Contains(string(b), s) {
			t.Errorf("weight 0 patch contains %q", s)
		}
	}

	// A patch that keeps the certificate names no secret of the policy and no cluster that Envoy Gateway may not have.
	c.KeepCertificate = true
	c.WeightBps = 500
	if u, err = EnvoyPatchPolicy(c); err != nil {
		t.Fatal(err)
	}
	b, _ = json.Marshal(u.Object)
	for _, s := range []string{"tls_certificate_sds_secret_configs/0", "valence/payments/gw/", SDSClusterName(c.SDSURL)} {
		if strings.Contains(string(b), s) {
			t.Errorf("the patch of an existing certificate contains %q", s)
		}
	}
	c.KeepCertificate = false

	// The threshold is 10000 - weightBps, and the seed is the policy seed.
	c.WeightBps = 9800
	u, err = EnvoyPatchPolicy(c)
	if err != nil {
		t.Fatal(err)
	}
	b, _ = json.Marshal(u.Object)
	for _, s := range []string{`"threshold":200`, `"modulo":10000`, `"seed":"11400714819323198485"`} {
		if !strings.Contains(string(b), s) {
			t.Errorf("patch lacks %s", s)
		}
	}
}

func TestSDSClusterName(t *testing.T) {
	// Envoy Gateway v1.10.1 internal/xds/translator/sds_test.go names this socket so.
	got := SDSClusterName("unix:///var/run/valence/sds/sds.sock")
	if !strings.HasPrefix(got, "sds_var_run_valence_sds_sds.sock_") || len(got) != len("sds_var_run_valence_sds_sds.sock_")+32 {
		t.Fatalf("SDSClusterName = %q", got)
	}
}
