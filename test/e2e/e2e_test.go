// SPDX-License-Identifier: Apache-2.0

//go:build e2e

// Package e2e tests the installed product: the Helm chart with the real images, real workloads and
// real traffic, driven only through the Kubernetes API (make e2e). All traffic starts inside the
// cluster, so the suite needs only a kubeconfig and an image registry.
package e2e

import (
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// Parallel scenarios use their own namespaces. The others change what all pods share, so they run one
// after the other when the parallel ones are done, and uninstall is the last.
var (
	parallel = map[string]func(*testing.T, *cluster){
		"inventory":        inventory,
		"downstream":       downstream,
		"kept-listeners":   keptListeners,
		"kept-pods":        keptPods,
		"upstream":         upstream,
		"replica":          replica,
		"pod-certificates": podCertificates,
		"failing-canary":   failingCanary,
		"sunset":           sunset,
	}
	serial = []struct {
		name string
		run  func(*testing.T, *cluster)
	}{
		// Istio changes the pod network of every node.
		{"ambient", ambient},
		{"lockout", lockout},
		{"operator-outage", operatorOutage},
		{"failover", failover},
		{"namespaces", namespaces},
		{"upgrade", upgrade},
		// After the upgrade, every component has made new connections.
		{"self-cbom", selfCBOM},
		{"uninstall", uninstall},
	}
)

func TestE2E(t *testing.T) {
	only := os.Getenv("E2E_RUN")
	selected := func(name string) bool { return only == "" || slices.Contains(strings.Split(only, ","), name) }
	known := len(only) == 0
	for name := range parallel {
		known = known || selected(name)
	}
	for _, s := range serial {
		known = known || selected(s.name)
	}
	if !known {
		t.Fatalf("E2E_RUN=%q names no scenario", only)
	}
	c := connect(t)
	c.install(t)
	scenario := func(name string, run func(*testing.T, *cluster)) func(*testing.T) {
		return func(t *testing.T) {
			start := time.Now()
			c := c.in(t, "e2e-"+name)
			run(t, c)
			t.Logf("%s took %s", name, time.Since(start).Round(time.Second))
		}
	}
	t.Run("parallel", func(t *testing.T) {
		for name, run := range parallel {
			if selected(name) {
				t.Run(name, func(t *testing.T) {
					t.Parallel()
					scenario(name, run)(t)
				})
			}
		}
	})
	for _, s := range serial {
		if selected(s.name) {
			t.Run(s.name, scenario(s.name, s.run))
		}
	}
}
