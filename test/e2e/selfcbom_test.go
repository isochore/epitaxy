// SPDX-License-Identifier: Apache-2.0

//go:build e2e

package e2e

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	agilityv1alpha1 "github.com/isochore/valence/api/agility/v1alpha1"
)

// selfCBOM writes the verified LiveCBOM of the Valence components, which the release publishes as
// the CBOM of Valence itself. The sensor skips its own connections, so the probe has no document:
// the one of the engine names it as a caller.
func selfCBOM(t *testing.T, c *cluster) {
	dir := os.Getenv("E2E_SELF_CBOM")
	if dir == "" {
		dir = "../../bin/self-cbom"
	}
	if err := errors.Join(os.RemoveAll(dir), os.MkdirAll(dir, 0o755)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if t.Failed() {
			out, _ := c.try("get", "workloadcryptosummaries,livecboms", "-n", system)
			t.Logf("documents of %s:\n%s", system, out)
		}
	})
	for _, name := range []string{
		"deployment-valence-operator", "deployment-valence-apiserver", "deployment-valence-cbom-engine",
		"daemonset-valence-credential-agent",
	} {
		eventually(t, 3*time.Minute, "LiveCBOM "+name, func() error {
			var l agilityv1alpha1.LiveCBOM
			if err := c.json(&l, "livecboms", "-n", system, name); err != nil {
				return err
			}
			if len(l.Status.Conditions) != 1 || l.Status.Conditions[0].Status != "True" {
				return fmt.Errorf("conditions %+v", l.Status.Conditions)
			}
			var bom struct {
				SpecVersion string
				Components  []struct{ Type string }
			}
			if err := json.Unmarshal(l.Bom.Raw, &bom); err != nil {
				return err
			}
			if bom.SpecVersion != "1.7" || !slices.ContainsFunc(bom.Components, func(c struct{ Type string }) bool { return c.Type == "cryptographic-asset" }) {
				return fmt.Errorf("not a CycloneDX 1.7 document with cryptography: %s", l.Bom.Raw)
			}
			if name == "deployment-valence-cbom-engine" && !bytes.Contains(l.Bom.Raw, []byte("/sa/valence-probe\"")) {
				return fmt.Errorf("the probe is not a caller: %s", l.Bom.Raw)
			}
			return os.WriteFile(filepath.Join(dir, name+".cdx.json"), l.Bom.Raw, 0o644)
		})
	}
}
