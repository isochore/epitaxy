// SPDX-License-Identifier: Apache-2.0

package rollout_test

import (
	"bytes"
	"testing"

	"k8s.io/apimachinery/pkg/types"

	v1alpha1 "github.com/isoyuki/valence/api/v1alpha1"
	"github.com/isoyuki/valence/internal/featuregate"
)

func TestTicketKeysOfTwoTenants(t *testing.T) {
	a := gatewayFixture(t, "shop", func(p *v1alpha1.CryptoMigrationPolicy) { p.Name = "prod-gw" })
	b := gatewayFixture(t, "shop-prod", nil)
	p := startOperator(t, featuregate.Gates{featuregate.EnvoyMLDSACertificates: true})
	connectAgents(t, p)
	key := func(k types.NamespacedName) []byte {
		drive(t, p, k, []string{k.Namespace, envoyNamespace}, func(*v1alpha1.CryptoMigrationPolicy) bool {
			return agents["node-a"].Directive(k).GetStekRing().GetActive() != nil
		}, soakWhenProgrammed(soak))
		return agents["node-a"].Directive(k).GetStekRing().GetActive().GetKey()
	}
	if bytes.Equal(key(a), key(b)) {
		t.Fatalf("policies %s and %s share their session ticket keys", a, b)
	}
}
