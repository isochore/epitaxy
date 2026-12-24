// SPDX-License-Identifier: Apache-2.0

package rollout

import (
	"errors"
	"testing"

	"github.com/google/go-cmp/cmp"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	gwapiv1 "sigs.k8s.io/gateway-api/apis/v1"

	v1alpha1 "github.com/isochore/epitaxy/api/v1alpha1"
	"github.com/isochore/epitaxy/internal/xds"
)

func TestGatewayListeners(t *testing.T) {
	ref := func(kind, name, section string) gwapiv1.LocalPolicyTargetReferenceWithSectionName {
		r := gwapiv1.LocalPolicyTargetReferenceWithSectionName{LocalPolicyTargetReference: gwapiv1.LocalPolicyTargetReference{
			Group: gwapiv1.GroupName, Kind: gwapiv1.Kind(kind), Name: gwapiv1.ObjectName(name),
		}}
		if section != "" {
			r.SectionName = ptr.To(gwapiv1.SectionName(section))
		}
		return r
	}
	for _, tt := range []struct {
		name   string
		refs   []gwapiv1.LocalPolicyTargetReferenceWithSectionName
		want   []gwapiv1.SectionName
		reason string
	}{
		{"two listeners", []gwapiv1.LocalPolicyTargetReferenceWithSectionName{ref("Gateway", "edge", "https"), ref("Gateway", "edge", "admin")}, []gwapiv1.SectionName{"https", "admin"}, ""},
		{"no reference", nil, nil, "GatewayRequired"},
		{"second reference is an HTTPRoute", []gwapiv1.LocalPolicyTargetReferenceWithSectionName{ref("Gateway", "edge", "https"), ref("HTTPRoute", "shop", "")}, nil, "GatewayRequired"},
		{"second reference without a listener", []gwapiv1.LocalPolicyTargetReferenceWithSectionName{ref("Gateway", "edge", "https"), ref("Gateway", "edge", "")}, nil, "SectionNameRequired"},
		{"two Gateways", []gwapiv1.LocalPolicyTargetReferenceWithSectionName{ref("Gateway", "edge", "https"), ref("Gateway", "inner", "https")}, nil, "MultipleGateways"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, got, err := gatewayListeners(&v1alpha1.CryptoMigrationPolicy{Spec: v1alpha1.CryptoMigrationPolicySpec{TargetRefs: tt.refs}})
			reason := ""
			if u := (*unresolved)(nil); errors.As(err, &u) {
				reason = u.reason
			}
			if reason != tt.reason || !cmp.Equal(got, tt.want) {
				t.Fatalf("listeners %v, reason %q", got, reason)
			}
		})
	}
}

func TestGeneratedListeners(t *testing.T) {
	gw := &gwapiv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "edge"}}
	add := func(name string, port gwapiv1.PortNumber, protocol gwapiv1.ProtocolType, hostname string, programmed metav1.ConditionStatus) {
		l := gwapiv1.Listener{Name: gwapiv1.SectionName(name), Port: port, Protocol: protocol}
		if hostname != "" {
			l.Hostname = ptr.To(gwapiv1.Hostname(hostname))
		}
		gw.Spec.Listeners = append(gw.Spec.Listeners, l)
		gw.Status.Listeners = append(gw.Status.Listeners, gwapiv1.ListenerStatus{Name: l.Name, Conditions: []metav1.Condition{{Type: "Programmed", Status: programmed}}})
	}
	add("broken", 443, gwapiv1.HTTPSProtocolType, "broken.example.com", metav1.ConditionFalse)
	add("web", 443, gwapiv1.HTTPSProtocolType, "web.example.com", metav1.ConditionTrue)
	add("other", 443, gwapiv1.HTTPSProtocolType, "*", metav1.ConditionTrue)
	add("pay", 443, gwapiv1.HTTPSProtocolType, "pay.example.com", metav1.ConditionTrue)
	add("admin", 8443, gwapiv1.HTTPSProtocolType, "admin.example.com", metav1.ConditionTrue)
	targets := []gwapiv1.SectionName{"broken", "web", "pay", "admin"}

	chains := []xds.Chain{
		{Name: "shop/edge/web", Hostname: "web.example.com", Target: true},
		{Name: "shop/edge/other"},
		{Name: "shop/edge/pay", Hostname: "pay.example.com", Target: true},
	}
	for _, tt := range []struct {
		name    string
		port    gwapiv1.PortNumber
		targets []gwapiv1.SectionName
		quic    bool
		want    []xds.Listener
	}{
		{"two targets on one port", 443, targets, true, []xds.Listener{
			{Name: "shop/edge/web", Chains: chains}, {Name: "shop/edge/web-quic", QUIC: true, Chains: chains},
		}},
		{"a target on another port", 8443, targets, false, []xds.Listener{
			{Name: "shop/edge/admin", Chains: []xds.Chain{{Name: "shop/edge/admin", Hostname: "admin.example.com", Target: true}}},
		}},
		{"the only target is not programmed", 443, []gwapiv1.SectionName{"broken"}, false, nil},
	} {
		if d := cmp.Diff(tt.want, GeneratedListeners(gw, tt.port, tt.targets, tt.quic)); d != "" {
			t.Errorf("%s (-want +got):\n%s", tt.name, d)
		}
	}
}
