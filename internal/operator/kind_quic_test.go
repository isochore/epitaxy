// SPDX-License-Identifier: Apache-2.0

//go:build kind

package operator_test

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// quicSplit measures the cohort split on the QUIC listener. The client binds
// to extra addresses on the bridge of the cluster network; the Envoy Service
// has externalTrafficPolicy Local, so Envoy sees those source addresses.
func quicSplit(t *testing.T, c client.Client, node string) {
	t.Helper()
	var svcs corev1.ServiceList
	if err := c.List(context.Background(), &svcs, client.InNamespace("envoy-gateway-system"), client.MatchingLabels{"gateway.envoyproxy.io/owning-gateway-name": "edge"}); err != nil || len(svcs.Items) != 1 {
		t.Fatalf("Envoy service: %v", err)
	}
	var port int32
	for _, p := range svcs.Items[0].Spec.Ports {
		if p.Port == 443 && p.Protocol == corev1.ProtocolUDP {
			port = p.NodePort
		}
	}
	if port == 0 || svcs.Items[0].Spec.ExternalTrafficPolicy != corev1.ServiceExternalTrafficPolicyLocal {
		t.Fatalf("Envoy service ports %v, traffic policy %s", svcs.Items[0].Spec.Ports, svcs.Items[0].Spec.ExternalTrafficPolicy)
	}
	id, err := exec.Command("docker", "network", "inspect", clusterName, "-f", "{{.Id}}").Output()
	if err != nil {
		t.Fatal(err)
	}
	bridge := "br-" + strings.TrimSpace(string(id))[:12]
	nodeAddr := netip.MustParseAddr(node)
	b := nodeAddr.As4()
	var addrs []netip.Addr
	for i := range 120 {
		a := netip.AddrFrom4([4]byte{b[0], b[1], 240, byte(i + 1)})
		if out, err := exec.Command("sudo", "ip", "addr", "add", a.String()+"/16", "dev", bridge).CombinedOutput(); err != nil {
			t.Fatalf("add %s to %s: %v %s", a, bridge, err, out)
		}
		t.Cleanup(func() { _ = exec.Command("sudo", "ip", "addr", "del", a.String()+"/16", "dev", bridge).Run() })
		addrs = append(addrs, a)
	}
	dst := &net.UDPAddr{IP: net.IP(b[:]), Port: int(port)}
	quicHello := func(src netip.Addr) (string, error) {
		udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: src.AsSlice()})
		if err != nil {
			return "", err
		}
		tr := &quic.Transport{Conn: udp}
		defer func() { _ = tr.Close() }()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		conn, err := tr.Dial(ctx, dst, &tls.Config{ServerName: "pay.smoke.example", InsecureSkipVerify: true, NextProtos: []string{"h3"}}, &quic.Config{}) //nolint:gosec // the test reads which certificate Envoy serves
		if err != nil {
			return "", err
		}
		defer func() { _ = conn.CloseWithError(0, "") }()
		return conn.ConnectionState().TLS.PeerCertificates[0].Subject.CommonName, nil
	}
	poll(t, 2*time.Minute, "a QUIC handshake", func() (bool, string) {
		_, err := quicHello(addrs[0])
		return err == nil, fmt.Sprint(err)
	})
	canary, match := 0, 0
	for _, a := range addrs {
		cn, err := quicHello(a)
		if err != nil {
			cn, err = quicHello(a)
		}
		if err != nil {
			t.Fatalf("QUIC from %s: %v", a, err)
		}
		if cn == "canary" {
			canary++
		}
		if (cn == "canary") == canaryOf(a.String()) {
			match++
		}
	}
	t.Logf("QUIC: %d addresses, canary share %.3f, prediction matches %d", len(addrs), float64(canary)/float64(len(addrs)), match)
	if match != len(addrs) {
		t.Errorf("the QUIC listener split %d of %d addresses as the hash predicts", match, len(addrs))
	}
}
