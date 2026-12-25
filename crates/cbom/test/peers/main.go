// SPDX-License-Identifier: Apache-2.0

// Command peers drives epitaxy-cbom-engine in the kind test with the real protobuf contracts:
// a probe that reports flows with its bound token, an Envoy access logger with a client
// certificate, and the operator's CohortFeed client with its breaker window.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"strings"
	"time"

	"github.com/go-logr/stdr"
	collogs "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	common "go.opentelemetry.io/proto/otlp/common/v1"
	logs "go.opentelemetry.io/proto/otlp/logs/v1"
	"golang.org/x/crypto/bcrypt"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/isochore/epitaxy/internal/breaker"
	"github.com/isochore/epitaxy/internal/channel"
	"github.com/isochore/epitaxy/internal/cohortfeed"
	agilityv1 "github.com/isochore/epitaxy/proto/epitaxy/agility/v1"
)

const engineName = "epitaxy-cbom-engine.epitaxy-system.svc"

var (
	addr     = flag.String("addr", engineName+":8443", "engine address")
	caFile   = flag.String("ca", "/etc/epitaxy/ca/ca.crt", "internal CA")
	token    = flag.String("token", "/var/run/secrets/epitaxy/engine/token", "projected token, audience epitaxy-cbom-engine")
	node     = flag.String("node", os.Getenv("NODE_NAME"), "node name in the batches")
	peer     = flag.String("peer", "", "peer_identity of the flows: <namespace>/<pod>")
	seconds  = flag.Int("seconds", 20, "how long to report")
	group    = flag.String("group", "X25519MLKEM768", "downstream TLS group of the access log records")
	chain    = flag.String("chain", "epitaxy-canary-gw-0", "filter chain name of the records")
	connPfx  = flag.String("conn", "a", "connection ID prefix")
	peerSAN  = flag.String("peer-san", "spiffe://cluster.local/ns/payments/sa/checkout", "downstream peer URI SAN of the access log records")
	count    = flag.Int("count", 20, "access log records")
	certFile = flag.String("cert", "/etc/epitaxy/telemetry/tls.crt", "telemetry client certificate")
	keyFile  = flag.String("key", "/etc/epitaxy/telemetry/tls.key", "telemetry client key")
	noCert   = flag.Bool("no-cert", false, "send without a client certificate")
	loop     = flag.Bool("loop", false, "send the records every 2 s until stopped")
	failing  = flag.Bool("expect-fail", false, "succeed only when the engine refuses the export")
)

func main() {
	if len(os.Args) < 2 {
		log.Fatal("usage: peers <mode> [flags]")
	}
	mode := os.Args[1]
	if err := flag.CommandLine.Parse(os.Args[2:]); err != nil {
		log.Fatal(err)
	}
	limit := 3 * time.Minute
	if *loop || mode == "sleep" {
		limit = 24 * time.Hour
	}
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	err := run(ctx, mode)
	cancel()
	if err != nil {
		log.Fatal(err)
	}
}

func run(ctx context.Context, mode string) error {
	var err error
	switch mode {
	case "probe":
		err = probe(ctx)
	case "probe-other-node":
		err = probeOtherNode(ctx)
	case "otlp":
		err = otlp(ctx)
		if *failing {
			if err == nil {
				err = errors.New("the engine accepted an export without a valid client certificate")
			} else {
				log.Printf("refused as expected: %v", err)
				err = nil
			}
		}
	case "feed":
		err = feed(ctx)
	case "sleep":
		<-ctx.Done()
	case "htpasswd":
		var h []byte
		h, err = bcrypt.GenerateFromPassword([]byte(flag.Arg(1)), bcrypt.DefaultCost)
		fmt.Printf("%s:%s\n", flag.Arg(0), h)
	default:
		err = fmt.Errorf("unknown mode %q", mode)
	}
	return err
}

func dial() (*grpc.ClientConn, error) {
	conf, err := channel.ClientTLS(*caFile, engineName)
	if err != nil {
		return nil, err
	}
	// Only the leader listens, so a call waits until a connection reaches it.
	return grpc.NewClient(*addr, channel.RedialEngine(), grpc.WithDefaultCallOptions(grpc.WaitForReady(true)), grpc.WithTransportCredentials(credentials.NewTLS(conf)), grpc.WithPerRPCCredentials(channel.TokenFile(*token)))
}

func flows(gen uint64) []*agilityv1.FlowCryptoSummary {
	f := func(cohort agilityv1.TrafficCohort, peer string, group uint32, offered []uint32, hs, fail uint64) *agilityv1.FlowCryptoSummary {
		return &agilityv1.FlowCryptoSummary{
			WorkloadNamespace: "payments", WorkloadName: "payments-api", WorkloadKind: "Deployment",
			PeerIdentity: peer, Cohort: cohort, TlsVersion: 0x0304, CipherSuite: 0x1301, NamedGroup: group,
			GroupClass: agilityv1.GroupClass_GROUP_CLASS_HYBRID_MLKEM, Transport: agilityv1.Transport_TRANSPORT_TCP_TLS,
			Role: agilityv1.Role_ROLE_SERVER, MinObservedMssBytes: 1400, HandshakeSuccessCount: hs - fail,
			AbortServerAlertCount: fail, PrefixCappedHandshakeCount: hs, PrefixCappedFailureCount: fail,
			PostShAbortCount: fail, HandshakeRetransCount: 1, PolicyNamespace: "payments", PolicyName: "gw",
			RolloutGeneration: gen, OfferedGroups: offered,
		}
	}
	// A connection that the workload opened to a server outside the cluster.
	out := f(agilityv1.TrafficCohort_TRAFFIC_COHORT_UNSPECIFIED, "198.51.100.0/24", 0x001D, []uint32{0x001D}, 2, 0)
	out.Role, out.PeerAddress = agilityv1.Role_ROLE_CLIENT, []byte{198, 51, 100, 7}
	return []*agilityv1.FlowCryptoSummary{
		out,
		// A caller that offers and gets a hybrid group, and one without a hybrid offer.
		f(agilityv1.TrafficCohort_TRAFFIC_COHORT_CANARY, *peer, 0x11EC, []uint32{0x11EC, 0x001D}, 10, 1),
		f(agilityv1.TrafficCohort_TRAFFIC_COHORT_BASELINE, "203.0.113.0/24", 0x001D, []uint32{0x001D, 0x0017}, 50, 1),
	}
}

func probe(ctx context.Context) error {
	conn, err := dial()
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	stream, err := agilityv1.NewTelemetryIngestClient(conn).Report(ctx)
	if err != nil {
		return err
	}
	for i := 0; i < *seconds; i++ {
		start := time.Now().Truncate(time.Second)
		if err := stream.Send(&agilityv1.CryptoTelemetryBatch{
			NodeName: *node, WindowStart: timestamppb.New(start), WindowEnd: timestamppb.New(start.Add(time.Second)),
			Flows: flows(3), KernelGuardSelfTest: agilityv1.KernelGuardSelfTest_KERNEL_GUARD_SELF_TEST_PASSED,
		}); err != nil {
			// The server ended the stream: its status says why.
			if _, rerr := stream.CloseAndRecv(); rerr != nil {
				return rerr
			}
			return fmt.Errorf("send batch: %w", err)
		}
		time.Sleep(time.Until(start.Add(time.Second)))
	}
	ack, err := stream.CloseAndRecv()
	if err != nil {
		return err
	}
	log.Printf("ack: accepted_flows=%d late_flows=%d", ack.GetAcceptedFlows(), ack.GetLateFlows())
	if ack.GetAcceptedFlows() == 0 {
		return errors.New("the engine accepted no flow")
	}
	return nil
}

// probeOtherNode succeeds when the engine refuses a batch for another node.
func probeOtherNode(ctx context.Context) error {
	conn, err := dial()
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	stream, err := agilityv1.NewTelemetryIngestClient(conn).Report(ctx)
	if err != nil {
		return err
	}
	now := time.Now()
	if err := stream.Send(&agilityv1.CryptoTelemetryBatch{NodeName: "another-node", WindowStart: timestamppb.New(now), WindowEnd: timestamppb.New(now), Flows: flows(3)}); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	_, err = stream.CloseAndRecv()
	if err == nil || !strings.Contains(err.Error(), "PermissionDenied") {
		return fmt.Errorf("the engine accepted a batch for another node: %w", err)
	}
	log.Printf("refused as expected: %v", err)
	return nil
}

func attr(k, v string) *common.KeyValue {
	return &common.KeyValue{Key: "epitaxy." + k, Value: &common.AnyValue{Value: &common.AnyValue_StringValue{StringValue: v}}}
}

func otlp(ctx context.Context) error {
	pool := x509.NewCertPool()
	pem, err := os.ReadFile(*caFile)
	if err != nil {
		return err
	}
	pool.AppendCertsFromPEM(pem)
	conf := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool, ServerName: engineName, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}
	if !*noCert {
		c, err := tls.LoadX509KeyPair(*certFile, *keyFile)
		if err != nil {
			return err
		}
		conf.Certificates = []tls.Certificate{c}
	}
	conn, err := grpc.NewClient(engineName+":4317", channel.RedialEngine(), grpc.WithDefaultCallOptions(grpc.WaitForReady(!*noCert)), grpc.WithTransportCredentials(credentials.NewTLS(conf)))
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	pod, _ := os.Hostname()
	for iteration := 0; ; iteration++ {
		var recs []*logs.LogRecord
		for i := 0; i < *count; i++ {
			recs = append(recs, &logs.LogRecord{
				TimeUnixNano: uint64(time.Now().Add(2 * time.Second).UnixNano()),
				Attributes: []*common.KeyValue{
					attr("connection_id", fmt.Sprintf("%s-%s-%d-%d", *connPfx, pod, iteration, i)),
					attr("downstream_tls_group", *group), attr("downstream_tls_version", "TLSv1.3"),
					attr("downstream_tls_cipher", "TLS_AES_128_GCM_SHA256"),
					attr("downstream_peer_uri_san", *peerSAN),
					attr("downstream_remote_address_without_port", "10.244.0.99"), attr("filter_chain_name", *chain),
					attr("upstream_tls_version", "-"),
				},
			})
		}
		resp, err := collogs.NewLogsServiceClient(conn).Export(ctx, &collogs.ExportLogsServiceRequest{
			ResourceLogs: []*logs.ResourceLogs{{ScopeLogs: []*logs.ScopeLogs{{LogRecords: recs}}}},
		})
		switch {
		case err != nil && *noCert && strings.Contains(err.Error(), "connection refused"):
			// The follower refuses every client. Only the answer of the leader tells something.
			time.Sleep(time.Second)
			continue
		case err != nil && !*loop:
			return fmt.Errorf("export: %w", err)
		case err != nil:
			log.Printf("export: %v", err)
		default:
			log.Printf("exported %d records with group %s, rejected %d", len(recs), *group, resp.GetPartialSuccess().GetRejectedLogRecords())
		}
		if !*loop {
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(2 * time.Second):
		}
	}
}

// feed runs the operator's client and breaker window against the engine until the window holds
// canary handshakes and canary chain evidence of generation 3.
// checkHybrid compares the group evidence of a slice with the callers of flows: every successful
// canary handshake offered and negotiated a hybrid group, and no baseline handshake offered one.
func checkHybrid(s *agilityv1.CohortSlice) error {
	base, canary := s.GetBaseline(), s.GetCanary()
	ok := canary.GetHandshakes() - canary.GetFailures()
	if canary.GetHybridOffered() != ok || canary.GetHybridNegotiated() != ok {
		return fmt.Errorf("canary of %d successful handshakes: %d hybrid offers, %d hybrid groups", ok, canary.GetHybridOffered(), canary.GetHybridNegotiated())
	}
	if base.GetHybridOffered() != 0 || base.GetHybridNegotiated() != 0 {
		return fmt.Errorf("baseline without hybrid callers: %d hybrid offers, %d hybrid groups", base.GetHybridOffered(), base.GetHybridNegotiated())
	}
	if s.GetProxyCanaryChainHybridHandshakes() != s.GetProxyCanaryChainHandshakes() {
		return fmt.Errorf("%d of %d canary chain records have a hybrid group", s.GetProxyCanaryChainHybridHandshakes(), s.GetProxyCanaryChainHandshakes())
	}
	return nil
}

func feed(ctx context.Context) error {
	conn, err := dial()
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	w := &breaker.Window{Length: 5 * time.Minute}
	w.Reset(3)
	done := make(chan error, 1)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	c := &cohortfeed.Client{Conn: conn, Log: stdr.New(log.Default())}
	go c.Watch(ctx, "payments", "gw", func() uint64 { return 3 }, func(s *agilityv1.CohortSlice) {
		if err := w.Add(s); err != nil {
			done <- fmt.Errorf("the breaker window refuses slice %v: %w", s, err)
			return
		}
		if err := checkHybrid(s); err != nil {
			done <- err
			return
		}
		base, canary := w.Sums()
		log.Printf("slice gen=%d window=%s nodes=%d: baseline %+v canary %+v proxy=%d", s.GetRolloutGeneration(), s.GetWindowStart().AsTime().Format(time.RFC3339), s.GetReportingNodes(), base, canary, w.Groups().ProxyCanary)
		log.Printf("group evidence %+v", w.Groups())
		if canary.Handshakes >= 20 && base.Handshakes >= 100 && w.Groups().ProxyCanary >= 1 {
			done <- nil
		}
	})
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return errors.New("no slices with canary chain evidence before the deadline")
	}
}
