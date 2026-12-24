// SPDX-License-Identifier: Apache-2.0

// Command probe stands in for valence-probe in the kind smoke test: it sends
// post-ServerHello aborts from distinct prefixes to the agent on its node over
// NodeLocal.Outcomes, so the local fuse of the real agent trips.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/isochore/valence/internal/channel"
	agilityv1 "github.com/isochore/valence/proto/valence/agility/v1"
)

func main() {
	ns := flag.String("policy-namespace", "", "")
	name := flag.String("policy", "", "")
	gen := flag.Uint64("generation", 0, "")
	n := flag.Int("aborts", 40, "")
	flag.Parse()
	if err := run(*ns, *name, *gen, *n); err != nil {
		fmt.Fprintln(os.Stderr, "probe:", err)
		os.Exit(1)
	}
}

func run(ns, name string, gen uint64, n int) error {
	conf, err := channel.ClientTLS("/etc/valence/ca/ca.crt", "valence-credential-agent.valence-system.svc")
	if err != nil {
		return err
	}
	conn, err := grpc.NewClient("unix:///var/run/valence/agent.sock", grpc.WithTransportCredentials(credentials.NewTLS(conf)),
		grpc.WithPerRPCCredentials(channel.TokenFile("/var/run/secrets/valence/agent/token")))
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	s, err := agilityv1.NewNodeLocalClient(conn).Outcomes(ctx)
	if err != nil {
		return err
	}
	for i := range n {
		o := &agilityv1.CanaryOutcome{PolicyNamespace: ns, PolicyName: name, RolloutGeneration: gen,
			RemoteAddr: []byte{198, 18, byte(i), 7}, PostShAbort: true, At: timestamppb.Now()}
		if err := s.Send(o); err != nil {
			return err
		}
	}
	_, err = s.CloseAndRecv()
	return err
}
