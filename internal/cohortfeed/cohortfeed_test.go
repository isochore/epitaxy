// SPDX-License-Identifier: Apache-2.0

package cohortfeed

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"sigs.k8s.io/controller-runtime/pkg/certwatcher"

	"github.com/isochore/epitaxy/internal/channel"
	"github.com/isochore/epitaxy/internal/testenv"
	agilityv1 "github.com/isochore/epitaxy/proto/epitaxy/agility/v1"
)

// leaderAfter rejects the first Watch calls with UNAVAILABLE, as a follower does, then streams.
type leaderAfter struct {
	agilityv1.UnimplementedCohortFeedServer
	mu       sync.Mutex
	rejects  int
	requests []*agilityv1.CohortWatchRequest
	tokens   []string
}

func (s *leaderAfter) Watch(req *agilityv1.CohortWatchRequest, stream agilityv1.CohortFeed_WatchServer) error {
	tok, err := channel.BearerToken(stream.Context())
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.requests, s.tokens = append(s.requests, req), append(s.tokens, tok)
	reject := s.rejects > 0
	s.rejects--
	s.mu.Unlock()
	if reject {
		return status.Error(codes.Unavailable, "not the leader")
	}
	for _, s := range []*agilityv1.CohortSlice{
		{PolicyNamespace: "other", PolicyName: "p", RolloutGeneration: 9},
		{PolicyNamespace: req.GetPolicyNamespace(), PolicyName: req.GetPolicyName(), RolloutGeneration: req.GetMinGeneration()},
	} {
		if err := stream.Send(s); err != nil {
			return err
		}
	}
	<-stream.Context().Done()
	return nil
}

func TestWatchReconnectsToTheLeader(t *testing.T) {
	dir := t.TempDir()
	ca, err := testenv.NewCA("internal", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := ca.WriteServingDir(dir); err != nil {
		t.Fatal(err)
	}
	w, err := certwatcher.New(filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"))
	if err != nil {
		t.Fatal(err)
	}
	srv := &leaderAfter{rejects: 2}
	gs := grpc.NewServer(grpc.Creds(credentials.NewTLS(channel.ServerTLS(w))))
	agilityv1.RegisterCohortFeedServer(gs, srv)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = gs.Serve(l) }()
	defer gs.Stop()

	tokenFile := filepath.Join(dir, "token")
	if err := os.WriteFile(tokenFile, []byte("projected-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	conf, err := channel.ClientTLS(filepath.Join(dir, "ca.crt"), "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	conn, err := grpc.NewClient(l.Addr().String(), grpc.WithTransportCredentials(credentials.NewTLS(conf)), grpc.WithPerRPCCredentials(channel.TokenFile(tokenFile)))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	got := make(chan *agilityv1.CohortSlice, 4)
	gen := uint64(4)
	go (&Client{Conn: conn, Log: logr.Discard()}).Watch(ctx, "shop", "p", func() uint64 { gen++; return gen }, func(s *agilityv1.CohortSlice) { got <- s })
	select {
	case s := <-got:
		// Two rejected connects read minGeneration 5 and 6; the third reads 7.
		if s.GetPolicyName() != "p" || s.GetPolicyNamespace() != "shop" || s.GetRolloutGeneration() != 7 {
			t.Fatalf("slice %v", s)
		}
	case <-ctx.Done():
		t.Fatal("no slice after the follower rejections")
	}
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if len(srv.requests) != 3 || srv.tokens[2] != "projected-token" {
		t.Fatalf("requests %v tokens %v", srv.requests, srv.tokens)
	}
	select {
	case s := <-got:
		t.Fatalf("a slice of another policy reached the breaker: %v", s)
	default:
	}
}
