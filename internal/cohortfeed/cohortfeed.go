// SPDX-License-Identifier: Apache-2.0

// Package cohortfeed is the client of CohortFeed.Watch.
package cohortfeed

import (
	"context"
	"time"

	"github.com/go-logr/logr"
	"google.golang.org/grpc"

	agilityv1 "github.com/isochore/valence/proto/valence/agility/v1"
)

// Audience is the token audience of the engine gRPC server.
const Audience = "valence-cbom-engine"

const (
	minBackoff = 500 * time.Millisecond
	maxBackoff = 5 * time.Second
)

// Client watches the cohort slices of policies on one connection to the engine Service.
type Client struct {
	Conn grpc.ClientConnInterface
	Log  logr.Logger
}

// Watch streams the slices of one policy until ctx ends. A follower rejects
// Watch with UNAVAILABLE and a failover breaks the stream, so Watch reconnects
// with backoff and reads minGeneration again at each connect. deliver gets only
// slices of the requested policy.
func (c *Client) Watch(ctx context.Context, namespace, name string, minGeneration func() uint64, deliver func(*agilityv1.CohortSlice)) {
	log := c.Log.WithValues("policy", namespace+"/"+name)
	backoff := minBackoff
	for ctx.Err() == nil {
		received, err := c.watchOnce(ctx, namespace, name, minGeneration(), deliver)
		if ctx.Err() != nil {
			return
		}
		if received {
			backoff = minBackoff
		}
		log.Info("cohort feed stream ended, reconnecting", "error", err, "backoff", backoff)
		t := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
		backoff = min(2*backoff, maxBackoff)
	}
}

func (c *Client) watchOnce(ctx context.Context, namespace, name string, minGen uint64, deliver func(*agilityv1.CohortSlice)) (bool, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stream, err := agilityv1.NewCohortFeedClient(c.Conn).Watch(ctx, &agilityv1.CohortWatchRequest{
		PolicyNamespace: namespace, PolicyName: name, MinGeneration: minGen,
	})
	if err != nil {
		return false, err
	}
	received := false
	for {
		s, err := stream.Recv()
		if err != nil {
			return received, err
		}
		received = true
		if s.GetPolicyNamespace() != namespace || s.GetPolicyName() != name {
			c.Log.Info("drop cohort slice of another policy", "want", namespace+"/"+name, "got", s.GetPolicyNamespace()+"/"+s.GetPolicyName())
			continue
		}
		deliver(s)
	}
}
