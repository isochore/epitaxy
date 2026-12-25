// SPDX-License-Identifier: Apache-2.0

// Package agentsync serves AgentSync.Sync:
// one authenticated stream per node agent, directive distribution with
// generation and payload digest, acknowledgement tracking, fuse trip reports
// and the credential broker.
package agentsync

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/go-logr/logr"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/certwatcher"
	"sigs.k8s.io/controller-runtime/pkg/event"

	v1alpha1 "github.com/isochore/epitaxy/api/v1alpha1"
	"github.com/isochore/epitaxy/internal/channel"
	agilityv1 "github.com/isochore/epitaxy/proto/epitaxy/agility/v1"
)

const (
	// Audience is the token audience of the operator gRPC server.
	Audience = "epitaxy-operator"

	agentNamespace      = "epitaxy-system"
	agentServiceAccount = "epitaxy-credential-agent"

	maxFences         = 4096
	maxInflightIssues = 32
	helloTimeout      = 30 * time.Second
)

type nodeAck struct {
	generation uint64
	result     agilityv1.StageResult
}

type plan struct {
	generation uint64
	nodes      map[string]*agilityv1.StageDirective
}

// serves reports whether m is about this policy object and the node has a directive of it. The
// generations of a deleted policy with the same name do not compare with those of this one.
func (p *plan) serves(node string, m interface{ GetPolicyUid() string }) bool {
	return p != nil && p.nodes[node] != nil && p.nodes[node].GetPolicyUid() == m.GetPolicyUid()
}

// Server is the AgentSync server. It runs only on the leader.
type Server struct {
	agilityv1.UnimplementedAgentSyncServer

	Addr        string
	CertWatcher *certwatcher.CertWatcher
	Auth        channel.Authenticator
	Broker      *Broker
	// Notify receives the policy of every acknowledgement, fence report and fuse trip.
	Notify chan<- event.GenericEvent
	Log    logr.Logger

	mu       sync.Mutex
	conns    map[string]*conn
	plans    map[types.NamespacedName]*plan
	acks     map[types.NamespacedName]map[string]nodeAck
	conflict map[types.NamespacedName]bool
	fuse     map[types.NamespacedName]*agilityv1.FuseTripped
	bindings map[types.NamespacedName]map[string]*agilityv1.PodBindings
	reloads  map[types.NamespacedName]map[string]*agilityv1.CredentialReload
}

type conn struct {
	node   string
	podUID types.UID
	stream agilityv1.AgentSync_SyncServer
	done   chan struct{}
	wake   chan struct{} // holds one token while out is not empty

	// Guarded by Server.mu. A message enters out in the same critical section as the state that it
	// carries, so the stream order is the order of the state changes.
	sent map[types.NamespacedName][]byte // digest of the last directive
	out  []*agilityv1.OperatorMessage
}

// queue appends messages to the stream of c. The caller holds Server.mu.
func (c *conn) queue(ms ...*agilityv1.OperatorMessage) {
	c.out = append(c.out, ms...)
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

func bindingsMessage(b *agilityv1.PodBindings) *agilityv1.OperatorMessage {
	return &agilityv1.OperatorMessage{Msg: &agilityv1.OperatorMessage_PodBindings{PodBindings: b}}
}

func directiveMessage(d *agilityv1.StageDirective) *agilityv1.OperatorMessage {
	return &agilityv1.OperatorMessage{Msg: &agilityv1.OperatorMessage_StageDirective{StageDirective: d}}
}

// write sends the queue of c until ctx ends. A failed send ends the stream, so Sync returns the error.
func (s *Server) write(ctx context.Context, c *conn, failed chan<- error) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-c.wake:
		}
		s.mu.Lock()
		ms := c.out
		c.out = nil
		s.mu.Unlock()
		for _, m := range ms {
			if err := c.stream.Send(m); err != nil {
				failed <- err
				return
			}
		}
	}
}

// NeedLeaderElection makes the manager run the server only on the leader.
func (s *Server) NeedLeaderElection() bool { return true }

// Start serves until ctx ends.
func (s *Server) Start(ctx context.Context) error {
	s.init()
	lis, err := net.Listen("tcp", s.Addr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", s.Addr, err)
	}
	// A connected agent must acknowledge a step, so the stream of a lost node must end soon. The agent
	// pings each 20 s to find a lost operator; the default policy permits one ping each 5 minutes.
	gs := grpc.NewServer(grpc.Creds(credentials.NewTLS(channel.ServerTLS(s.CertWatcher))), grpc.MaxRecvMsgSize(1<<20),
		grpc.KeepaliveParams(keepalive.ServerParameters{Time: 20 * time.Second, Timeout: 10 * time.Second}),
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{MinTime: 10 * time.Second}))
	agilityv1.RegisterAgentSyncServer(gs, s)
	go func() {
		<-ctx.Done()
		gs.Stop()
	}()
	if err := gs.Serve(lis); err != nil && !errors.Is(err, grpc.ErrServerStopped) {
		return fmt.Errorf("serve AgentSync: %w", err)
	}
	return nil
}

func (s *Server) init() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conns == nil {
		s.conns = map[string]*conn{}
		s.plans = map[types.NamespacedName]*plan{}
		s.acks = map[types.NamespacedName]map[string]nodeAck{}
		s.conflict = map[types.NamespacedName]bool{}
		s.fuse = map[types.NamespacedName]*agilityv1.FuseTripped{}
		s.bindings = map[types.NamespacedName]map[string]*agilityv1.PodBindings{}
		s.reloads = map[types.NamespacedName]map[string]*agilityv1.CredentialReload{}
	}
}

// Digest is the payload digest of a directive: SHA-256 of its encoding with the digest field empty.
func Digest(d *agilityv1.StageDirective) []byte {
	c := proto.CloneOf(d)
	c.PayloadDigest = nil
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(c)
	if err != nil {
		panic("marshal StageDirective: " + err.Error()) // a message without unknown fields always encodes
	}
	sum := sha256.Sum256(b)
	return sum[:]
}

// Publish sets the directives of a policy, one per affected node, and sends each
// one to the connected agent of its node unless that agent already has it.
func (s *Server) Publish(key types.NamespacedName, generation uint64, nodes map[string]*agilityv1.StageDirective) {
	s.init()
	s.mu.Lock()
	defer s.mu.Unlock()
	// A reconcile that read a stale status must not replace a newer plan.
	if old := s.plans[key]; old != nil && old.generation > generation {
		return
	}
	p := &plan{generation: generation, nodes: map[string]*agilityv1.StageDirective{}}
	for node, d := range nodes {
		d = proto.CloneOf(d)
		d.PolicyNamespace, d.PolicyName, d.Generation = key.Namespace, key.Name, generation
		d.PayloadDigest = Digest(d)
		p.nodes[node] = d
		if c := s.conns[node]; c != nil && string(c.sent[key]) != string(d.PayloadDigest) {
			c.sent[key] = d.PayloadDigest
			c.queue(directiveMessage(d))
		}
	}
	// An acknowledgement of a node that lost its last pod is dropped. When a pod comes back, the
	// node must get the directive again, or nothing acknowledges it.
	for node, c := range s.conns {
		if nodes[node] == nil {
			delete(c.sent, key)
		}
	}
	if old := s.plans[key]; old == nil || old.generation != generation {
		s.conflict[key] = false
	}
	s.plans[key] = p
}

// SetBindings sets the pod bindings of a policy per node, as the full state,
// and sends every changed node state to its connected agent. A node that lost
// its last pod gets an empty PodBindings. Bindings are outside the rollout
// generation and the payload digest, so a pod change never makes a generation.
func (s *Server) SetBindings(key types.NamespacedName, nodes map[string][]*agilityv1.PodBinding) {
	s.init()
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.bindings[key]
	next := map[string]*agilityv1.PodBindings{}
	for node, pods := range nodes {
		next[node] = &agilityv1.PodBindings{PolicyNamespace: key.Namespace, PolicyName: key.Name, Pods: pods}
	}
	for node := range old {
		if next[node] == nil {
			if c := s.conns[node]; c != nil {
				c.queue(bindingsMessage(&agilityv1.PodBindings{PolicyNamespace: key.Namespace, PolicyName: key.Name}))
			}
		}
	}
	for node, b := range next {
		if c := s.conns[node]; c != nil && !proto.Equal(old[node], b) {
			c.queue(bindingsMessage(b))
		}
	}
	s.bindings[key] = next
}

// CredentialReloads returns the latest CredentialReload report of each pod of the policy.
func (s *Server) CredentialReloads(key types.NamespacedName) map[string]*agilityv1.CredentialReload {
	s.init()
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]*agilityv1.CredentialReload{}
	for uid, r := range s.reloads[key] {
		out[uid] = proto.CloneOf(r)
	}
	return out
}

// Forget drops the state of a deleted policy.
func (s *Server) Forget(key types.NamespacedName) {
	s.init()
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.plans, key)
	delete(s.acks, key)
	delete(s.conflict, key)
	delete(s.fuse, key)
	delete(s.reloads, key)
	for node := range s.bindings[key] {
		if c := s.conns[node]; c != nil {
			c.queue(bindingsMessage(&agilityv1.PodBindings{PolicyNamespace: key.Namespace, PolicyName: key.Name}))
		}
	}
	delete(s.bindings, key)
	for _, c := range s.conns {
		delete(c.sent, key)
	}
}

// Progress reports the nodes whose connected agent has not acknowledged the
// published generation, and whether an agent reported a digest conflict for it.
// Agents that are not connected are not waited for, so an offline node cannot stall a rollout.
func (s *Server) Progress(key types.NamespacedName) (pending []string, conflict bool) {
	s.init()
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.plans[key]
	if p == nil {
		return nil, false
	}
	for node := range p.nodes {
		if s.conns[node] == nil {
			continue
		}
		a := s.acks[key][node]
		ok := a.generation == p.generation && (a.result == agilityv1.StageResult_STAGE_RESULT_APPLIED ||
			a.result == agilityv1.StageResult_STAGE_RESULT_IDEMPOTENT || a.result == agilityv1.StageResult_STAGE_RESULT_TRIPPED)
		if !ok {
			pending = append(pending, node)
		}
	}
	slices.Sort(pending)
	return pending, s.conflict[key]
}

// FuseTrip returns the fuse trip report of the policy with the highest evidence generation.
func (s *Server) FuseTrip(key types.NamespacedName) *agilityv1.FuseTripped {
	s.init()
	s.mu.Lock()
	defer s.mu.Unlock()
	if f := s.fuse[key]; f != nil {
		return proto.CloneOf(f)
	}
	return nil
}

// ConnectedNodes returns the nodes with an authenticated agent stream.
func (s *Server) ConnectedNodes() []string {
	s.init()
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for n := range s.conns {
		out = append(out, n)
	}
	slices.Sort(out)
	return out
}

// Sync is the AgentSync.Sync handler.
func (s *Server) Sync(stream agilityv1.AgentSync_SyncServer) error {
	s.init()
	ctx := stream.Context()
	token, err := channel.BearerToken(ctx)
	if err != nil {
		return err
	}
	id, err := s.Auth.Authenticate(ctx, token)
	if err != nil {
		return err
	}
	if id.Namespace != agentNamespace || id.ServiceAccount != agentServiceAccount {
		return status.Errorf(codes.PermissionDenied, "%s/%s is not the credential agent", id.Namespace, id.ServiceAccount)
	}

	msgs, errc := make(chan *agilityv1.AgentMessage), make(chan error, 1)
	go func() {
		for {
			m, err := stream.Recv()
			if err != nil {
				errc <- err
				return
			}
			select {
			case msgs <- m:
			case <-ctx.Done():
				return
			}
		}
	}()

	// Token expiry is wall time, so the timers do not use a rollout clock.
	timer := time.NewTimer(helloTimeout)
	defer timer.Stop()
	var hello *agilityv1.AgentHello
	select {
	case m := <-msgs:
		if hello = m.GetHello(); hello == nil {
			return status.Error(codes.FailedPrecondition, "the first message must be AgentHello")
		}
	case err := <-errc:
		return recvErr(err)
	case <-timer.C:
		return status.Error(codes.DeadlineExceeded, "no AgentHello")
	}
	expiry, err := s.checkHello(ctx, id, hello)
	if err != nil {
		return err
	}
	c := s.register(id, stream)
	defer s.unregister(c)
	log := s.Log.WithValues("node", c.node)
	log.Info("agent connected", "agentVersion", hello.GetAgentVersion())
	failed := make(chan error, 1)
	go s.write(ctx, c, failed)
	s.restoreFences(ctx, c, hello.GetFences())

	timer.Reset(time.Until(expiry))
	inflight := make(chan struct{}, maxInflightIssues)
	for {
		select {
		case <-timer.C:
			return status.Error(codes.Unauthenticated, "token expired")
		case <-c.done:
			return status.Error(codes.Aborted, "a newer stream of this node replaced this one")
		case err := <-errc:
			return recvErr(err)
		case err := <-failed:
			return err
		case m := <-msgs:
			switch msg := m.GetMsg().(type) {
			case *agilityv1.AgentMessage_Hello:
				exp, err := s.checkHello(ctx, id, msg.Hello)
				if err != nil {
					return err
				}
				timer.Reset(time.Until(exp))
				s.mu.Lock()
				s.queueAll(c)
				s.mu.Unlock()
			case *agilityv1.AgentMessage_StageAck:
				s.stageAck(ctx, c, msg.StageAck)
			case *agilityv1.AgentMessage_FuseTripped:
				s.fuseTripped(ctx, c, msg.FuseTripped, log)
			case *agilityv1.AgentMessage_IssueRequest:
				s.issue(ctx, c, msg.IssueRequest, inflight, log)
			case *agilityv1.AgentMessage_CredentialReload:
				s.credentialReload(ctx, c, msg.CredentialReload)
			default:
				return status.Error(codes.InvalidArgument, "empty AgentMessage")
			}
		}
	}
}

func recvErr(err error) error {
	if errors.Is(err, io.EOF) {
		return nil
	}
	return err
}

// checkHello authenticates the token in AgentHello. It must bind the same pod
// as the stream token, and the node name must be the node of that pod.
func (s *Server) checkHello(ctx context.Context, stream channel.Identity, h *agilityv1.AgentHello) (time.Time, error) {
	id, err := s.Auth.Authenticate(ctx, h.GetToken())
	if err != nil {
		return time.Time{}, err
	}
	if id.PodUID != stream.PodUID {
		return time.Time{}, status.Error(codes.PermissionDenied, "AgentHello token is bound to another pod")
	}
	if h.GetNodeName() != id.NodeName {
		return time.Time{}, status.Errorf(codes.PermissionDenied, "node %q is not the node of the bound pod", h.GetNodeName())
	}
	if len(h.GetFences()) > maxFences {
		return time.Time{}, status.Errorf(codes.InvalidArgument, "more than %d fences", maxFences)
	}
	return id.Expiry, nil
}

func (s *Server) register(id channel.Identity, stream agilityv1.AgentSync_SyncServer) *conn {
	c := &conn{node: id.NodeName, podUID: id.PodUID, stream: stream, sent: map[types.NamespacedName][]byte{}, done: make(chan struct{}), wake: make(chan struct{}, 1)}
	s.mu.Lock()
	defer s.mu.Unlock()
	if old := s.conns[c.node]; old != nil {
		close(old.done)
	}
	s.conns[c.node] = c
	s.queueAll(c)
	return c
}

func (s *Server) unregister(c *conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conns[c.node] == c {
		delete(s.conns, c.node)
	}
}

// queueAll queues, after a hello, the pod bindings of the node and then the
// current directives, in that order (the agent issues nothing before bindings).
// The caller holds s.mu.
func (s *Server) queueAll(c *conn) {
	for _, nodes := range s.bindings {
		if b := nodes[c.node]; b != nil {
			c.queue(bindingsMessage(b))
		}
	}
	for key, p := range s.plans {
		if d := p.nodes[c.node]; d != nil {
			c.sent[key] = d.PayloadDigest
			c.queue(directiveMessage(d))
		}
	}
}

// restoreFences counts a persisted fence at the published generation and
// digest as an acknowledgement, and a persisted trip as a fuse report.
func (s *Server) restoreFences(ctx context.Context, c *conn, fences []*agilityv1.FenceSnapshot) {
	var touched []types.NamespacedName
	s.mu.Lock()
	for _, f := range fences {
		key := types.NamespacedName{Namespace: f.GetPolicyNamespace(), Name: f.GetPolicyName()}
		p := s.plans[key]
		if !p.serves(c.node, f) {
			continue
		}
		touched = append(touched, key)
		if f.GetGeneration() == p.generation {
			if string(f.GetPayloadDigest()) == string(p.nodes[c.node].PayloadDigest) {
				s.recordAck(key, c.node, nodeAck{p.generation, agilityv1.StageResult_STAGE_RESULT_IDEMPOTENT})
			} else {
				s.conflict[key] = true
			}
		}
		if t := f.GetTrippedGeneration(); t != 0 && t <= p.generation {
			s.recordFuse(key, &agilityv1.FuseTripped{PolicyNamespace: key.Namespace, PolicyName: key.Name, Generation: t})
		}
	}
	s.mu.Unlock()
	for _, key := range touched {
		s.notify(ctx, key)
	}
}

func (s *Server) stageAck(ctx context.Context, c *conn, a *agilityv1.StageAck) {
	key := types.NamespacedName{Namespace: a.GetPolicyNamespace(), Name: a.GetPolicyName()}
	s.mu.Lock()
	p := s.plans[key]
	if !p.serves(c.node, a) || a.GetGeneration() > p.generation {
		s.mu.Unlock()
		return
	}
	s.recordAck(key, c.node, nodeAck{a.GetGeneration(), a.GetResult()})
	if a.GetResult() == agilityv1.StageResult_STAGE_RESULT_CONFLICT && a.GetGeneration() == p.generation {
		s.conflict[key] = true
	}
	if t := a.GetTrippedGeneration(); t != 0 && t <= p.generation {
		s.recordFuse(key, &agilityv1.FuseTripped{PolicyNamespace: key.Namespace, PolicyName: key.Name, Generation: t})
	}
	s.mu.Unlock()
	s.notify(ctx, key)
}

func (s *Server) fuseTripped(ctx context.Context, c *conn, f *agilityv1.FuseTripped, log logr.Logger) {
	key := types.NamespacedName{Namespace: f.GetPolicyNamespace(), Name: f.GetPolicyName()}
	s.mu.Lock()
	p := s.plans[key]
	if !p.serves(c.node, f) || f.GetGeneration() == 0 || f.GetGeneration() > p.generation {
		s.mu.Unlock()
		log.Info("ignore fuse report for a policy or generation that this node does not serve", "policy", key, "generation", f.GetGeneration())
		return
	}
	s.recordFuse(key, proto.CloneOf(f))
	s.mu.Unlock()
	log.Info("local fuse tripped", "policy", key, "generation", f.GetGeneration(), "distinctFailedPrefixes", f.GetDistinctFailedPrefixes())
	s.notify(ctx, key)
}

func (s *Server) credentialReload(ctx context.Context, c *conn, r *agilityv1.CredentialReload) {
	key := types.NamespacedName{Namespace: r.GetPolicyNamespace(), Name: r.GetPolicyName()}
	s.mu.Lock()
	served := false
	for _, pb := range s.bindings[key][c.node].GetPods() {
		served = served || pb.GetPodUid() == r.GetPodUid()
	}
	if !served {
		s.mu.Unlock()
		return
	}
	if s.reloads[key] == nil {
		s.reloads[key] = map[string]*agilityv1.CredentialReload{}
	}
	if old := s.reloads[key][r.GetPodUid()]; old == nil || r.GetGeneration() >= old.GetGeneration() {
		s.reloads[key][r.GetPodUid()] = proto.CloneOf(r)
	}
	s.mu.Unlock()
	s.notify(ctx, key)
}

func (s *Server) recordAck(key types.NamespacedName, node string, a nodeAck) {
	if s.acks[key] == nil {
		s.acks[key] = map[string]nodeAck{}
	}
	if a.generation >= s.acks[key][node].generation {
		s.acks[key][node] = a
	}
}

func (s *Server) recordFuse(key types.NamespacedName, f *agilityv1.FuseTripped) {
	if old := s.fuse[key]; old == nil || f.GetGeneration() > old.GetGeneration() {
		s.fuse[key] = f
	}
}

func (s *Server) notify(ctx context.Context, key types.NamespacedName) {
	if s.Notify == nil {
		return
	}
	ev := event.GenericEvent{Object: &v1alpha1.CryptoMigrationPolicy{}}
	ev.Object.SetNamespace(key.Namespace)
	ev.Object.SetName(key.Name)
	select {
	case s.Notify <- ev:
	case <-ctx.Done():
	}
}

func (s *Server) issue(ctx context.Context, c *conn, req *agilityv1.IssueRequest, inflight chan struct{}, log logr.Logger) {
	select {
	case inflight <- struct{}{}:
	default:
		s.respond(c, &agilityv1.IssueResponse{RequestId: req.GetRequestId(), PodUid: req.GetPodUid(), Slot: req.GetSlot(), Error: "too many issue requests in flight"})
		return
	}
	go func() {
		defer func() { <-inflight }()
		resp := s.Broker.Issue(ctx, c.node, req)
		if resp.GetError() != "" {
			log.Info("issue request rejected", "requestID", req.GetRequestId(), "podUID", req.GetPodUid(), "error", resp.GetError())
		}
		s.respond(c, resp)
	}()
}

func (s *Server) respond(c *conn, resp *agilityv1.IssueResponse) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c.queue(&agilityv1.OperatorMessage{Msg: &agilityv1.OperatorMessage_IssueResponse{IssueResponse: resp}})
}
