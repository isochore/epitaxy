// SPDX-License-Identifier: Apache-2.0

package testenv

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/certwatcher"

	"github.com/isochore/valence/internal/channel"
	agilityv1 "github.com/isochore/valence/proto/valence/agility/v1"
)

// FreeAddr returns a free loopback TCP address.
func FreeAddr() (string, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	defer func() { _ = l.Close() }()
	return l.Addr().String(), nil
}

// Engine is an in-process CohortFeed server that speaks the real protobuf over
// the production channel security.
type Engine struct {
	agilityv1.UnimplementedCohortFeedServer
	Addr string
	srv  *grpc.Server

	// NoProxyEvidence reports no handshakes on the Envoy canary chain, as when Envoy rejected the patch.
	NoProxyEvidence atomic.Bool

	mu      sync.Mutex
	streams map[types.NamespacedName][]chan *agilityv1.CohortSlice
	tokens  []string
}

// StartEngine serves CohortFeed with the serving certificate in tlsDir.
func StartEngine(tlsDir string) (*Engine, error) { return StartEngineOn(tlsDir, "127.0.0.1:0") }

// StartEngineOn is StartEngine on addr, for an operator in a cluster.
func StartEngineOn(tlsDir, addr string) (*Engine, error) {
	w, err := certwatcher.New(filepath.Join(tlsDir, "tls.crt"), filepath.Join(tlsDir, "tls.key"))
	if err != nil {
		return nil, err
	}
	l, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	e := &Engine{Addr: l.Addr().String(), streams: map[types.NamespacedName][]chan *agilityv1.CohortSlice{}}
	// The engine has no limit on pings; the default limit of grpc-go closes the connection of the operator.
	e.srv = grpc.NewServer(grpc.Creds(credentials.NewTLS(channel.ServerTLS(w))),
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{MinTime: 10 * time.Second}))
	agilityv1.RegisterCohortFeedServer(e.srv, e)
	go func() { _ = e.srv.Serve(l) }()
	return e, nil
}

func (e *Engine) Stop() { e.srv.Stop() }

func (e *Engine) Watch(req *agilityv1.CohortWatchRequest, stream agilityv1.CohortFeed_WatchServer) error {
	token, err := channel.BearerToken(stream.Context())
	if err != nil {
		return err
	}
	key := types.NamespacedName{Namespace: req.GetPolicyNamespace(), Name: req.GetPolicyName()}
	ch := make(chan *agilityv1.CohortSlice, 64)
	e.mu.Lock()
	e.tokens = append(e.tokens, token)
	e.streams[key] = append(e.streams[key], ch)
	e.mu.Unlock()
	for {
		select {
		case <-stream.Context().Done():
			return nil
		case s := <-ch:
			if err := stream.Send(s); err != nil {
				return err
			}
		}
	}
}

// Watchers reports the number of Watch streams of a policy.
func (e *Engine) Watchers(key types.NamespacedName) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.streams[key])
}

// Send delivers a closed window of one generation to every watcher of the policy.
func (e *Engine) Send(key types.NamespacedName, gen uint64, end time.Time, base, canary *agilityv1.CohortCounts) {
	s := &agilityv1.CohortSlice{
		PolicyNamespace: key.Namespace, PolicyName: key.Name, RolloutGeneration: gen,
		WindowStart: timestamppb.New(end.Add(-time.Second)), WindowEnd: timestamppb.New(end),
		Baseline: base, Canary: canary, ReportingNodes: 1,
	}
	if !e.NoProxyEvidence.Load() {
		s.ProxyCanaryChainHandshakes, s.ProxyCanaryChainHybridHandshakes = canary.GetHandshakes(), canary.GetHybridNegotiated()
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, ch := range e.streams[key] {
		select {
		case ch <- proto.CloneOf(s):
		default:
		}
	}
}

// Fence is the state of one agent fence.
type Fence struct {
	PolicyUID           string
	Generation, Tripped uint64
	Digest              []byte
}

// Agent is a credential agent peer. It applies directives with the fence rules
// and acknowledges them.
type Agent struct {
	Node string
	// Token returns a fresh bound token for each AgentHello.
	Token func() (string, error)

	mu         sync.Mutex
	stream     agilityv1.AgentSync_SyncClient
	cancel     context.CancelFunc
	fences     map[types.NamespacedName]*Fence
	directives map[types.NamespacedName]*agilityv1.StageDirective
	responses  map[string]*agilityv1.IssueResponse
	bindings   map[types.NamespacedName]*agilityv1.PodBindings
	order      []string // operator messages of the current stream in arrival order: "<kind> <namespace>/<policy>"
	err        error
}

// Bindings returns the last PodBindings of a policy.
func (a *Agent) Bindings(key types.NamespacedName) *agilityv1.PodBindings {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.bindings[key]
}

// Order returns the messages of the current stream in arrival order, as "bindings <namespace>/<policy>"
// or "directive <namespace>/<policy>".
func (a *Agent) Order() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.order)
}

// SendReload reports a CredentialReload of a pod; a nil opened time reports a failed check.
func (a *Agent) SendReload(key types.NamespacedName, gen uint64, podUID string, opened *time.Time) error {
	r := &agilityv1.CredentialReload{PolicyNamespace: key.Namespace, PolicyName: key.Name, Generation: gen, PodUid: podUID, RotatedAt: timestamppb.Now()}
	if opened != nil {
		r.OpenedAt = timestamppb.New(*opened)
	}
	return a.send(&agilityv1.AgentMessage{Msg: &agilityv1.AgentMessage_CredentialReload{CredentialReload: r}})
}

// Connect opens the stream to addr and sends AgentHello with the persisted fences.
func (a *Agent) Connect(ctx context.Context, addr string, caFile string) error {
	a.mu.Lock()
	if a.fences == nil {
		a.fences = map[types.NamespacedName]*Fence{}
		a.directives = map[types.NamespacedName]*agilityv1.StageDirective{}
		a.responses = map[string]*agilityv1.IssueResponse{}
	}
	if a.cancel != nil {
		a.cancel()
	}
	a.mu.Unlock()
	tlsConf, err := channel.ClientTLS(caFile, "127.0.0.1")
	if err != nil {
		return err
	}
	return a.dial(ctx, addr, tlsConf)
}

func (a *Agent) dial(ctx context.Context, addr string, tlsConf *tls.Config) error {
	token, err := a.Token()
	if err != nil {
		return err
	}
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(credentials.NewTLS(tlsConf)))
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+token))
	stream, err := agilityv1.NewAgentSyncClient(conn).Sync(ctx)
	if err != nil {
		cancel()
		return err
	}
	a.mu.Lock()
	var fences []*agilityv1.FenceSnapshot
	for k, f := range a.fences {
		fences = append(fences, &agilityv1.FenceSnapshot{PolicyUid: f.PolicyUID, PolicyNamespace: k.Namespace, PolicyName: k.Name, Generation: f.Generation, TrippedGeneration: f.Tripped, PayloadDigest: f.Digest})
	}
	a.stream, a.cancel, a.err, a.order = stream, cancel, nil, nil
	a.mu.Unlock()
	if err := a.send(&agilityv1.AgentMessage{Msg: &agilityv1.AgentMessage_Hello{Hello: &agilityv1.AgentHello{
		NodeName: a.Node, Token: token, AgentVersion: "test", Fences: fences,
	}}}); err != nil {
		cancel()
		return err
	}
	go a.loop(stream, conn)
	return nil
}

// Close ends the stream.
func (a *Agent) Close() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.cancel != nil {
		a.cancel()
	}
}

func (a *Agent) send(m *agilityv1.AgentMessage) error {
	a.mu.Lock()
	s := a.stream
	a.mu.Unlock()
	return s.Send(m)
}

func (a *Agent) loop(stream agilityv1.AgentSync_SyncClient, conn *grpc.ClientConn) {
	defer func() { _ = conn.Close() }()
	for {
		m, err := stream.Recv()
		if err != nil {
			a.mu.Lock()
			if a.stream == stream {
				a.err = err
			}
			a.mu.Unlock()
			return
		}
		switch msg := m.GetMsg().(type) {
		case *agilityv1.OperatorMessage_StageDirective:
			d := msg.StageDirective
			a.arrived(stream, "directive "+d.GetPolicyNamespace()+"/"+d.GetPolicyName())
			ack := a.apply(d)
			_ = stream.Send(&agilityv1.AgentMessage{Msg: &agilityv1.AgentMessage_StageAck{StageAck: ack}})
		case *agilityv1.OperatorMessage_PodBindings:
			b := msg.PodBindings
			a.arrived(stream, "bindings "+b.GetPolicyNamespace()+"/"+b.GetPolicyName())
			a.mu.Lock()
			if a.bindings == nil {
				a.bindings = map[types.NamespacedName]*agilityv1.PodBindings{}
			}
			a.bindings[types.NamespacedName{Namespace: b.GetPolicyNamespace(), Name: b.GetPolicyName()}] = b
			a.mu.Unlock()
		case *agilityv1.OperatorMessage_IssueResponse:
			a.mu.Lock()
			a.responses[msg.IssueResponse.GetRequestId()] = msg.IssueResponse
			a.mu.Unlock()
		}
	}
}

func (a *Agent) arrived(stream agilityv1.AgentSync_SyncClient, what string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.stream == stream {
		a.order = append(a.order, what)
	}
}

func (a *Agent) apply(d *agilityv1.StageDirective) *agilityv1.StageAck {
	key := types.NamespacedName{Namespace: d.GetPolicyNamespace(), Name: d.GetPolicyName()}
	a.mu.Lock()
	defer a.mu.Unlock()
	f := a.fences[key]
	if f == nil {
		f = &Fence{}
		a.fences[key] = f
	}
	if f.PolicyUID != d.GetPolicyUid() {
		*f = Fence{PolicyUID: d.GetPolicyUid()}
	}
	ack := &agilityv1.StageAck{PolicyUid: f.PolicyUID, PolicyNamespace: key.Namespace, PolicyName: key.Name, Generation: d.GetGeneration()}
	switch {
	case d.GetGeneration() == 0:
		ack.Result = agilityv1.StageResult_STAGE_RESULT_ZERO_GENERATION
	case d.GetGeneration() < f.Generation:
		ack.Result = agilityv1.StageResult_STAGE_RESULT_STALE
	case d.GetGeneration() == f.Generation && string(d.GetPayloadDigest()) == string(f.Digest):
		ack.Result = agilityv1.StageResult_STAGE_RESULT_IDEMPOTENT
	case d.GetGeneration() == f.Generation:
		ack.Result = agilityv1.StageResult_STAGE_RESULT_CONFLICT
	case f.Tripped > d.GetAcknowledgedTripGeneration():
		ack.Result = agilityv1.StageResult_STAGE_RESULT_TRIPPED
	default:
		f.Generation, f.Digest, f.Tripped = d.GetGeneration(), d.GetPayloadDigest(), 0
		a.directives[key] = d
		ack.Result = agilityv1.StageResult_STAGE_RESULT_APPLIED
	}
	ack.ActiveGeneration, ack.TrippedGeneration = f.Generation, f.Tripped
	return ack
}

// Directive returns the last applied directive of a policy.
func (a *Agent) Directive(key types.NamespacedName) *agilityv1.StageDirective {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.directives[key]
}

// Err returns the error that ended the current stream, or nil while it runs.
func (a *Agent) Err() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.err
}

// TripFence trips the fence of the policy at its current generation. The report stays on the node.
func (a *Agent) TripFence(key types.NamespacedName) (uint64, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	f := a.fences[key]
	if f == nil || f.Generation == 0 {
		return 0, errors.New("no fence to trip")
	}
	f.Tripped = f.Generation
	return f.Generation, nil
}

// Trip trips the fence of the policy at its current generation and reports it.
func (a *Agent) Trip(key types.NamespacedName) (uint64, error) {
	gen, err := a.TripFence(key)
	if err != nil {
		return 0, err
	}
	return gen, a.send(&agilityv1.AgentMessage{Msg: &agilityv1.AgentMessage_FuseTripped{FuseTripped: &agilityv1.FuseTripped{
		PolicyUid: a.policyUID(key), PolicyNamespace: key.Namespace, PolicyName: key.Name, Generation: gen, DistinctFailedPrefixes: 8, Failures: 40, Attempts: 100,
	}}})
}

// SendFuse reports a fuse trip with the given evidence generation without changing the fence.
func (a *Agent) SendFuse(key types.NamespacedName, gen uint64) error {
	return a.send(&agilityv1.AgentMessage{Msg: &agilityv1.AgentMessage_FuseTripped{FuseTripped: &agilityv1.FuseTripped{
		PolicyUid: a.policyUID(key), PolicyNamespace: key.Namespace, PolicyName: key.Name, Generation: gen, DistinctFailedPrefixes: 8, Failures: 40, Attempts: 100,
	}}})
}

// Tripped returns the tripped generation of the fence of a policy.
func (a *Agent) Tripped(key types.NamespacedName) uint64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	if f := a.fences[key]; f != nil {
		return f.Tripped
	}
	return 0
}

func (a *Agent) policyUID(key types.NamespacedName) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if f := a.fences[key]; f != nil {
		return f.PolicyUID
	}
	return ""
}

// SetFence replaces the persisted fence of a policy, as after a restart.
func (a *Agent) SetFence(key types.NamespacedName, f Fence) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.fences[key] = &f
}

// Issue sends an IssueRequest and waits for its response.
func (a *Agent) Issue(ctx context.Context, req *agilityv1.IssueRequest) (*agilityv1.IssueResponse, error) {
	if err := a.send(&agilityv1.AgentMessage{Msg: &agilityv1.AgentMessage_IssueRequest{IssueRequest: req}}); err != nil {
		return nil, err
	}
	t := time.NewTicker(20 * time.Millisecond)
	defer t.Stop()
	for {
		a.mu.Lock()
		r, err := a.responses[req.GetRequestId()], a.err
		a.mu.Unlock()
		switch {
		case r != nil:
			return r, nil
		case err != nil:
			return nil, fmt.Errorf("stream ended: %w", err)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-t.C:
		}
	}
}

// Code returns the gRPC code of the error that ended the stream.
func (a *Agent) Code() codes.Code { return status.Code(a.Err()) }
