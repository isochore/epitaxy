// SPDX-License-Identifier: Apache-2.0

// Package stek manages the epoch-tagged session ticket key ring.
// The ring lives in Secret valence-stek-<namespace>.<policy> in
// valence-system and travels to the agents inside the StageDirective.
package stek

import (
	"context"
	"crypto/rand"
	"fmt"
	"strconv"
	"time"

	"github.com/cespare/xxhash/v2"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/util/validation"
	corev1ac "k8s.io/client-go/applyconfigurations/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	agilityv1 "github.com/isoyuki/valence/proto/valence/agility/v1"
)

// KeySize is the length of an Envoy TlsSessionTicketKeys key.
const KeySize = 80

const dataKey = "ring"

// RejectBps is the share of proxies, in basis points, that drop the draining keys at now.
func RejectBps(now, drainStart time.Time, drainDuration time.Duration) uint32 {
	t := now.Sub(drainStart)
	switch {
	case t <= 0:
		return 0
	case drainDuration <= 0 || t >= drainDuration:
		return 10000
	}
	return uint32(10000 * int64(t) / int64(drainDuration))
}

// Drops reports whether proxy pod podUID drops draining epoch e at rejectBps.
// The agent runs the same function; this copy is the reference for its tests.
func Drops(podUID string, epoch uint64, rejectBps uint32) bool {
	return xxhash.Sum64String(podUID+"/"+strconv.FormatUint(epoch, 10))%10000 < uint64(rejectBps)
}

// Rotate puts a new random key first and moves the previous active key to the
// draining keys. The drain restarts at now.
func Rotate(ring *agilityv1.EpochStekRing, now time.Time, drainDuration time.Duration) (*agilityv1.EpochStekRing, error) {
	key := make([]byte, KeySize)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("generate session ticket key: %w", err)
	}
	next := &agilityv1.EpochStekRing{
		Active:        &agilityv1.StekKey{Epoch: 1, Key: key},
		DrainStart:    timestamppb.New(now),
		DrainDuration: durationpb.New(drainDuration),
	}
	if a := ring.GetActive(); a != nil {
		next.Active.Epoch = a.GetEpoch() + 1
		next.Draining = append(append(next.Draining, a), ring.GetDraining()...)
	}
	return next, nil
}

// DrainDone reports whether every draining key has passed its drain.
func DrainDone(ring *agilityv1.EpochStekRing, now time.Time) bool {
	return len(ring.GetDraining()) == 0 ||
		RejectBps(now, ring.GetDrainStart().AsTime(), ring.GetDrainDuration().AsDuration()) == 10000
}

// Prune removes the draining keys once the drain is done.
func Prune(ring *agilityv1.EpochStekRing, now time.Time) *agilityv1.EpochStekRing {
	if len(ring.GetDraining()) == 0 || !DrainDone(ring, now) {
		return ring
	}
	out := proto.CloneOf(ring)
	out.Draining = nil
	return out
}

// SecretName returns the name of the ring Secret. A namespace cannot contain a dot, so two policies never share a name.
func SecretName(namespace, policy string) (string, error) {
	name := "valence-stek-" + namespace + "." + policy
	if errs := validation.IsDNS1123Subdomain(name); len(errs) > 0 {
		return "", fmt.Errorf("STEK Secret name %q: %v", name, errs)
	}
	return name, nil
}

// Load reads the ring. It returns nil when the Secret does not exist.
func Load(ctx context.Context, c client.Reader, namespace, name string) (*agilityv1.EpochStekRing, error) {
	var s corev1.Secret
	if err := c.Get(ctx, client.ObjectKey{Namespace: namespace, Name: name}, &s); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("get STEK Secret %s/%s: %w", namespace, name, err)
	}
	ring := &agilityv1.EpochStekRing{}
	if err := protojson.Unmarshal(s.Data[dataKey], ring); err != nil {
		return nil, fmt.Errorf("decode STEK Secret %s/%s: %w", namespace, name, err)
	}
	for _, k := range append([]*agilityv1.StekKey{ring.GetActive()}, ring.GetDraining()...) {
		if len(k.GetKey()) != KeySize {
			return nil, fmt.Errorf("STEK Secret %s/%s: epoch %d has %d key bytes, want %d", namespace, name, k.GetEpoch(), len(k.GetKey()), KeySize)
		}
	}
	return ring, nil
}

// Store writes the ring with server-side apply.
func Store(ctx context.Context, c client.Client, namespace, name string, ring *agilityv1.EpochStekRing, labels map[string]string) error {
	b, err := protojson.Marshal(ring)
	if err != nil {
		return fmt.Errorf("encode STEK ring: %w", err)
	}
	s := corev1ac.Secret(name, namespace).WithLabels(labels).WithType(corev1.SecretTypeOpaque).WithData(map[string][]byte{dataKey: b})
	if err := c.Apply(ctx, s, client.FieldOwner("valence-operator"), client.ForceOwnership); err != nil {
		return fmt.Errorf("store STEK Secret %s/%s: %w", namespace, name, err)
	}
	return nil
}
