// SPDX-License-Identifier: Apache-2.0

package stek

import (
	"fmt"
	"math"
	"testing"
	"time"
)

func TestRejectBps(t *testing.T) {
	start := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	d := 20 * time.Minute
	tests := []struct {
		at   time.Duration
		want uint32
	}{
		{-time.Minute, 0},
		{0, 0},
		{time.Minute, 500},
		{10 * time.Minute, 5000},
		{19*time.Minute + 59*time.Second, 9991},
		{d, 10000},
		{time.Hour, 10000},
	}
	for _, tt := range tests {
		if got := RejectBps(start.Add(tt.at), start, d); got != tt.want {
			t.Errorf("RejectBps(+%s) = %d, want %d", tt.at, got, tt.want)
		}
	}
}

// The share of proxies that drop an epoch follows rejectBps, so the fleet resumption rate falls linearly.
func TestDropsIsLinearAcrossTheFleet(t *testing.T) {
	const pods = 20000
	for _, bps := range []uint32{0, 1000, 2500, 5000, 9000, 10000} {
		n := 0
		for i := range pods {
			if Drops(fmt.Sprintf("pod-%05d", i), 7, bps) {
				n++
			}
		}
		share := float64(n) / pods
		if want := float64(bps) / 10000; math.Abs(share-want) > 0.015 {
			t.Errorf("rejectBps %d: share %.3f, want %.3f", bps, share, want)
		}
	}
	// A pod that drops epoch e at a share keeps dropping it at every larger share.
	for i := range 1000 {
		uid := fmt.Sprintf("pod-%d", i)
		dropped := false
		for bps := uint32(0); bps <= 10000; bps += 250 {
			d := Drops(uid, 3, bps)
			if dropped && !d {
				t.Fatalf("pod %s undropped epoch at %d bps", uid, bps)
			}
			dropped = d
		}
	}
}

func TestRotateAndPrune(t *testing.T) {
	t0 := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	r1, err := Rotate(nil, t0, 20*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if r1.GetActive().GetEpoch() != 1 || len(r1.GetActive().GetKey()) != KeySize || len(r1.GetDraining()) != 0 || !DrainDone(r1, t0) {
		t.Fatalf("first ring: %v", r1)
	}
	r2, err := Rotate(r1, t0.Add(24*time.Hour), 20*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if r2.GetActive().GetEpoch() != 2 || len(r2.GetDraining()) != 1 || r2.GetDraining()[0].GetEpoch() != 1 {
		t.Fatalf("second ring: %v", r2)
	}
	if string(r2.GetActive().GetKey()) == string(r1.GetActive().GetKey()) {
		t.Fatal("rotation reused the key")
	}
	mid := t0.Add(24*time.Hour + 10*time.Minute)
	if DrainDone(r2, mid) || len(Prune(r2, mid).GetDraining()) != 1 {
		t.Fatal("drain finished early")
	}
	end := t0.Add(24*time.Hour + 20*time.Minute)
	if p := Prune(r2, end); !DrainDone(r2, end) || len(p.GetDraining()) != 0 || p.GetActive().GetEpoch() != 2 {
		t.Fatalf("pruned ring: %v", p)
	}
}

func TestSecretName(t *testing.T) {
	a, err := SecretName("shop", "prod-gw")
	if err != nil || a != "valence-stek-shop.prod-gw" {
		t.Fatalf("SecretName = %q, %v", a, err)
	}
	if b, err := SecretName("shop-prod", "gw"); err != nil || a == b {
		t.Fatalf("policies shop/prod-gw and shop-prod/gw share the Secret %q, %v", b, err)
	}
	long := fmt.Sprintf("%0250d", 0)
	if _, err := SecretName("ns", long); err == nil {
		t.Fatal("a name above 253 characters was accepted")
	}
}
