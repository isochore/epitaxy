// SPDX-License-Identifier: Apache-2.0

// Package cohorthash holds the known-answer vectors of the hash that assigns a client
// address to the canary or baseline cohort. The probe test in crates/probe reads the same file. Run
// `go test ./test/interop-matrix/cohort-hash -update` to write it again.
package cohorthash

import (
	"encoding/json"
	"flag"
	"net/netip"
	"os"
	"strconv"
	"testing"

	"github.com/cespare/xxhash/v2"

	"github.com/isochore/valence/internal/xds"
)

var update = flag.Bool("update", false, "write vectors.json")

// Vector is one address under one seed. Canary lists the decision for each weight
// of Weights, as the Envoy consistent_hashing matcher that internal/xds programs
// decides it: xxhash64(text, seed) % Modulo >= Modulo - weightBps.
type Vector struct {
	Addr   string `json:"addr"`
	Text   string `json:"text"`
	Seed   string `json:"seed"`
	Hash   string `json:"hash"`
	Canary []bool `json:"canary"`
}

type File struct {
	Weights []int    `json:"weights"`
	Vectors []Vector `json:"vectors"`
}

var (
	weights = []int{0, 1, 500, 2500, 5000, 9800, 10000}
	seeds   = []uint64{0, 0x1234, 0x9e3779b97f4a7c15, ^uint64(0)}
	addrs   = []string{
		"0.0.0.0", "10.0.0.1", "192.0.2.1", "198.51.100.7", "203.0.113.255", "255.255.255.255",
		"::", "::1", "2001:db8::1", "2001:0db8:0000:0000:0000:ff00:0042:8329", "2001:db8:0:1:0:0:0:1",
		"2001:db8:1:0:0:1:0:0", "fe80::1:2", "FD00:231::2", "2001:db8:aaaa:bbbb:cccc:dddd:eeee:ffff",
		"::ffff:192.0.2.1", "::ffff:10.0.0.1", "::ffff:0.0.0.0", "::1.2.3.4", "64:ff9b::192.0.2.1",
	}
)

func canaryText(text string, seed uint64, w int) bool {
	d := xxhash.NewWithSeed(seed)
	_, _ = d.WriteString(text)
	return d.Sum64()%xds.Modulo >= uint64(xds.Modulo-w)
}

func build(t *testing.T) File {
	f := File{Weights: weights}
	for _, a := range addrs {
		ip, err := netip.ParseAddr(a)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range seeds {
			text := ip.String()
			d := xxhash.NewWithSeed(s)
			_, _ = d.WriteString(text)
			v := Vector{Addr: a, Text: text, Seed: strconv.FormatUint(s, 16), Hash: strconv.FormatUint(d.Sum64(), 10)}
			for _, w := range weights {
				v.Canary = append(v.Canary, canaryText(text, s, w))
			}
			f.Vectors = append(f.Vectors, v)
		}
	}
	return f
}

func TestVectors(t *testing.T) {
	got, err := json.MarshalIndent(build(t), "", " ")
	if err != nil {
		t.Fatal(err)
	}
	got = append(got, '\n')
	if *update {
		if err := os.WriteFile("vectors.json", got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile("vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Fatal("vectors.json differs from netip and xxhash; run with -update and review the diff")
	}
	// Envoy does not unmap, so the mapped and the plain address hash differently.
	if netip.MustParseAddr("::ffff:192.0.2.1").String() != "::ffff:192.0.2.1" {
		t.Fatal("netip unmapped an IPv4-mapped address")
	}
}
