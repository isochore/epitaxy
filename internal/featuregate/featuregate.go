// SPDX-License-Identifier: Apache-2.0

// Package featuregate parses the --feature-gates flag.
package featuregate

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

const (
	CompositeMLDSA         = "CompositeMLDSA"
	MerkleTreeCertificates = "MerkleTreeCertificates"
	TrustAnchorIDs         = "TrustAnchorIDs"
	EnvoyMLDSACertificates = "EnvoyMLDSACertificates"
	PodCertificateMLDSA    = "PodCertificateMLDSA"
)

var known = []string{CompositeMLDSA, MerkleTreeCertificates, TrustAnchorIDs, EnvoyMLDSACertificates, PodCertificateMLDSA}

// Gates holds the enabled gates. All gates are alpha and off by default.
// The zero value has every gate off.
type Gates map[string]bool

// Set implements flag.Value for "Name=true,Name=false" lists.
func (g *Gates) Set(s string) error {
	if *g == nil {
		*g = Gates{}
	}
	for pair := range strings.SplitSeq(s, ",") {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			continue
		}
		name, value, ok := strings.Cut(pair, "=")
		if !ok {
			return fmt.Errorf("feature gate %q: want Name=true or Name=false", pair)
		}
		if !slices.Contains(known, name) {
			return fmt.Errorf("unknown feature gate %q", name)
		}
		on, err := strconv.ParseBool(value)
		if err != nil {
			return fmt.Errorf("feature gate %s: %w", name, err)
		}
		(*g)[name] = on
	}
	return nil
}

func (g *Gates) String() string {
	if g == nil {
		return ""
	}
	var parts []string
	for _, name := range known {
		if on, ok := (*g)[name]; ok {
			parts = append(parts, name+"="+strconv.FormatBool(on))
		}
	}
	return strings.Join(parts, ",")
}

func (g Gates) Enabled(name string) bool { return g[name] }
