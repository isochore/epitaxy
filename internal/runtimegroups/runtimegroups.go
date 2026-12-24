// SPDX-License-Identifier: Apache-2.0

// Package runtimegroups holds the runtime table of the pod webhook: the
// environment that selects the TLS groups of OpenSSL, the JDK, Go and rustls,
// and the groups that each runtime supports. The pod webhook writes this
// environment, and PreFlight check RuntimeGroups reads it back from the pods.
package runtimegroups

import (
	"fmt"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"

	"github.com/isochore/epitaxy/api/registry"
)

// Environment variables and files of the injection.
const (
	EnvOpenSSLConf = "OPENSSL_CONF"
	EnvJDKOptions  = "JDK_JAVA_OPTIONS"
	EnvJavaTool    = "JAVA_TOOL_OPTIONS"
	EnvGroups      = "EPITAXY_TLS_GROUPS"
	EnvGODEBUG     = "GODEBUG"
	JDKProperty    = "-Djdk.tls.namedGroups="
	OpenSSLConf    = "/var/run/epitaxy/runtime/openssl.cnf"
)

// Post-quantum groups that each runtime supports. Go and rustls share
// EPITAXY_TLS_GROUPS, so that list is the union of both; an application skips
// a name that its library does not have (Go has no MLKEM768).
var (
	hybrids   = []string{"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"}
	OpenSSL   = hybrids
	JDK       = hybrids
	GoRustls  = append(slices.Clone(hybrids), "MLKEM768", "MLKEM1024")
	classical = []uint16{0x001D, 0x0017} // x25519, secp256r1
)

// List is the group list of a runtime: the preferred groups that it supports,
// in preference order, then X25519 and P-256 when classical is true. It is
// empty when no preferred post-quantum group remains, because a classical
// list would remove the post-quantum defaults of the runtime.
func List(preferred, supported []string, classicalToo bool) []string {
	var out []string
	for _, g := range preferred {
		if slices.Contains(supported, g) {
			out = append(out, g)
		}
	}
	if len(out) == 0 {
		return nil
	}
	if classicalToo {
		for _, cp := range classical {
			g, _ := registry.GroupByCodepoint(cp)
			out = append(out, g.Name)
		}
	}
	return out
}

// OpenSSLConfig is the openssl.cnf that the webhook delivers. It includes the
// file that the container would load without OPENSSL_CONF and reopens section
// openssl_init, the name in the default OpenSSL configuration, to set the
// groups of the system default section.
func OpenSSLConfig(include string, groups []string) string {
	return fmt.Sprintf(".include %s\n[openssl_init]\nssl_conf = epitaxy_ssl\n[epitaxy_ssl]\nsystem_default = epitaxy_tls\n[epitaxy_tls]\nGroups = %s\n",
		include, strings.Join(groups, ":"))
}

// godebugDisables maps a GODEBUG setting to the groups that it turns off in Go.
var godebugDisables = map[string][]string{
	"tlsmlkem=0":     {"X25519MLKEM768"},
	"tlssecpmlkem=0": {"SecP256r1MLKEM768", "SecP384r1MLKEM1024"},
}

// Disabled reports the first container setting that turns off every preferred
// post-quantum group of a runtime, or that disables one through GODEBUG. The
// webhook never writes such a value, so the container set it itself.
func Disabled(containers []corev1.Container, preferred []string) (string, bool) {
	pq := func(list string, sep string) bool {
		for g := range strings.SplitSeq(list, sep) {
			if slices.Contains(preferred, strings.TrimSpace(g)) {
				return true
			}
		}
		return false
	}
	for _, c := range containers {
		for _, e := range c.Env {
			switch e.Name {
			case EnvGODEBUG:
				for kv := range strings.SplitSeq(e.Value, ",") {
					for _, g := range godebugDisables[strings.TrimSpace(kv)] {
						if slices.Contains(preferred, g) {
							return fmt.Sprintf("container %s sets GODEBUG %s, which disables %s", c.Name, strings.TrimSpace(kv), g), true
						}
					}
				}
			case EnvGroups:
				if e.ValueFrom == nil && !pq(e.Value, ",") {
					return fmt.Sprintf("container %s sets %s=%q without a preferred post-quantum group", c.Name, EnvGroups, e.Value), true
				}
			case EnvJDKOptions, EnvJavaTool:
				if v, ok := JDKGroups(e.Value); ok && !pq(v, ",") {
					return fmt.Sprintf("container %s sets %s%s without a preferred post-quantum group", c.Name, JDKProperty, v), true
				}
			}
		}
	}
	return "", false
}

// JDKGroups returns the last jdk.tls.namedGroups value in a JVM option string.
func JDKGroups(opts string) (string, bool) {
	var v string
	var found bool
	for f := range strings.FieldsSeq(opts) {
		if rest, ok := strings.CutPrefix(f, JDKProperty); ok {
			v, found = rest, true
		}
	}
	return v, found
}
