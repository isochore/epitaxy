// SPDX-License-Identifier: Apache-2.0

// Package xds builds the EnvoyPatchPolicy of the DownstreamListenerWeighted
// execution mode. The patch targets the
// Listener that Envoy Gateway generates for a Gateway listener. A JSON Patch
// test of the source chain name comes before every copy, so the policy reports
// Programmed=False for a generated listener with another shape, and the
// rollout stops.
package xds

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

const (
	listenerType = "type.googleapis.com/envoy.config.listener.v3.Listener"
	clusterType  = "type.googleapis.com/envoy.config.cluster.v3.Cluster"

	hcmFilter      = "envoy.filters.network.http_connection_manager"
	tcpProxyFilter = "envoy.filters.network.tcp_proxy"

	// Modulo of the consistent_hashing matcher. weightBps uses the same scale.
	Modulo = 10000
)

// SupportedEnvoyGatewayMinors lists the Envoy Gateway minor versions whose
// generated Listener shape this package matches.
var SupportedEnvoyGatewayMinors = []string{"v1.10"}

// Chain is one filter chain that Envoy Gateway generates, in generation order.
type Chain struct {
	Name     string // <gateway namespace>/<gateway>/<listener>
	Hostname string // empty for a listener without a hostname or with "*"
	Target   bool   // the chain belongs to the listener that the policy targets
}

// Listener is one generated xDS Listener on the port of the target listener.
type Listener struct {
	Name   string
	QUIC   bool
	Chains []Chain
}

// Exemption is a ProxyReject exemption.
type Exemption struct {
	SourceCIDRs []string
	ServerNames []string
}

// Config describes the data plane of one stage.
type Config struct {
	Namespace, Policy, Gateway string
	Listeners                  []Listener
	// KeepCertificate leaves the certificate of each chain as Envoy Gateway generated it.
	KeepCertificate bool
	// BaselineSecret is the SDS name of the generated chains: valence/<namespace>/<policy>/baseline.
	BaselineSecret string
	WeightBps      int32
	Seed           uint64
	// CanaryCurves and BaselineCurves are Envoy ecdh_curves. Nil keeps the generated value.
	CanaryCurves, BaselineCurves []string
	// MinTLS13 sets tls_minimum_protocol_version TLSv1_3 on the canary chains (ProxyReject).
	MinTLS13        bool
	Exemptions      []Exemption
	ExemptionCurves []string
	// STEK makes the TCP chains take session ticket keys from SDS: .../stek on the
	// generated chains and .../stek-canary on the canary chains.
	STEK bool
	// SDSURL is the url of the gateway.envoyproxy.io/sds Secret. Envoy Gateway names its SDS cluster after it.
	SDSURL string
	// TelemetryHost and TelemetryPort address the engine OTLP receiver.
	TelemetryHost string
	TelemetryPort int
}

// CanaryChainName is the name of the canary copy of target chain n.
func CanaryChainName(policy string, n int) string {
	return fmt.Sprintf("valence-canary-%s-%d", policy, n)
}

func exemptChainName(policy string, n, k int) string {
	return fmt.Sprintf("valence-exempt-%s-%d-%d", policy, n, k)
}

// SecretName returns the SDS resource name valence/<namespace>/<policy>/<suffix>.
func SecretName(namespace, policy, suffix string) string {
	return "valence/" + namespace + "/" + policy + "/" + suffix
}

// PolicyName is the name of the EnvoyPatchPolicy of a CryptoMigrationPolicy.
func PolicyName(policy string) string { return "valence-" + policy }

// EnvoyPatchPolicy returns the patch as an unstructured EnvoyPatchPolicy.
func EnvoyPatchPolicy(c Config) (*unstructured.Unstructured, error) {
	if c.WeightBps < 0 || c.WeightBps > Modulo {
		return nil, fmt.Errorf("weight %d bps out of range", c.WeightBps)
	}
	var patches []any
	for _, l := range c.Listeners {
		p, err := listenerPatches(c, l)
		if err != nil {
			return nil, err
		}
		patches = append(patches, p...)
	}
	// Envoy Gateway adds a whole resource for op add with an empty path; the path must be present.
	if c.KeepCertificate {
		patches = append(patches, entry(clusterType, sdsCluster(c), map[string]any{"op": "add", "path": "", "value": sdsClusterJSON(c)}))
	}
	patches = append(patches, entry(clusterType, telemetryCluster(c), map[string]any{"op": "add", "path": "", "value": telemetryClusterJSON(c)}))
	obj := map[string]any{
		"apiVersion": "gateway.envoyproxy.io/v1alpha1",
		"kind":       "EnvoyPatchPolicy",
		"metadata":   map[string]any{"name": PolicyName(c.Policy), "namespace": c.Namespace},
		"spec": map[string]any{
			"type":        "JSONPatch",
			"targetRef":   map[string]any{"group": "gateway.networking.k8s.io", "kind": "Gateway", "name": c.Gateway},
			"jsonPatches": patches,
		},
	}
	// A JSON round trip gives the value types that unstructured objects allow.
	b, err := json.Marshal(obj)
	if err != nil {
		return nil, fmt.Errorf("encode EnvoyPatchPolicy: %w", err)
	}
	u := &unstructured.Unstructured{}
	if err := u.UnmarshalJSON(b); err != nil {
		return nil, fmt.Errorf("decode EnvoyPatchPolicy: %w", err)
	}
	return u, nil
}

type copyChain struct {
	name      string
	src       Chain
	predicate map[string]any // condition on top of the hostname condition
	curves    []string
	canary    bool
}

func listenerPatches(c Config, l Listener) ([]any, error) {
	tlsBase := "/transport_socket/typed_config"
	if l.QUIC {
		tlsBase += "/downstream_tls_context"
	}
	var out []any
	add := func(o map[string]any) { out = append(out, entry(listenerType, l.Name, o)) }
	ptr := func(i int, suffix string) string { return "/filter_chains/" + strconv.Itoa(i) + suffix }

	certificate := tlsBase + "/common_tls_context/tls_certificate_sds_secret_configs/0"
	// agentChain selects a chain only while its certificate comes from the agent. Envoy Gateway applies
	// each operation alone, also after one that failed. The secret of the agent in a chain with another
	// source would never arrive, and Envoy would not start.
	agentChain := func(name string) string {
		return fmt.Sprintf("$.filter_chains[?(@.name=='%s' && @%s.common_tls_context.tls_certificate_sds_secret_configs[0].name=='%s')]",
			name, strings.ReplaceAll(tlsBase, "/", "."), c.BaselineSecret)
	}

	targets := 0
	for _, ch := range l.Chains {
		if !ch.Target {
			continue
		}
		targets++
		jp := fmt.Sprintf("$.filter_chains[?(@.name=='%s')].filters[?(@.name=='%s' || @.name=='%s')]", ch.Name, hcmFilter, tcpProxyFilter)
		add(map[string]any{"op": "add", "jsonPath": jp, "path": "/typed_config/access_log/-", "value": accessLog(c)})
		if c.KeepCertificate {
			continue
		}
		// Without a limit, a new proxy is not ready before it has its certificate. After the default of
		// 15 s, Envoy opens the listener without one and resets each handshake. The copies and the
		// session ticket keys inherit the value.
		add(map[string]any{"op": "add", "jsonPath": agentChain(ch.Name), "path": certificate + "/sds_config/initial_fetch_timeout", "value": "0s"})
	}
	if targets == 0 {
		return nil, fmt.Errorf("listener %s has no chain of the target listener", l.Name)
	}

	// Session ticket keys of the generated chains come from SDS .../stek; the
	// copies inherit the reference, and the canary copies switch to .../stek-canary.
	if c.STEK && !l.QUIC {
		for i, ch := range l.Chains {
			if !ch.Target {
				continue
			}
			// The two fields are a oneof: set the generated one, remove it, then add the SDS reference.
			add(map[string]any{"op": "add", "path": ptr(i, tlsBase+"/disable_stateless_session_resumption"), "value": false})
			add(map[string]any{"op": "remove", "path": ptr(i, tlsBase+"/disable_stateless_session_resumption")})
			add(map[string]any{"op": "copy", "from": ptr(i, certificate), "jsonPath": agentChain(ch.Name), "path": tlsBase + "/session_ticket_keys_sds_secret_config"})
			add(map[string]any{"op": "replace", "path": ptr(i, tlsBase+"/session_ticket_keys_sds_secret_config/name"), "value": SecretName(c.Namespace, c.Policy, "stek")})
		}
	}

	// Copies go to the front of filter_chains, so the index of a copy is the
	// number of copies before it, and an original moves by the number of copies.
	var exempt, copies []copyChain
	for n, ch := range targetChains(l) {
		for k, e := range c.Exemptions {
			pred, err := exemptionPredicate(e)
			if err != nil {
				return nil, err
			}
			exempt = append(exempt, copyChain{name: exemptChainName(c.Policy, n, k), src: ch, predicate: pred, curves: c.ExemptionCurves})
		}
		if c.WeightBps > 0 {
			copies = append(copies, copyChain{
				name: CanaryChainName(c.Policy, n), src: ch, canary: true,
				predicate: hashPredicate(c.Seed, c.WeightBps), curves: c.CanaryCurves,
			})
		}
	}
	all := slices.Concat(exempt, copies) // exemptions match first
	origIdx := map[string]int{}
	for i, ch := range l.Chains {
		origIdx[ch.Name] = i
	}
	for q, cc := range all {
		src := cc.src
		from := origIdx[src.Name] + q
		add(map[string]any{"op": "test", "path": ptr(from, "/name"), "value": src.Name})
		add(map[string]any{"op": "copy", "from": ptr(from, ""), "path": ptr(q, "")})
		add(map[string]any{"op": "replace", "path": ptr(q, "/name"), "value": cc.name})
		if src.Hostname != "" {
			add(map[string]any{"op": "remove", "path": ptr(q, "/filter_chain_match")})
		}
		if cc.curves != nil {
			add(map[string]any{"op": "add", "path": ptr(q, tlsBase+"/common_tls_context/tls_params/ecdh_curves"), "value": cc.curves})
		}
		if !cc.canary {
			continue
		}
		if !c.KeepCertificate {
			add(map[string]any{"op": "replace", "jsonPath": agentChain(cc.name), "path": certificate + "/name", "value": SecretName(c.Namespace, c.Policy, "canary")})
		}
		if c.MinTLS13 {
			add(map[string]any{"op": "add", "path": ptr(q, tlsBase+"/common_tls_context/tls_params/tls_minimum_protocol_version"), "value": "TLSv1_3"})
		}
		if c.STEK && !l.QUIC {
			add(map[string]any{"op": "replace", "path": ptr(q, tlsBase+"/session_ticket_keys_sds_secret_config/name"), "value": SecretName(c.Namespace, c.Policy, "stek-canary")})
		}
	}
	if c.BaselineCurves != nil {
		for _, ch := range targetChains(l) {
			add(map[string]any{"op": "add", "path": ptr(origIdx[ch.Name]+len(all), tlsBase+"/common_tls_context/tls_params/ecdh_curves"), "value": c.BaselineCurves})
		}
	}
	if len(all) > 0 {
		add(map[string]any{"op": "add", "path": "/filter_chain_matcher", "value": matcher(l, all)})
	}
	return out, nil
}

func targetChains(l Listener) []Chain {
	var out []Chain
	for _, ch := range l.Chains {
		if ch.Target {
			out = append(out, ch)
		}
	}
	return out
}

// matcher repeats the server name selection of every generated chain, because a
// filter_chain_matcher replaces filter_chain_match. Exact names match before
// wildcards, longer wildcards before shorter ones, and the chain without a
// server name is the fallback, as in the filter_chain_match rules.
func matcher(l Listener, copies []copyChain) map[string]any {
	type item struct {
		hostname string
		pred     map[string]any
		chain    string
	}
	var items []item
	var fallback string
	for _, cc := range copies {
		items = append(items, item{cc.src.Hostname, cc.predicate, cc.name})
	}
	for _, ch := range l.Chains {
		if ch.Hostname == "" {
			fallback = ch.Name
			continue
		}
		items = append(items, item{ch.Hostname, nil, ch.Name})
	}
	rank := func(h string) int {
		switch {
		case h == "":
			return 1 << 20
		case strings.HasPrefix(h, "*."):
			return 1<<10 - len(h)
		}
		return 0
	}
	slices.SortStableFunc(items, func(a, b item) int { return rank(a.hostname) - rank(b.hostname) })
	var list []any
	for _, it := range items {
		var preds []any
		if it.hostname != "" {
			preds = append(preds, serverNamePredicate(it.hostname))
		}
		if it.pred != nil {
			preds = append(preds, it.pred)
		}
		list = append(list, map[string]any{"predicate": and(preds), "on_match": action(it.chain)})
	}
	m := map[string]any{"matcher_list": map[string]any{"matchers": list}}
	if fallback != "" {
		m["on_no_match"] = action(fallback)
	}
	return m
}

func and(preds []any) map[string]any {
	if len(preds) == 1 {
		return preds[0].(map[string]any)
	}
	return map[string]any{"and_matcher": map[string]any{"predicate": preds}}
}

func or(preds []any) map[string]any {
	if len(preds) == 1 {
		return preds[0].(map[string]any)
	}
	return map[string]any{"or_matcher": map[string]any{"predicate": preds}}
}

func action(chain string) map[string]any {
	return map[string]any{"action": map[string]any{
		"name":         chain,
		"typed_config": map[string]any{"@type": "type.googleapis.com/google.protobuf.StringValue", "value": chain},
	}}
}

func input(name, typ string) map[string]any {
	return map[string]any{"name": name, "typed_config": map[string]any{"@type": "type.googleapis.com/envoy.extensions.matching.common_inputs.network.v3." + typ}}
}

func serverNamePredicate(h string) map[string]any {
	match := map[string]any{"exact": h}
	if strings.HasPrefix(h, "*.") {
		match = map[string]any{"suffix": h[1:]}
	}
	return map[string]any{"single_predicate": map[string]any{"input": input("server_name", "ServerNameInput"), "value_match": match}}
}

// hashPredicate matches when xxhash64(source IP text, seed) % 10000 >= 10000 - weightBps.
func hashPredicate(seed uint64, weightBps int32) map[string]any {
	return map[string]any{"single_predicate": map[string]any{
		"input": input("source_ip", "SourceIPInput"),
		"custom_match": map[string]any{
			"name": "envoy.matching.matchers.consistent_hashing",
			"typed_config": map[string]any{
				"@type":     "type.googleapis.com/envoy.extensions.matching.input_matchers.consistent_hashing.v3.ConsistentHashing",
				"threshold": Modulo - int(weightBps),
				"modulo":    Modulo,
				"seed":      strconv.FormatUint(seed, 10),
			},
		},
	}}
}

func exemptionPredicate(e Exemption) (map[string]any, error) {
	var preds []any
	if len(e.SourceCIDRs) > 0 {
		var ranges []any
		for _, cidr := range e.SourceCIDRs {
			p, err := netip.ParsePrefix(cidr)
			if err != nil {
				return nil, fmt.Errorf("exemption source CIDR: %w", err)
			}
			p = p.Masked()
			ranges = append(ranges, map[string]any{"address_prefix": p.Addr().String(), "prefix_len": p.Bits()})
		}
		preds = append(preds, map[string]any{"single_predicate": map[string]any{
			"input": input("source_ip", "SourceIPInput"),
			"custom_match": map[string]any{
				"name": "envoy.matching.matchers.ip",
				"typed_config": map[string]any{
					"@type":       "type.googleapis.com/envoy.extensions.matching.input_matchers.ip.v3.Ip",
					"cidr_ranges": ranges,
					"stat_prefix": "valence_exemption",
				},
			},
		}})
	}
	for _, sn := range e.ServerNames {
		preds = append(preds, serverNamePredicate(sn))
	}
	if len(preds) == 0 {
		return nil, fmt.Errorf("exemption without sourceCIDRs or serverNames")
	}
	return or(preds), nil
}

// accessLog is the OpenTelemetry access logger.
func accessLog(c Config) map[string]any {
	ops := []string{
		"CONNECTION_ID", "DOWNSTREAM_TLS_GROUP", "DOWNSTREAM_TLS_VERSION", "DOWNSTREAM_TLS_CIPHER",
		"DOWNSTREAM_PEER_URI_SAN", "DOWNSTREAM_REMOTE_ADDRESS_WITHOUT_PORT", "FILTER_CHAIN_NAME",
		"UPSTREAM_TLS_GROUP", "UPSTREAM_TLS_VERSION", "UPSTREAM_PEER_URI_SAN",
	}
	var attrs []any
	for _, o := range ops {
		attrs = append(attrs, map[string]any{"key": "valence." + strings.ToLower(o), "value": map[string]any{"string_value": "%" + o + "%"}})
	}
	return map[string]any{
		"name": "envoy.access_loggers.open_telemetry",
		"typed_config": map[string]any{
			"@type": "type.googleapis.com/envoy.extensions.access_loggers.open_telemetry.v3.OpenTelemetryAccessLogConfig",
			"common_config": map[string]any{
				"log_name":              "valence",
				"transport_api_version": "V3",
				"grpc_service":          map[string]any{"envoy_grpc": map[string]any{"cluster_name": telemetryCluster(c)}},
			},
			"attributes": map[string]any{"values": attrs},
		},
	}
}

func telemetryCluster(c Config) string { return "valence-telemetry-" + c.Policy }

// sdsCluster is the cluster of the SDS socket of the agent. Envoy Gateway generates one only for a
// listener with a gateway.envoyproxy.io/sds Secret.
func sdsCluster(c Config) string {
	if c.KeepCertificate {
		return "valence-sds-" + c.Policy
	}
	return SDSClusterName(c.SDSURL)
}

func sdsClusterJSON(c Config) map[string]any {
	name := sdsCluster(c)
	return map[string]any{
		"name":            name,
		"type":            "STATIC",
		"connect_timeout": "10s",
		"typed_extension_protocol_options": map[string]any{
			"envoy.extensions.upstreams.http.v3.HttpProtocolOptions": map[string]any{
				"@type":                "type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions",
				"explicit_http_config": map[string]any{"http2_protocol_options": map[string]any{}},
			},
		},
		"load_assignment": map[string]any{
			"cluster_name": name,
			"endpoints": []any{map[string]any{"lb_endpoints": []any{map[string]any{"endpoint": map[string]any{
				"address": map[string]any{"pipe": map[string]any{"path": strings.TrimPrefix(c.SDSURL, "unix://")}},
			}}}}},
		},
	}
}

func sdsConfig(c Config, name string) map[string]any {
	return map[string]any{
		"name": name,
		"sds_config": map[string]any{
			"api_config_source": map[string]any{
				"api_type":              "GRPC",
				"transport_api_version": "V3",
				"grpc_services":         []any{map[string]any{"envoy_grpc": map[string]any{"cluster_name": sdsCluster(c)}}},
			},
			"resource_api_version": "V3",
		},
	}
}

// telemetryClusterJSON is the OTLP cluster to the engine. It uses TLS 1.3 with
// X25519MLKEM768 only (the maximum must be explicit: Envoy defaults to TLS 1.2 for a client), the client certificate valence/telemetry-client and the
// internal CA valence/telemetry-trust from the node agent.
func telemetryClusterJSON(c Config) map[string]any {
	name := telemetryCluster(c)
	return map[string]any{
		"name":            name,
		"type":            "STRICT_DNS",
		"connect_timeout": "10s",
		"typed_extension_protocol_options": map[string]any{
			"envoy.extensions.upstreams.http.v3.HttpProtocolOptions": map[string]any{
				"@type": "type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions",
				"explicit_http_config": map[string]any{"http2_protocol_options": map[string]any{
					// The log stream is long, and nothing else finds an engine node that disappeared.
					"connection_keepalive": map[string]any{"interval": "20s", "timeout": "10s"},
				}},
			},
		},
		"load_assignment": map[string]any{
			"cluster_name": name,
			"endpoints": []any{map[string]any{"lb_endpoints": []any{map[string]any{"endpoint": map[string]any{
				"address": map[string]any{"socket_address": map[string]any{"address": c.TelemetryHost, "port_value": c.TelemetryPort}},
			}}}}},
		},
		"transport_socket": map[string]any{
			"name": "envoy.transport_sockets.tls",
			"typed_config": map[string]any{
				"@type": "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext",
				"sni":   c.TelemetryHost,
				"common_tls_context": map[string]any{
					"tls_params":                         map[string]any{"tls_minimum_protocol_version": "TLSv1_3", "tls_maximum_protocol_version": "TLSv1_3", "ecdh_curves": []any{"X25519MLKEM768"}},
					"tls_certificate_sds_secret_configs": []any{sdsConfig(c, "valence/telemetry-client")},
					"combined_validation_context": map[string]any{
						"default_validation_context": map[string]any{"match_typed_subject_alt_names": []any{map[string]any{
							"san_type": "DNS", "matcher": map[string]any{"exact": c.TelemetryHost},
						}}},
						"validation_context_sds_secret_config": sdsConfig(c, "valence/telemetry-trust"),
					},
				},
			},
		},
	}
}

// SDSClusterName is the cluster name that Envoy Gateway v1.10 gives the SDS
// server of a gateway.envoyproxy.io/sds Secret (internal/xds/translator/sds.go).
func SDSClusterName(url string) string {
	address := strings.TrimPrefix(url, "unix://")
	hash := sha256.Sum256([]byte(address))
	suffix := hex.EncodeToString(hash[:16])
	prefix := strings.Trim(strings.ReplaceAll(address, "/", "_"), "_")
	for len(prefix) > 48 {
		_, size := utf8.DecodeLastRuneInString(prefix)
		prefix = prefix[:len(prefix)-size]
	}
	if prefix == "" {
		return "sds_" + suffix
	}
	return "sds_" + prefix + "_" + suffix
}

func entry(typ, name string, operation map[string]any) map[string]any {
	return map[string]any{"type": typ, "name": name, "operation": operation}
}
