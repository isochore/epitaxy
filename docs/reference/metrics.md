# Metrics

Each component serves Prometheus metrics at `/metrics`. The default port is 9090.
[Command-line flags](command-line.md) gives the flag that sets the address.

All components push the same metrics as OTLP over gRPC when `OTEL_EXPORTER_OTLP_ENDPOINT` is set.

The tables give the OpenTelemetry name of each metric. The Prometheus name replaces each dot
with an underscore. A counter also gets the suffix `_total`. For example, `epitaxy.tls.handshakes`
is `epitaxy_tls_handshakes_total`. The epitaxy-apiserver table gives Prometheus names.

A counter or gauge series appears after its first value.

## epitaxy-probe

Labels that several metrics use:

- `namespace`, `workload`: the workload of the pod.
- `cohort`: `canary`, `baseline`, or empty.
- `transport`: `tcp_tls`, `quic`, `ssh`, or empty.
- `node`: the node of the probe.

| Name | Type | Labels | Meaning |
|---|---|---|---|
| `epitaxy.tls.handshakes` | counter | `namespace`, `workload`, `cohort`, `transport`, `role`, `tls_version`, `named_group`, `group_class`, `tunnel`, `kem_q_level`, `psk_resumed` | Handshakes with a known outcome. `role` is `client` or `server`. `tls_version` is a hexadecimal codepoint. `named_group` is the IANA name, or a hexadecimal codepoint. `group_class` is `classical`, `hybrid_mlkem`, `pure_mlkem`, or `obsolete_draft`. `tunnel` is `none`, `hbone`, or `wireguard`. `kem_q_level` is the quantum level of the group. `psk_resumed` is `true` or `false`. |
| `epitaxy.tls.hello_retry_requests` | counter | `namespace`, `workload`, `cohort`, `selected_group` | HelloRetryRequest messages and QUIC Retry packets. |
| `epitaxy.tls.handshake_failures` | counter | `namespace`, `workload`, `cohort`, `transport`, `outcome`, `alert_desc` | Handshakes that stopped. `outcome` is `abort_client_alert`, `abort_server_alert`, or `abort_close`. `alert_desc` is the TLS alert number, or empty. |
| `epitaxy.tls.handshake_retransmissions` | counter | `namespace`, `workload`, `cohort`, `named_group` | Segments that TCP sent again before the handshake outcome, and first segments that did not arrive at a server. |
| `epitaxy.tls.path_mss_bytes` | histogram | `namespace`, `workload` | TCP maximum segment size at the handshake outcome, in bytes. |
| `epitaxy.security.downgrade_anomalies` | counter | `namespace`, `caller`, `callee`, `layer`, `action` | Handshakes below the recorded floor of the pod. `layer` is `kernel` with `action` `SocketReset`, or `quic` with `action` `Alert`. |
| `epitaxy.probe.ringbuf_dropped_events` | counter | `node`, `ring` | Events that did not fit in a kernel ring buffer. `ring` is `events`, `capture`, or `quic`. |
| `epitaxy.probe.capture_truncated` | counter | `node`, `direction` | Handshake captures that reached the size limit. `direction` is `c2s` or `s2c`. |
| `epitaxy.probe.parser_events` | counter | `node`, `reason` | Events of the kernel parser. `reason` is `desync`, `step_limit`, `stream_limit`, `malformed`, `missed_on_listener`, `storage_create_failed`, `ipv6_ext_skipped`, or `cb_flags_failed`. `missed_on_listener` counts a ClientHello that arrived before the kernel made the socket, and that the program could not keep. |
| `epitaxy.probe.dropped` | counter | `node`, `reason` | Data that a limit or a full queue dropped. `reason` names the limit. See the list below. |
| `epitaxy.probe.certificate_files` | counter | `node`, `result` | Certificate files that deep discovery examined. `result` is `read`, `too_large`, `denied`, `limit`, `filesystem`, or `refused`. |
| `epitaxy.probe.tls_libraries` | gauge | `node`, `library`, `state` | Binaries with a TLS library that pods run. `library` is `openssl`, `boringssl`, `rustls`, or `go`. `state` is `attached`, `not_instrumentable`, `kernel_too_old`, or `failed`. |
| `epitaxy.probe.discovered_certificates` | gauge | `node`, `origin` | Certificate chains that deep discovery knows. `origin` is `mount` or `uprobe`. |

The `reason` values of `epitaxy.probe.dropped` are:

- connection state: `tcp_evicted`, `tcp_expired`, `quic_evicted`
- queues and buffers: `telemetry_buffer`, `telemetry_queue`, `outcome_buffer`, `outcome_queue`, `held_observations`
- aggregation limits: `late_flows`, `flow_keys`, `flow_peers`, `flow_chains`
- attribution: `owner_unknown`
- deep discovery: `uprobe_ring`, `uprobe_invalid`, `uprobe_too_long`, `uprobe_rate`, `uprobe_records`, `uprobe_chains`, `uprobe_processes`

## epitaxy-cbom-engine

| Name | Type | Labels | Meaning |
|---|---|---|---|
| `epitaxy.security.downgrade_anomalies` | counter | `namespace`, `caller`, `callee`, `layer`, `action` | Downgrades on an authenticated edge, from Envoy access logs. `layer` is `proxy`. `action` is the downgrade protection mode of the policy. |
| `epitaxy.cbom.ingest_rejected` | counter | `source`, `reason` | Telemetry that the engine rejected. See the list below. |
| `epitaxy.cbom.offered_groups` | counter | `namespace`, `workload`, `group_class` | Groups that callers without a verified identity offered. |
| `epitaxy.cbom.publications` | counter | `result` | CBOM publications. `result` is `referrers_api`, `referrers_tag`, `attested_again`, `registry_error`, or `credential_error`. |
| `epitaxy.cbom.summary_writes` | counter | `result` | Writes of `WorkloadCryptoSummary` status. `result` is `ok` or `error`. |
| `epitaxy.cbom.quantum_vulnerable_assets` | gauge | `namespace`, `asset_type`, `crypto_role` | Assets at quantum level 0. `asset_type` is `algorithm`, `certificate`, or `token`. `crypto_role` is `kex` or `auth`. Tokens of external issuers have an empty `namespace`. |
| `epitaxy.cbom.sunset_violations` | gauge | `namespace`, `rule`, `action` | Workloads that match a confirmed `CryptoSunsetRule`. |
| `epitaxy.cbom.attestations` | gauge | `signing_key` | Published CBOM documents. `signing_key` is `current` or `other`. |

`source` of `epitaxy.cbom.ingest_rejected` is `probe`, `otlp`, or `cohortfeed`.
The `reason` values are:

- sender: `other_node`, `sender`, `host_of_another_node`, `workload_not_on_node`, `policy_not_on_node`
- content: `oversized_batch`, `oversized_export`, `invalid_window`, `invalid_flow`, `failures_exceed_handshakes`, `invalid_certificate`, `invalid_record`, `invalid_request`, `late`
- limits: `rate_limit`, `edge_limit`, `workload_limit`, `workload_edge_limit`, `posture_limit`, `outbound_posture_limit`, `slice_limit`

The engine also sends an OTLP log record with the event name `epitaxy.security.quantum_downgrade`
for each downgrade. The probe sends the same event.

## epitaxy-credential-agent

| Name | Type | Labels | Meaning |
|---|---|---|---|
| `epitaxy.rollout.circuit_breaker_trips` | counter | `namespace`, `policy`, `stage`, `tier`, `trigger_reason` | Trips of the local circuit breaker. `tier` is `local`. `trigger_reason` is `LocalFuse`. |

## epitaxy-operator

The operator also serves the standard controller-runtime metrics. Each series has the
`otel_scope_name`, `otel_scope_version`, and `otel_scope_schema_url` labels.

| Name | Type | Labels | Meaning |
|---|---|---|---|
| `epitaxy.rollout.circuit_breaker_trips` | counter | `namespace`, `policy`, `stage`, `tier`, `trigger_reason` | Trips of the circuit breaker. `tier` is `cluster` or `local`. `trigger_reason` is `ClusterBound`, `EwmaBound`, `AbsoluteCeiling`, or `LocalFuse`. |
| `epitaxy.admission.emergency_bypass` | counter | `namespace`, `resource` | Requests that used the `epitaxy.isochore.github.io/emergency-bypass` annotation. |
| `epitaxy.rollout.rollback_held` | gauge | `namespace`, `policy` | 1 while the condition `RollbackHeld` is `True`: the breaker sees failures in a finished migration and does not roll back. |
| `epitaxy.admission.uninjected_pods` | gauge | `namespace`, `policy` | Pods of the target workload without injection. The operator does not record it for `Downstream` policies. |

## epitaxy-apiserver

The API server also serves the standard Kubernetes API server metrics.

| Name | Type | Labels | Meaning |
|---|---|---|---|
| `epitaxy_apiserver_cbom_verification_failures_total` | counter | `reason` | CBOM artifacts that the server did not serve. `reason` is `BindingMismatch`, `DigestMismatch`, `InvalidAttestation`, `InvalidDocument`, `InvalidManifest`, `InvalidReference`, `NoAttestation`, `NotFound`, `SignatureNotVerified`, or `TooLarge`. |
| `epitaxy_apiserver_registry_errors_total` | counter | | CBOM fetches that failed because of the registry. |
| `epitaxy_apiserver_key_reload_failures_total` | counter | | Failed reloads of the CBOM verification key file. The server keeps the previous keys. |
| `epitaxy_apiserver_cbom_cache_lookups_total` | counter | `result` | CBOM cache lookups. `result` is `hit` or `miss`. |
| `epitaxy_apiserver_cbom_cache_bytes` | gauge | | Bytes of verified CBOM documents in the cache. |
