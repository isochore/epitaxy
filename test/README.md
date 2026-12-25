# Test inventory

This page maps each behaviour of the interoperability matrix, of the fault suite and of the installed product
to the test that covers it.
Do not write a second test for a behaviour in these tables. Extend the test that is named here.

`docs/contributing/development.md` describes the commands and what each of them needs.

## Interoperability

`make interop` measures each cell with a real handshake and checks what the two peers and `epitaxy-probe` report.
`test/interop-matrix/support.json` holds the expected result of each cell.

| Behaviour | Test | Command |
| :--- | :--- | :--- |
| Default groups of each server and client pair | `pair ECDSA/...` | `make interop CELL=pair` |
| Hybrid groups `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024` | `<group>/server ...`, `<group>/client ...` | `make interop CELL=SecP384r1MLKEM1024` |
| Pure ML-KEM groups `MLKEM768`, `MLKEM1024` | `MLKEM.../...` | `make interop CELL=MLKEM1024` |
| ECDSA, ML-DSA-44, ML-DSA-65 and ML-DSA-87 certificates | `pair ...`, `ML-DSA-.../...` | `make interop CELL=ML-DSA-87` |
| ML-DSA certificate from an ECDSA CA | `ML-DSA-65 from an ECDSA CA/...` | `make interop CELL="ECDSA CA"` |
| Server with an ECDSA and an ML-DSA certificate | `ML-DSA-65 before ECDSA/...` | `make interop CELL=before` |
| IPv4 | Each cell without `IPv6` in its name | `make interop` |
| IPv6 | `IPv6/...` | `make interop CELL=IPv6` |
| HTTP/3 | `HTTP/3/...` | `make interop CELL=HTTP/3` |
| HelloRetryRequest and resumption of each TLS library | `HelloRetryRequest/...`, `Resumption .../...` | `make interop CELL=Resumption` |
| Peers without post-quantum support: OpenSSL 1.1.1 and JDK 11 | `.../server openssl111/...`, `.../client jdk11/...` | `make interop CELL=openssl111` |
| SSH key exchange methods | `<method>/server openssh/...` | `make interop CELL=openssh` |
| Composite ML-DSA handshake | `TestCompositeHandshake`, `TestCompositeWithoutSupport` | `make test-reference-peers` |
| Composite KeyUsage: each of the five forbidden bits, and a missing required bit | `composite_key_usage` in `crates/wire/tests/key_usage.rs`, `TestSignatureKeyUsageRules` | `make test` |
| Trust anchor ID elision | `TestTrustAnchorIDElision` | `make test-reference-peers` |
| The probe and the operator hash an address to the same cohort | `cohort_hash_matches_the_go_vectors`, `TestVectors` | `make test` |
| Envoy puts IPv4, IPv6 and IPv4-mapped addresses, and QUIC clients, in that cohort | `TestKindSmoke` | `make kind-smoke` |
| HBONE of a real ztunnel: the summary names the workload and the tunnel | `ambient` in `test/e2e`; the attribution rules, `attribution_host_ztunnel_and_peers` | `make e2e E2E_RUN=ambient`, `make test` |

## Faults

`make faults` runs `test/netem-faults/`. The other rows are in the suite of the component.

| Behaviour | Test | Command |
| :--- | :--- | :--- |
| ClientHello in 2 and 3 segments | `segments/client_hello` | `make test-bpf` |
| Reordering, duplicates and holes, with crafted segments | `cursor/retransmit_and_overlap`, `cursor/hole_desyncs`, `cursor/split_every_position` | `make test-bpf` |
| Reordering, duplicates and loss of both directions between real peers | `segments/netem`; with the whole probe and an ML-DSA chain, `netem/tls` | `make test-bpf`, `make faults FAULT=net:netem/tls` |
| Overlay path with a smaller MTU that returns ICMP errors | `pmtu/icmp` | `make faults FAULT=net:pmtu/icmp` |
| Path that drops large packets without an ICMP error: a hybrid ClientHello | `pmtu/black_hole_client_hello` | `make faults FAULT=net:pmtu` |
| The same path: an ML-DSA server flight | `pmtu/black_hole_server_flight` | `make faults FAULT=net:pmtu` |
| Client that rejects an ML-DSA-65 flight, also with a 4 KB receive buffer | `tls13/client_alert_large_flight` | `make test-bpf` |
| Server that rejects the client certificate after the client Finished | `tls13/server_rejects_client_cert`, `aborts` | `make test-bpf`, `make test-probe` |
| Server alert before the client flight | `outcome/tls13` | `make test-bpf` |
| HelloRetryRequest with and without ChangeCipherSpec | `tls13/hello_retry`, `sh/hello_retry` | `make test-bpf` |
| NewSessionTicket on and off, and a server that closes after one response | `tls13/openssl` | `make test-bpf` |
| Protocol that starts without TLS, with the server first | `tls13/starttls_preamble` | `make test-bpf` |
| TLS 1.2 full and abbreviated handshakes | `tls12`, `outcome/tls12` | `make test-bpf` |
| QUIC v1 and v2, and Retry | `quic` | `make test-probe` |
| QUIC compatible version negotiation | `compatible_version_negotiation` | `make test` |
| QUIC with GSO and GRO on and off | `quic/sampling`; quic-go (on) and OpenSSL, nginx and HAProxy (off) in the `HTTP/3` cells | `make test-bpf`, `make interop CELL=HTTP/3` |
| QUIC coalesced packets | `coalesced_packets` | `make test` |
| CRYPTO data in several datagrams, in each order | `quic_datagram_order_does_not_change_the_result` | `make test` |
| QUIC with loss, reordering and duplicates between real peers | `netem/quic` | `make faults FAULT=net:netem/quic` |
| The share of proxies that reject an old ticket rises linearly | `share_of_rejecting_proxies_follows_the_drain`, `TestDropsIsLinearAcrossTheFleet` | `make test` |
| Resumption on six Envoy proxies falls step by step over the drain | `resumption_falls_step_by_step_over_the_fleet` | `make faults FAULT=drain` |
| The quota caps an alert flood and a masking flood | `alert_flood`, `masking_flood`, `prefix_overflow`, `crates/probe/src/quota.rs` | `make test-probe`, `make test` |
| Number of /24 and /48 prefixes that force a rollback or mask a regression, with the quota and the breaker together | `TestAttackerBudget` | `make faults FAULT=attacks:TestAttackerBudget` |
| Scanner noise at the 98 percent step | `TestEvaluate`; with the quota, `TestScannerNoise` | `make test`, `make faults FAULT=attacks:TestScannerNoise` |
| Rollbacks of a healthy canary | `TestFalseTrips` | `make faults FAULT=attacks:TestFalseTrips` |
| Expiry of the moving average in an enforced stage | `TestEvaluate` in `internal/breaker` | `make test` |
| A trip in each stage | `TestBreakerTripsInEveryStage` | `make test` |
| Stale directive after a trip, and equal generation with a different digest | `trip_binds_to_its_evidence_and_needs_an_acknowledgement_that_covers_it`, `equal_generation_is_idempotent_only_with_equal_digest`, `TestDirectivesAndFences` | `make test` |
| Agent restart with a persisted trip | `restart_restores_a_persisted_trip`; with tmpfs volumes, `sds_fence_fuse_and_restart` | `make test`, `make test-agent-root` |
| A classical client against a strict server: reset within 3 s, no application byte | `guard/strict_server`; with a policy, `kernel_guard` | `make test-bpf`, `make test-probe` |
| Expired sunset rules against each protected namespace | `TestLockout` | `make test` |
| No operator, with each `failurePolicy` | `TestLockout` | `make test` |

## Installed product

`make e2e` runs `test/e2e` in a kind cluster: the Helm chart with the real images, and traffic from pods.

| Behaviour | Scenario | Command |
| :--- | :--- | :--- |
| Workloads without a policy appear in the summaries and in the verified `LiveCBOM` documents, for TLS, QUIC and SSH | `inventory` | `make e2e E2E_RUN=inventory` |
| cosign accepts a published CBOM | `inventory` | `make e2e E2E_RUN=inventory` |
| Two listeners on one port go through each stage with their real clients, and Envoy rejects a classical client at enforcement | `downstream` | `make e2e E2E_RUN=downstream` |
| Listeners keep their certificate during the migration, and then take it from the agent | `kept-listeners` | `make e2e E2E_RUN=kept-listeners` |
| Native pods keep their certificate during the migration | `kept-pods` | `make e2e E2E_RUN=kept-pods` |
| The backend of a gateway moves to hybrid groups by route weight | `upstream` | `make e2e E2E_RUN=upstream` |
| Native pods go from classical TLS to hybrid groups and ML-DSA certificates | `replica` | `make e2e E2E_RUN=replica` |
| Pods with keys from the kubelet; the kernel guard stops a classical client | `pod-certificates` | `make e2e E2E_RUN=pod-certificates` |
| Clients reject the canary: the local fuse trips, then the breaker, and the policy waits for the acknowledgement | `failing-canary` | `make e2e E2E_RUN=failing-canary` |
| A sunset rule past its date denies a new use, and the break-glass group passes | `sunset` | `make e2e E2E_RUN=sunset` |
| The namespaces that keep the cluster running work with a stopped operator and with expired rules | `lockout` | `make e2e E2E_RUN=lockout` |
| A new proxy waits for its certificate while the operator is away | `operator-outage` | `make e2e E2E_RUN=operator-outage` |
| The leaders and the node pods stop during a canary | `failover` | `make e2e E2E_RUN=failover` |
| With `operator.namespaces`, a rollout ends in a listed namespace, and the operator changes nothing in another one | `namespaces` | `make e2e E2E_RUN=namespaces` |
| `helm upgrade` during a canary | `upgrade` | `make e2e E2E_RUN=upgrade` |
| `helm uninstall` leaves nothing that answers for a deleted Service and no eBPF program on a node, and a new install adopts the CRDs | `uninstall` | `make e2e E2E_RUN=uninstall` |
| Istio Ambient carries the traffic of a workload | `ambient` | `make e2e E2E_RUN=ambient` |
| `inventoryOnly=true` on the oldest Kubernetes, without cert-manager and without a registry: the summary names the classical caller, a policy is refused, and the renewal of the certificate and a new leader keep the caller | `TestInventoryOnly` | `make test-inventory-kind` |
| A node without a probe is in the summary, and restarts the time without a classical caller | `TestInventoryOnly` | `make test-inventory-kind` |
| The change from `inventoryOnly=true` to the full installation | `TestInventoryOnly` | `make test-inventory-kind` |

## Performance

`make bench` measures each performance target and writes `test/bench/results.json`.

| Target | Part | Command |
| :--- | :--- | :--- |
| Cost of a data packet, a handshake packet and a socket event in the kernel; bytes to user space per connection | `datapath` | `make bench BENCH=datapath` |
| Parsing of a ClientHello with its ServerHello, and decryption of a QUIC Initial packet | `parse` | `make bench BENCH=parse` |
| Handshake rate, latency and server CPU time of real TLS, with and without the probe | `application` | `make bench BENCH=application` |
| Resident memory of the probe with 10,000 open handshakes | `memory` | `make bench BENCH=memory` |
| Time from a trip of the local fuse to the fallback certificate | `fuse` | `make bench BENCH=fuse` |
| Time from a failing slice to the rollback directive | `rollback` | `make bench BENCH=rollback` |
| Server CPU time with and without the uprobes of deep discovery | `uprobes` | `make bench BENCH=uprobes` |
