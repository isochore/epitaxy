# Performance design

This page has the performance targets, the measured values and the method for each measurement.

## Targets

The reference environment is a node with Linux 6.6, a network interface of 25 to 100 Gb/s and an MTU of 1,500 bytes.

| Path | Runs for | Target |
| :--- | :--- | :--- |
| `cgroup_skb` program, socket without storage after 16,384 bytes | Each packet of a bulk transfer | 100 ns at p99 |
| `cgroup_skb` program, handshake packet | Each packet of a handshake | 2 µs at p99 |
| `sock_ops` callback | Each state change and retransmission | 200 ns at p99 |
| Capture to user space | Each TLS connection | At most 24 KiB, about 3 KB for a usual handshake |
| Parse of a ClientHello and a ServerHello | Each connection | 20 µs at p99 |
| Decryption of a QUIC Initial packet | Each captured datagram | 20 µs at p99 |
| Probe memory with 10,000 handshakes in progress | Each node | 256 MiB RSS |
| Engine memory at the default limits of the model | The leader | 512 MiB RSS |
| Fallback of the local fuse, from the trip to the SDS push or the rename | Each trip | 250 ms |
| Rollback of the cluster breaker, from the end of the slice to the directive | Each trip | 2 s |

The first row has priority, because it applies to all TCP traffic of the node. A change that adds work before the preamble check needs a measurement.
The time that Envoy Gateway needs to program a rollback is not part of the last row.

## Measured values

`test/bench/results.json` has the complete results. They come from one Apple silicon host: a Linux 7.0 arm64 virtual machine with 8 CPUs, and a Linux 6.6 KVM guest with 2 CPUs in it for the kernel programs. No measurement on a physical server exists.

| Path | Measured | Target met |
| :--- | :--- | :--- |
| Bulk packet, p99 | Ingress 160 ns, egress 80 ns. The clock has steps of 41 ns. | Egress only |
| Handshake packet, p99 | Ingress 3.0 µs, egress 3.2 µs. The p50 is below 0.3 µs. | No |
| `sock_ops` callback, p99 | 496 ns. The p50 is 40 ns. | No |
| Capture to user space | 4.2 KiB | Yes |
| Parse of a ClientHello and a ServerHello, p99 | 16.7 µs | Yes |
| Decryption of a QUIC Initial packet, p99 | 6.8 µs | Yes |
| Probe memory with 10,000 handshakes in progress | 141 MiB | Yes |
| Fallback of the local fuse, maximum of 5 trips | 48 ms to the first handshake with the classical certificate | Yes |
| Rollback of the cluster breaker, p99 of 50 trips | 199 ms | Yes |

The two missed targets of the handshake path come from the runs that write a record to a ring buffer, because that memory is not in the cache.
Smaller ring buffers are faster, but they lose records in a smaller burst.

The effect of the probe on a Go server and client is small, and the noise of the shared host is large. The interval has a confidence of 96 percent.

| Value | Median change | Interval |
| :--- | :--- | :--- |
| Handshake latency, p50 | +0.8% | -1.1% to +5.2% |
| Handshake latency, p99 | +9.2% | +2.6% to +36.3% |
| Handshakes per second | -2.7% | -22.7% to +3.6% |
| Throughput | -2.0% | -13.8% to +9.0% |

## Method

`make bench` measures each target of the packet path, the parsers, the memory and the two fallbacks.
It writes `test/bench/results.json` with the environment. The section [Performance](../../../test/README.md#performance) of the test inventory lists its parts.

| Value | Command | Note |
| :--- | :--- | :--- |
| Percentiles of the kernel programs | `make bench BENCH=datapath` | Times each run in a KVM guest. The clock step can be 41 ns, which is coarse for the first row. |
| Parsers in user space | `make bench BENCH=parse` | Recorded handshakes, in a release build |
| Latency and throughput with and without the probe | `make bench BENCH=application` | Alternates the rounds and gives a confidence interval |
| Cost of the packet programs on bulk traffic | `hack/bench-skb.sh [seconds]` | iperf3 between two network namespaces, with the program statistics of the kernel. It gives the mean and not p99. |
| Verified instructions | `verifier_cost` in `test/bpf/net.rs` | A limit in the test. The number depends on the kernel and on the capabilities. |
| CPU and memory of the probe | `crates/probe/test/bench.sh [rate] [seconds] [held]` | In the kind cluster of `make test-probe-kind` with `VALENCE_KEEP_KIND=1` |
| CPU cost of the uprobes for a server | `crates/probe/test/deep.sh overhead` | Alternates rounds with and without uprobes, because the noise of the host is larger than the cost |
| Engine memory | `make test-cbom-memory` | Fills the model to its limits. A release build is necessary. |
| Time of the local fallback | The field `fallback_us` in the agent log | One line for each trip |

Use an idle host for each measurement. A virtual machine that traps reads of the counter register adds about 2 µs to each program run. The result of `bench-skb.sh` has no use there.

In a virtual machine, the physical host must be idle too. The load average of the guest does not show the other jobs of the host.

## Fixed wire sizes

These values come from the encodings. No implementation can change them.

| Change | Additional or total size |
| :--- | :--- |
| `X25519MLKEM768` in place of X25519 | Client share + 1,184 bytes, server share + 1,088 bytes |
| `SecP256r1MLKEM768` in place of P-256 | The same |
| ML-DSA-65 leaf and intermediate, with CertificateVerify | At least 13,831 bytes |
| The same without the intermediate | At least 8,570 bytes |

Two limits follow from these sizes:

- A ClientHello with a hybrid share usually does not fit in one segment of 1,460 bytes. The check `PathMss` measures the segment size and the retransmissions of real callers for this reason.
- A QUIC server can send at most three times the bytes that it received before it validates the client address. The check `QuicAmplification` compares the chain, the CertificateVerify and 1,500 bytes with 3,600 bytes. The first client datagram has at least 1,200 bytes. An ML-DSA chain exceeds this value also without the intermediate, so such a listener needs a Retry.
