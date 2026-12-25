# Sensor

This page tells you what the sensor `epitaxy-probe` can see, what it reports, and where it is blind.
Read it when a number in the inventory surprises you.

## How it observes

The sensor is a set of eBPF programs on the cgroup root of each node. They see each packet of each socket on the node, in and out.
They copy the plaintext handshake messages of a connection to user space and count the result.
The sensor does not terminate connections, does not hold keys, and does not add a hop. When it fails, the traffic continues.

| Protocol | What the sensor reads |
| :--- | :--- |
| TLS over TCP | ClientHello, ServerHello, HelloRetryRequest, alerts. With TLS 1.2 also the server certificate, which is plaintext there. |
| QUIC version 1 and 2 | The same messages, from the Initial packets. The keys of these packets come from public values (RFC 9001 section 5.2 and RFC 9369). |
| SSH | The version banner, the algorithm lists, the key exchange method and the host key algorithm. |

In TLS 1.3 and QUIC, the certificate is encrypted. The sensor then knows the key exchange and the version, and not the certificate.
[Certificate discovery](#certificate-discovery) tells you how Epitaxy closes this gap.

For each handshake, the sensor records the group that the server selected and the groups that the client offered.
The difference matters: a server that selects `X25519` for a client that offers only `X25519` needs no change, and the client does.

## Outcomes

A handshake has one outcome. The circuit breakers count outcomes, so their definition decides when a rollout stops.

| Outcome | Meaning | Counts as a failure |
| :--- | :--- | :--- |
| `ok` | Both sides sent protected data after the handshake. | No |
| `abort_client_alert` | The client stopped the handshake with an alert, for example because it does not accept the certificate. | Yes |
| `abort_server_alert` | The server stopped the handshake with an alert. | Yes |
| `abort_close` | One side closed or reset the connection during the handshake. | Yes |
| `blocked` | The kernel guard of Epitaxy dropped the connection. | No, it is not counted |
| `unknown` | The sensor cannot tell. The TCP connection timed out, it was older than the sensor, or the client closed it before the first answer of the server. The inventory does not list its key exchange. | No, it is not counted |

TLS 1.3 encrypts alerts after the ServerHello. The sensor recognizes such an alert by its size and its position, and reports the description 255.
A first response of two bytes in its own record has the same size as an alert, and the sensor then reports a server alert. HTTP servers do not send such a response.

For QUIC, the sensor reads at most 8 datagrams with Initial packets in each direction of a connection.
It reports `ok` when both sides send packets with a short header within 10 seconds, and `abort_close` when that does not occur.
QUIC encrypts the failure reason, so an alert description is available only when it is in an Initial packet.

## Group classes

| Class | Examples | KEM level |
| :--- | :--- | :--- |
| `Classical` | `X25519`, `secp256r1` | 0 |
| `ObsoleteDraft` | `X25519Kyber768Draft00` | 0 |
| `HybridMLKEM` | `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024` | 3 or 5 |
| `PureMLKEM` | `MLKEM768`, `MLKEM1024` | 1, 3 or 5 |

The Kyber drafts have level 0 because no standard describes them and current libraries removed them.
The full list with codepoints is in the [algorithms reference](../reference/algorithms.md).

## From a socket to a workload

The kernel gives each socket the identifier of its cgroup. The probe maps the cgroup to a container and its pod, and the pod to its controller.

- A socket outside a pod belongs to the kind `Host` with the name of the node. Examples are the kubelet and an SSH daemon.
- A socket whose owner the probe cannot find is counted in `epitaxy_probe_dropped_total{reason="owner_unknown"}` and not reported.
- Pods with host networking keep their own cgroup, so the probe finds them.
- The API object of a static pod, its mirror pod, names the cgroup in an annotation, and everyone can write this annotation. When several pods name the same cgroup, the probe uses the pod in a protected namespace, and then the pod whose containers the kubelet reports. If this does not give one pod, the owner is unknown.
- A pod names only its Job. Kubernetes puts the scheduled time in minutes at the end of the name of each Job of a CronJob. When this number fits the creation time of the pod, the CronJob is the workload.
- A peer pod appears with its identity. The probe knows the pods of its own node. For each other peer it sends the address to the engine, which knows all pods.
- A peer that is no pod appears as a prefix, `/24` for IPv4 and `/48` for IPv6. Pods with host networking and clients behind source address translation have the address of a node, so they appear as a prefix too.
- The engine uses an address only to find the pod. It does not store single client addresses.

### Tunnels and meshes

A tunnel changes the meaning of a handshake. Epitaxy reports these two:

- **Istio Ambient.** The node proxy ztunnel opens the HBONE connection on port 15008 for a pod. The probe assigns the connection to the pod, with the tunnel type `HBONE`. A TLS connection inside the tunnel is a separate connection of the pod. The probe counts it at the pod and ignores the ztunnel sockets that relay it. HBONE handshakes are not evidence for a rollout, because a policy does not configure ztunnel.
- **Cilium WireGuard.** The engine reads the encryption key annotation of the `CiliumNode` objects. An edge between two nodes gets the tunnel type `WireGuard` with KEM level 0, because the WireGuard handshake is classical.

In a sidecar mesh, the handshake is in the pod, and the inventory shows the algorithms of the sidecar.

## Certificate discovery

Epitaxy finds the certificates of a workload in three ways. Each finding in a CBOM names its source in the property `epitaxy:certificate:source`.

| Tier | Source | Finds | Privileges |
| :--- | :--- | :--- | :--- |
| Control plane | cert-manager `Certificate` and `CertificateRequest`, `PodCertificateRequest` | The certificates that these objects issued for pods | Read access to these objects |
| Wire | The handshakes | Server certificates of TLS 1.2, SSH host key algorithms | Those of the default probe |
| Deep discovery | Certificate files of pods, and calls into TLS libraries | Certificates from other sources, also with TLS 1.3 | All private keys of the node are in reach. Off by default |

Without deep discovery, a certificate that a person copied into a Secret and serves with TLS 1.3 stays unknown.
Read [Deep discovery](../guides/deep-discovery.md) before you turn it on.

## The kernel guard

A policy with `downgradeProtection.mode: SocketReset` lets the sensor act. An installation with `inventoryOnly: true` has no policies, so its sensor only observes.
For a protected pod, the programs read each ServerHello. They drop the packets from the client after that point when the selected group has no ML-KEM part, when a session resumes without a key exchange, or when the version is below TLS 1.3. The client waits, and then receives a reset.
The guard does not compare the level of the group with the policy. With `minKeyExchangeQuantumLevel: 0`, it checks only the version.
The time depends on the retransmission timeout of the server. In the test between two network namespaces, the reset arrives in less than 3 seconds.

The guard reads only what the server sends. In the tests, connections with split, reordered or invalid segments of the client stay blocked.
When a server starts a ServerHello and the programs cannot read it to its end, the guard drops the connection too.
The programs read at most four IPv6 extension headers. The guard drops a packet with more of them, also when it starts a connection.
A connection without TLS passes, for example an HTTP health check on a different port of the pod.

A client cannot add a second TCP connection to a Multipath TCP connection of a protected pod. The first connection continues alone.

The guard covers TCP servers only. From the stage `HybridEnforced`, it covers the pods with the injected groups in the canary cohort. In each stage, it covers the pods with the label or annotation `epitaxy.isochore.github.io/ratchet-strict: "true"`.
It never covers a pod in a protected namespace or a static pod. The label and the annotation have no effect on them.
At its start, each probe tests the guard on its own sockets. A node that fails this test blocks the policy in the stage `PreFlight`, unless the policy has `requirePreFlightChecks: false`.

The guard has these limits:

- It covers connections that start after the pod gets its minimum. For an older connection, it needs a ClientHello that starts a TCP segment.
- With STARTTLS, the ServerHello must start a TCP segment. A client that does not read the text before STARTTLS can make the server join the text and the ServerHello in one segment. The guard then sees only text. For a port with STARTTLS, also set the groups in the configuration of the server.
- A plaintext response with a recorded ServerHello at the start of a TCP segment looks like TLS, so the guard judges it.
- With Multipath TCP, the socket of the server ends after its own timeout and not after the times above. The guard does not cover a TCP connection that the server adds.
- When the kernel cannot allocate the storage for a connection, the guard does not cover that connection. The metric `epitaxy.probe.parser_events` counts it with the reason `storage_create_failed`.

## Bounds

An attacker can send handshakes to a public listener. Fixed limits keep the sensor and the breaker statistics stable.

- Each prefix contributes at most 50 handshakes and 5 failures per second to the statistics of a cohort on a node (`callerPrefixHandshakeCap`, `callerPrefixAlertCap`).
- The QUIC handshakes of a server count as one prefix, because their source address can be forged. After a Retry the address is real, and the handshake counts for its own prefix.
- A node tracks 4,096 prefixes for each second. Further prefixes share one bucket.
- A node sends at most 512 KiB of server certificate chains for each second, and at most 32 KiB for one workload. A chain above a limit goes with a later handshake, and `epitaxy.probe.dropped` counts it with the reason `flow_chains`.
- The ring buffers have a fixed size. A lost event increments `epitaxy_probe_ringbuf_dropped_events_total`.
- While the engine is away, the probe keeps a limited number of batches and drops the oldest ones.

The metric `epitaxy_tls_handshakes_total` counts each handshake that the probe assigns to a workload and whose outcome is known. It has no limit per prefix.
[Monitoring](../operations/monitoring.md#blind-spots) gives alerts for lost data.

## Limits

- A connection that started before the probe has no ClientHello, so the probe cannot classify it.
- A protocol that upgrades to TLS, for example SMTP or PostgreSQL, is visible under two conditions. The ClientHello starts a TCP segment, and less than 16 KiB of plaintext came before it in each direction.
- Encrypted ClientHello hides the inner offer. The group of the ServerHello stays visible.
- A resumed session with a pre-shared key and no key exchange has no group. It counts with `psk_resumed="true"`.
- TLS in user space without kernel sockets, for example DPDK, is not visible.
- A pod in the gVisor sandbox (`runsc`) has its own network stack, so the probe probably does not see its connections. This is not tested.
- The probe skips its own connections, so it has no summary. The document of `epitaxy-cbom-engine` names it as a caller.
- On the client side, a connection to a Service shows the address of the Service, which is no pod. The document of the server names the client, but the document of the client does not name the server. With a network plugin that replaces the address at the socket, for example Cilium without kube-proxy, both name each other. GKE Dataplane V2 replaces it only for pods in the host network.
