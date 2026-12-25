# Sensor design

This page explains why the eBPF programs and the probe have their form. [Sensor](../../concepts/sensor.md) describes what the sensor reports.
The constants are in `bpf/tls.h`, `bpf/sensor.bpf.c` and `bpf/abi.h`. This page repeats a value only where the reason depends on it.

## Programs and attach points

| Program | Hook | Job |
| :--- | :--- | :--- |
| `epitaxy_sockops` | `sock_ops` | The state changes and retransmissions of a socket |
| `epitaxy_ingress`, `epitaxy_egress` | `cgroup_skb` | The packets of a socket, and the guard |
| Programs in `bpf/uprobe.bpf.c` | `uprobe_multi` | Certificates in TLS libraries, only in deep discovery |

The three sensor programs attach to the root cgroup with BPF links in multi-attach mode, so programs of a CNI continue to run.
The loader pins the links and the maps below `/sys/fs/bpf/epitaxy`. Three rules follow.

- The hooks continue after the probe exits. An upgrade replaces the program behind a pinned link, so no packet passes without a hook. After an uninstall, `epitaxy-probe --detach` runs on each node and removes the pins. The kernel then detaches the programs.
- The map directory has the ABI version in its name. A layout change needs a new version. The loader removes the maps of other versions.
- The loader clears old entries of `cgroup_skip`. Otherwise the entries of earlier probe pods fill the pinned map.

`sock_ops` callbacks are flags of the socket, and another program can use them too. The program adds its flags to the existing ones.

## Connection storage

Each socket with a handshake has one `struct epitaxy_conn` in `SK_STORAGE`. The kernel frees it with the socket, so an entry cannot leak and no table can fill.

Creation is the expensive step, and most packets belong to bulk transfers. The path is therefore ordered by cost:

1. Look up the storage without creation.
2. Without storage, read the byte counters of `bpf_tcp_sock`. Above 16,384 bytes in one direction, the socket cannot start a handshake, and the program returns before it loads packet data.
3. Match the first payload bytes. TLS needs 6 bytes: a handshake record of a valid length that starts with a ClientHello. SSH needs `SSH-2.0-`.
4. Create the storage.

Consequences and rules:

- STARTTLS works, because the match does not need the first byte of the connection. A handshake after more than 16,384 bytes is not seen.
- A ClientHello can arrive on the listener socket, before the kernel makes the socket of the connection. This occurs with `TCP_DEFER_ACCEPT`, with TCP Fast Open, and when the last segment of the TCP handshake is lost. The program then keeps the state in an LRU map with the addresses and ports as the key. The first packet of the new socket moves it to the storage. Many connections at the same time can push an entry out of the map. A ServerHello of a socket without state shows this. The program counts it as missed, and the evidence about the callers of the node starts again.
- A strict server socket is different: it has storage from the start. [Guard](#guard) tells you why.
- Some paths drop large packets and send no ICMP error. Of a ClientHello in two segments, the server then sees only the second one. When the first data on a server socket has a sequence number after a gap, the program reports one lost segment. This report is evidence for the check `PathMss` and not a connection. The retransmission of the first segment starts the usual tracking.
- The payload length comes from `skb->len`. The IP header has the length 0 in a BIG TCP packet.
- Both SSH directions can create the storage at the same time on two CPUs. The creator writes the fields, then a full barrier, and `state` last. A reader checks `state` first.
- The program deletes the storage after it emits the summary. A blocked connection keeps it, because the guard needs it for each later packet.
- When a socket leaves the established state, the callback decides an outcome that no packet decided. A guarded socket waits until `BPF_TCP_CLOSE`, because its server can still send a ServerHello after a FIN. At `BPF_TCP_CLOSE` it always deletes the storage.

## Record cursor

The cursor follows TLS records across segments. `cgroup_skb` on ingress runs before TCP puts segments in order, so each segment needs a comparison with the expected sequence number.

| Segment | Action |
| :--- | :--- |
| Next in order | Continue |
| Repeated | Skip |
| Overlap | Continue at the first new byte |
| After a gap | Stop this direction and set the desynchronized flag |

The client direction starts at the first ClientHello byte. The first payload packet of the server must start with a handshake or an alert. If not, the direction stops with the desynchronized flag. For a guarded server, the search continues in later segments.

The cursor consumes malformed fields and then stops. Its stop position therefore depends only on the byte stream and not on the segments. The replay test checks this property at each byte position.

A HelloRetryRequest is a ServerHello with a fixed random value. The parser compares the 32 bytes, resets, and waits for the next ServerHello. Capture continues over a HelloRetryRequest and a ChangeCipherSpec.

A selected PSK without a server key share is `psk_ke`. It has no new key exchange, so it never counts as post-quantum.

## Capture

The programs copy the clear part of each direction to a ring buffer in chunks: the ClientHello, the TLS 1.2 certificates, or the SSH key exchange.
Each direction has a fixed maximum, and each packet has a maximum number of chunks. A longer flight sets a truncation flag, and the probe reports what it has.

Ring buffers have no common order. A summary can arrive before its last chunk, so the probe waits for one more poll, 100 ms, after a summary. The join key is the socket cookie.
A producer wakes the probe only above 2 MiB of pending data. The probe polls each 100 ms, so most nodes need no wakeup.
A wakeup is an interrupt on the CPU of the packet. In a virtual machine, it took about 40 µs.

## Outcome rules

[Outcomes](../../concepts/sensor.md#outcomes) defines the values. In TLS 1.3, all records after the ServerHello are encrypted and have the outer type 23. The programs infer the outcome from the direction, the order and the length.

An encrypted alert has 2 bytes of content, 1 byte of type and a tag of 16 bytes: 19 bytes. With `TLS_AES_128_CCM_8_SHA256` the tag has 8 bytes, and the record has 11 bytes. Padding can add bytes, so 19 to 35 bytes count as alert-sized.
A Finished record has at least 45 bytes, and an empty client Certificate has 25 bytes. Therefore no Finished record looks like an alert, and an empty client Certificate does. The Finished record after it decides.

- The first client record that is not alert-sized is the client flight.
- A server record with exactly the alert length marks a server alert, before and after the client flight. A server can stop inside its first flight, for example without a usable certificate. No handshake message is this short.
- A server record after the client flight, with a length that is not exactly the alert length, gives `OK`.
- Two hooks can decide at the same time. An atomic OR of the decided flag selects one owner, and only the owner writes the outcome.
- When the ring buffer is full, the owner keeps a pending flag. The next hook of the socket tries again.

At a close without a decision, `ep_close` uses this order. Before a ServerHello, a guarded connection first uses a client alert, and then a stop of a cursor.

1. The protocol is not TLS: unknown.
2. No ServerHello, or not TLS 1.3: closed.
3. The last alert-sized record came from the server: server alert.
4. No client flight, and the last encrypted client record is alert-sized: client alert.
5. No client record after the ServerHello: closed.
6. All other cases: unknown.

An encrypted alert has no readable description, so the code 255 stands for it. An alert in clear text before the ServerHello has its real code.

These cases are known and accepted:

| Case | Result |
| :--- | :--- |
| The server sends data before it reads the client certificate, and then rejects it | `OK` |
| The first answer of the server has exactly 2 bytes and the connection closes | Server alert |
| A session ticket after the client flight | `OK`, because the server accepted the Finished |
| A session ticket in the first server flight | It does not count |
| The client closes before the server answers its Finished, for example a port check of a distant server | Unknown, so the inventory does not list the key exchange |
| TLS 1.2 | `OK` needs a ChangeCipherSpec and a Finished in both directions |

## QUIC

One unconnected UDP socket serves all clients of a server, so socket storage cannot hold the state. It is in an LRU map with the cgroup, the peer address and the two ports as the key.
The cookie is not usable, because a server such as HAProxy moves a connection from its listener to a connected socket.

- Only an Initial packet creates a flow, so other UDP traffic cannot fill the map.
- A client can use its port again for a new connection. The program finds this in the destination connection ID of an Initial packet: it is not the first ID of the client and not an ID from the server. The program then replaces the flow and marks the datagram.
- The type bits of a long header differ between QUIC versions 1 and 2.
- One skb can hold several datagrams through GSO or GRO. The program splits it by `gso_size`.
- The program copies the first eight datagrams of each direction. Envoy sends separate ACK datagrams first, so its ServerHello can end in the fifth one. A short header marks the direction as complete.
- The first short header packet can follow a Handshake packet in the same datagram. A client that closes directly after the handshake sends its only one there, so the program also examines the packet after a Handshake packet.

User space joins the datagrams by the cgroup and the two addresses. The mark of the kernel ends the earlier connection on the same addresses, and a packet that arrives after the result starts no new one.
It derives the Initial keys from the connection ID of the client and decrypts. It finds the client direction by a trial decryption, because the probe can be on either side.
A Retry changes the connection ID. The probe accepts one only with a valid integrity tag.
With compatible version negotiation (RFC 9368), the version in the packet header selects the keys.

The outcome is `OK` when both directions sent a short header. A CONNECTION_CLOSE in an Initial packet is an alert. The server certificate is in Handshake packets with other keys, so the sensor never reports one for QUIC.

## Guard

The guard enforces a minimum group for a pod, in mode `SocketReset`. A `cgroup_skb` program can only pass or drop a packet, and it cannot end a socket. The guard therefore combines two hooks.

1. At the start of the connection, the program copies the minimum of the cgroup from the strict map. A change applies to later connections.
2. The ServerHello decides. The packet with the ServerHello passes, because it has only public values.
3. From then on, ingress drops each packet of the socket. The client Finished never arrives, so the application never sees the connection.
4. The server retransmits. The retransmission callback sets `TCP_USER_TIMEOUT` to 1 ms, and the kernel closes the socket with `ETIMEDOUT`.
5. The next packet of the client finds no socket and gets a reset.

### Input of the decision

The decision uses only bytes that the local server sends. The client direction is not usable, also not with reassembly: ingress runs before TCP, so it also sees segments that TCP then drops, for example with a wrong checksum.
Such a segment can look like an alert, a gap or a different protocol. Before the ServerHello, all events of the client direction therefore only stop the client cursor and the report of the offered groups.

The guard needs the position of the first server byte, so the storage must exist before the first payload.

1. `sock_ops` runs when a server socket is established and knows the next sequence number. It has no helper that reads the cgroup of the socket, so it cannot find the minimum there.
2. Ingress sees each SYN and the last packet of each TCP handshake on the listener. It can read the cgroup, and it writes the minimum to `strict_socks`, a `SK_STORAGE` map with `BPF_F_CLONE`, on the listener.
3. The kernel copies this entry to the new socket. `sock_ops` finds it and creates the storage.

Other listeners pay one lookup in the strict map for each packet, and other connections pay nothing for each packet.
A socket from before the minimum has no entry. It gets its storage from a ClientHello, with the present send position of the socket.

`guard` in `struct epitaxy_conn` has the state:

| State | Server bytes | A stop of the parser |
| :--- | :--- | :--- |
| `SEARCH` | No ServerHello yet. The fields can arrive one byte at a time. | Not TLS: the connection passes, and the search starts again at the next segment |
| `TLS` | The headers of a ServerHello and its legacy version were correct | Blocks the connection |
| `OFF` | The guard accepted the ServerHello, or the first bytes were an SSH banner | The usual rules apply |

- A HelloRetryRequest keeps the state `TLS`. A fatal alert from the server ends the guard.
- A Multipath TCP server can send one stream in parts over several TCP connections, and each has its own `sock`. Ingress therefore drops each SYN with the option `MP_JOIN` on a strict listener. With the default `ip mptcp` limits, a server does not open such a connection itself.
- The user timeout of a blocked Multipath TCP connection ends only the TCP connection below it. The socket of the application waits for its own timeout and receives no data.
- The search has no byte limit. A client can request as much text as it wants before STARTTLS.
- The search tests the start of a segment and not each byte. A test of each byte costs too much for plaintext servers. This is the reason for the limit of STARTTLS.
- A strict connection without a ClientHello and without a ServerHello gives no event at its end. Otherwise each health check would be a failed handshake.
- When the client direction was not readable and the guard accepted the ServerHello, the outcome is unknown.

### Self-test and strict map

The probe tests this path at start with a loopback connection. Without a passed test, the check `KernelGuard` fails. A policy with `SocketReset` then stays in `PreFlight`, unless it has `requirePreFlightChecks: false`.

Three rules protect other traffic:

- The probe writes the strict map only after both watches (pods and policies) are complete. An incomplete list could remove or add a minimum.
- Protected namespaces never get a minimum.
- A policy applies only to pods with the canary label and the annotation `epitaxy.isochore.github.io/injected`. A pod without the injected configuration would lose all connections.

The map is pinned. The guard continues while the probe is down, with the last known minimum.

## Verifier limits

The programs must load on Linux 5.15 to the newest release with `CAP_BPF` and `CAP_NET_ADMIN` only. Without `CAP_PERFMON`, the verifier has stricter rules for stack slots and for variable offsets.
The code has a form that looks unusual for these reasons:

| Form in the code | Reason |
| :--- | :--- |
| No `bpf_loop`, no kfunc, no open-coded iterator | Linux 5.15 does not have them |
| The object uses BPF v2 instructions | The compiler otherwise puts two 32-bit spills in one stack slot, which the verifier rejects without `CAP_PERFMON` |
| `atomic_fetch_or` is an encoded instruction | For BPF v2, clang has no 32-bit atomic operations |
| Each field of `ep_pkt` has 8 bytes and one store | Before Linux 6.9, a second store to a slot is rejected without `CAP_PERFMON` |
| `EP_CLAMP` and `EP_ADVANCE` are assembly | Linux 5.15 loses the bounds of a value after a 32-bit copy |
| The record parser is a global function in an unrolled loop | The verifier checks a global function once and not at each of the 64 calls |
| The storage is looked up a second time | On the path of other protocols, the first pointer is a constant 0. The verifier follows this path past the protocol test. |

A caller must not read stack memory after it passed the memory to a global function. `ep_btf_anchor` has no function at run time. It keeps the types in the BTF data for the generated Rust code.

`verifier_cost` in `test/bpf/net.rs` limits the number of verified instructions. When a change exceeds it, first look for a loop that the verifier cannot prune, and raise the limit only after a review.
A load on 5.15 and 6.1 is part of each change: `hack/test-kernels.sh` runs the unit suite there.

## Uprobes

Deep discovery reads certificates from TLS libraries. It is a separate process that loads no sensor program and reports no handshake, so nothing counts twice.

A uprobe belongs to an inode and not to a process. All containers that share an image layer share the probe. The program finds the pod by the cgroup of the caller.

| Library | Source of the certificate |
| :--- | :--- |
| OpenSSL, shared | Exported functions: the chain that the process serves, and the chain that a server sent to it |
| OpenSSL, static | Symbols: the chain that a server sent |
| Go | The function table, which a stripped binary keeps: both chains |
| rustls | Symbols: the chain that a server sent |
| BoringSSL | None, because its functions have no public names |

Return probes change the return address on the stack. Go moves stacks and then stops the process, and a shadow stack detects the change. Only one C function has a return probe, and Go functions have none.

### Stack rule

Each uprobe program must keep the tail call into the empty map `no_programs`. The call never finds a program. Its presence changes how the kernel allocates the stack.

Since Linux 6.13 on x86-64 and 6.17 on arm64, the kernel can give a program a private stack for each CPU. A uprobe program is preemptible, and a second one on the same CPU can then overwrite this stack. The result is wrong data or a kernel panic.
A program with a tail call gets no private stack. The test `uprobes/task_stack` checks the property.

### Thread state

A TLS library verifies a chain in several calls, so the programs keep the chain in progress for each thread. This state is in task storage, and the kernel frees it with the thread.
Do not use an LRU map here. It gives an evicted element to another thread at once, and a preempted program would then write into the chain of that thread. The test `uprobes/thread_state` checks the property.

Other limits: `uprobe_multi` needs Linux 6.6, because the older attachment needs `CAP_SYS_ADMIN`. The counter of the rate limit is not atomic, because arm64 has no fetching atomics before 5.18. It can permit a few events more than the limit.

The volume scan opens only files with the name of a certificate, below the mount and with `openat2`. It first opens each path without reading, checks the type, and skips FUSE and network file systems. A hostile container can otherwise block the scan or point it at a host file.

## User-space bounds

Each table of the probe has a limit, because a client controls the number of connections. `flow.rs`, `window.rs`, `quota.rs` and `uplink.rs` hold the values.

- A full table of connections evicts its oldest entry. A full window drops new flow keys. Counters show both.
- The last 512 flow keys of a window are only for flows without a known peer. Many peers therefore cannot hide the totals of a workload.
- Per-prefix limits apply before the statistics. A failure counts only together with its admitted handshake, so the failure rate cannot exceed the real one.
- An overflow bucket holds the prefixes above the table limit. They share one quota.
- The first window waits for both watches. Before that, a handshake has no known cohort.
- Refusals of classical clients by `ProxyReject` are not failures. They are the intended effect.

The engine acknowledges a stream only at its end. The probe closes each stream after 60 s for this reason. When a stream breaks, messages since the last acknowledgement can be lost, and no counter shows it.

The cohort hash must be the same as in Envoy: XXH64 of the address text with the seed of the policy, modulo 10,000. The canary holds the values at or above 10,000 minus the weight.
`test/interop-matrix/cohort-hash` has the known answers. The Rust and Go implementations both read the file.

## Test seams

`BPF_PROG_TEST_RUN` creates a new socket for each run. Storage does not survive between two runs, and `sock_ops` has no test run. Three seams make the code testable:

- The parsers take a `struct epitaxy_conn *` and do not look up the storage. `test/bpf/test.bpf.c` includes the production source and passes state from an array map.
- `tls.h` gets its helpers (`ep_load`, `ep_now`, `ep_cnt`, `ep_group_class`) from the file that includes it. `fuzz_tls.c` compiles the same parser for user space.
- A test run holds one page of data. The limits for chunks and for GSO packets need real sockets, so `net.rs` tests them.

`production_load` in `unit.rs` loads the real object with the real capabilities. A test with all capabilities does not find the errors in the table above.
[eBPF tests](../development.md#ebpf-tests) has the commands.
