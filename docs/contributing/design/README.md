# Design of Valence

These pages are for a person who changes the code. They record the reasons and the invariants that the code does not show.
Read [Architecture](../../concepts/architecture.md) first: it lists the components, the connections and the effect of a component that stops.

| Page | Read it before you change |
| :--- | :--- |
| [Sensor](sensor.md) | `bpf`, `crates/wire`, `crates/probe` |
| [Engine and API server](engine.md) | `crates/cbom`, `internal/apiserver` |
| [Rollout](rollout.md) | `internal/{rollout,breaker,stek,agentsync,admission,podcert,xds}`, `crates/credential-agent` |
| [Performance](performance.md) | A path that runs for each packet or each handshake |

Types, limits and field names are in the code and in the [reference pages](../../README.md#reference). When a page and a test disagree, the test is correct.

## Repository layout

| Path | Content |
| :--- | :--- |
| `api/` | The Go types of the two API groups, and `api/registry` with the algorithm table |
| `bpf/` | The eBPF programs. `abi.h` is shared with user space, and `tls.h` holds the parser. |
| `charts/valence/` | The Helm chart. `files/` is generated. |
| `cmd/` | The `main` packages of the two Go binaries |
| `config/` | Generated CRDs and RBAC, and the samples |
| `crates/wire` | Parsers for TLS, QUIC, SSH and X.509, without I/O |
| `crates/registry`, `crates/proto` | The algorithm table and the gRPC code for Rust |
| `crates/probe`, `crates/cbom`, `crates/credential-agent` | The three Rust binaries |
| `internal/` | The Go packages of the operator and the API server |
| `proto/` | The gRPC contract |
| `test/` | Tests that need more than one component, a kernel or a cluster |
| `hack/` | Scripts, the development VM and the pinned Go tools |

The Rust binaries parse untrusted input or hold the private keys of workloads. The Go binaries use controller-runtime and the Kubernetes API server library.

## Decisions

### Sensor

| Decision | Alternative | Reason |
| :--- | :--- | :--- |
| `cgroup_skb` and `sock_ops` programs on the root cgroup | TC programs | The cgroup hooks have the socket and the cgroup, so they need no table of connections and no work for each network interface. |
| The hooks only read, except in the guard | `sockmap` | `sockmap` puts a program into the data path of each socket. A defect there can corrupt or stop traffic. |
| The ClientHello, the certificates and QUIC are parsed in user space | A complete parser in the kernel | The verifier limits each loop. User space has no limit on groups or extensions, and a defect there does not reach the kernel. |
| The ServerHello is parsed in the kernel | All parsing in user space | The guard must decide before the packet leaves the hook. |
| `crates/wire` is a separate crate without I/O | Parsers in the probe | It builds on each host, and cargo-fuzz runs it without a kernel. |
| Deep discovery is a second DaemonSet | Uprobes in the probe | Uprobes and file access need more privileges. The default installation does not have them. |
| No plaintext of a connection is read | Uprobes on read and write functions | The inventory needs only certificates and handshake parameters. |

### Engine and API server

| Decision | Alternative | Reason |
| :--- | :--- | :--- |
| Summaries in etcd, documents in an OCI registry | Documents in etcd | A document has up to 4 MiB, above the etcd request limit. Each document in etcd also costs watch cache in each API server. |
| `LiveCBOM` comes from an aggregated API server | A CRD | The replica verifies the signature at the read. A CRD would show what the engine wrote, without a check. |
| `LiveCBOM` has no `watch` | A watch on a replica | A watch needs one history of resource versions. The replicas are stateless and share none. |
| One leader receives and publishes, and restores its model from the published documents | A model that all replicas share | No replication protocol and no second store. The cost is a gap in the cohort slices at a change of the leader. |
| A follower is Ready | Ready only on the leader | With an unready follower, `helm --wait`, a rolling update and the disruption budget would not end. |

### Rollout

| Decision | Alternative | Reason |
| :--- | :--- | :--- |
| All state of a rollout is in the policy status | State in memory or in a ConfigMap | A new leader continues with the same step and generation. |
| The cohort of a client is a hash of its address | A random choice for each connection | A client keeps its cohort. The probe computes the same hash as Envoy, so it needs no signal from Envoy. |
| An `EnvoyPatchPolicy` with JSON Patch `test` operations | An Envoy extension server | The operator stays out of the xDS path. If Envoy Gateway generates another shape, the policy reports `Programmed=False` and the rollout stops. Envoy Gateway applies each operation alone, so the operations that succeed stay. |
| `ProxyReject` offers only post-quantum curves | An RBAC filter on the negotiated group | Envoy RBAC has no input for the negotiated group. |
| `SocketReset` drops packets and shortens the user timeout | A program that closes the socket | A `cgroup_skb` program cannot send a reset. |
| The agent has no permission to sign or to read Secrets | Issuance by the agent | A compromised node gets certificates only for the pods that run on it. |
| A second ClusterRole for the writes in workload namespaces | One ClusterRole that the chart splits by verb | The marker names the role, so the source shows where a permission applies. The snapshot with `operator.namespaces` fails when a new write stays cluster-wide. |
| The chart renders the webhooks, and cert-manager writes the CA bundles | The operator renders its webhooks | A write permission on a webhook configuration gives every pod of the cluster, and admission control cannot limit it. A test compares the exclusions in the chart with the list in the code. |
| The fence is a lock around the action | An atomic generation counter | The action writes files and secrets. An atomic word cannot order two actions. |

### Installation

| Decision | Alternative | Reason |
| :--- | :--- | :--- |
| CRDs are templates with the policy `keep` | The `crds/` directory, or a second chart | Helm never updates `crds/`, and a user can forget a second chart. `keep` protects the objects at an uninstall. |
| The namespace is always `valence-system` | A free choice | Token audiences, certificate names and the protected list contain it. The chart refuses another namespace. |
| `registry.json` is the only algorithm table | A table for each language | The probe, the engine and the sunset webhook must give one answer for one codepoint. |
| A hook Job creates the signing key | A key in the values, or a Helm `lookup` | The key never enters the release Secret. |
