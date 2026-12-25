# Architecture

This page shows the five components of Epitaxy, how they connect, and what happens in your cluster when one of them stops.
Read it before you size an installation or write network policies.

## Components

| Component | Runs as | Task |
| :--- | :--- | :--- |
| `epitaxy-probe` | DaemonSet, Rust and eBPF | Observes handshakes in the kernel, maps them to pods, counts per canary cohort. Applies the kernel guard. |
| `epitaxy-credential-agent` | DaemonSet, Rust | Creates keys on the node, delivers certificates to pods through CSI volumes and to Envoy through SDS. Applies the local fuse and the generation fence. |
| `epitaxy-cbom-engine` | Deployment with a leader, Rust | Receives telemetry, keeps the inventory in memory, publishes signed CBOM documents, writes `WorkloadCryptoSummary` objects. |
| `epitaxy-operator` | Deployment with a leader, Go | Moves each `CryptoMigrationPolicy` through its stages, decides on trips, requests certificates, serves the webhooks. |
| `epitaxy-apiserver` | Deployment, Go | Serves `LiveCBOM` objects from the registry after it verified their signatures. Holds no state. |

All components run in the namespace `epitaxy-system`.
Each one serves Prometheus metrics on port 9090, and the health endpoints `/healthz` and `/readyz`.
When you set the Helm value `otlpEndpoint`, each component also exports its metrics with OTLP over gRPC.

## Data flow

```mermaid
flowchart LR
  subgraph node[Each node]
    pods[Application pods]
    envoy[Envoy pods]
    probe[Probe]
    agent[Credential agent]
  end
  subgraph system[epitaxy-system]
    engine[CBOM engine]
    operator[Operator]
    apiserver[API server]
  end
  kube[kube-apiserver]
  registry[(OCI registry)]
  cm[cert-manager]

  pods -. "handshakes seen by eBPF" .-> probe
  envoy -. "handshakes seen by eBPF" .-> probe
  probe -- "telemetry" --> engine
  probe -- "canary counters" --> agent
  envoy -- "access logs, OTLP" --> engine
  engine -- "cohort slices" --> operator
  operator -- "rollout state, certificates" --> agent
  agent -- "SDS" --> envoy
  agent -- "CSI volume" --> pods
  engine -- "signed CBOM" --> registry
  registry --> apiserver
  apiserver -- "LiveCBOM" --> kube
  engine -- "summaries" --> kube
  operator -- "webhooks, policies, routes" --- kube
  operator -- "CertificateRequest" --> cm
```

Three loops use this picture.

- **Inventory.** The probe sends observations to the engine. The engine writes a small summary to etcd and the full document to the registry. The API server reads the document back and verifies it, so a user of `kubectl get livecboms` never reads an unverified document.
- **Rollout.** The engine turns the counters of the probes into one slice for each policy every second, and streams the slices to the operator. The operator compares canary and baseline, changes the data plane, and sends the new state to the agents.
- **Credentials.** The agent creates a key on the node and sends only a certificate signing request. The operator creates the cert-manager `CertificateRequest` and returns the certificate.

## Connections

| From | To | Port | Content |
| :--- | :--- | :--- | :--- |
| Probe | Engine leader | 8443 | Observations and cohort counters |
| Operator leader | Engine leader | 8443 | Cohort slices, one each second |
| Agent | Operator leader | 8443 | Rollout state, signing requests, trip reports |
| Probe | Agent on the same node | Unix socket `/var/run/epitaxy/agent.sock` | Canary counters for the local fuse |
| Envoy | Engine leader | 4317 | Access logs of policy listeners, with a client certificate |
| Envoy | Agent on the same node | Unix socket in the CSI volume | Secret Discovery Service |
| kube-apiserver | API server | 6443 | `LiveCBOM` requests |
| kube-apiserver | Operator | 9443, 9444 | Webhooks, and a canary endpoint for certificate rotation |
| Engine, API server | OCI registry | HTTPS | CBOM documents and attestations |

The connections to the engine and to the operator on the ports 8443 and 4317 use TLS 1.3 with `X25519MLKEM768` only.
The connections from the kube-apiserver and to the registry use the TLS version and the group that both sides support.
A cert-manager CA issuer in `epitaxy-system` signs the certificates.
A probe, an agent or the operator authenticates with a bound service account token whose audience names the receiver. A token for the engine is thus useless at the operator.
The receiver checks the token with a TokenReview. For a probe or an agent, it also checks that the reported pods run on the node of the caller.

The chart installs NetworkPolicies for these connections. The ports that you must open for your registry, your collector and Prometheus are in the [installation guide](../getting-started/installation.md#network-policies).

## Objects

| Object | Written by | Stored in |
| :--- | :--- | :--- |
| `CryptoMigrationPolicy` | You; the operator writes the status | etcd |
| `CryptoSunsetRule` | You; the operator writes the status | etcd |
| `WorkloadCryptoSummary` | The engine | etcd |
| `LiveCBOM` | The engine publishes the document | OCI registry, served through the API server |

The full document goes to a registry because it can have a size of 4 MiB, which etcd does not accept.
`LiveCBOM` supports `get` and `list` and does not support `watch`. The [API reference](../reference/api.md) describes all fields.

## What happens when a component stops

A stopped component must not stop your applications. The table gives the effect for each one.

| Stopped | Your workloads | Epitaxy |
| :--- | :--- | :--- |
| Operator | New pods start without injection, because the pod webhook fails open. They count as baseline. Mounted certificates stay valid until they expire. A new pod with a `files` volume waits in `ContainerCreating`, because nobody signs its certificate. A new Envoy proxy that takes its certificate from the agent stays unready for the same reason. | Stages stand still. Weights stay as they are. The cluster breaker does not decide. The local fuse still replaces a failing ML-DSA certificate, but nothing stops a canary with failing hybrid groups. |
| Credential agent on a node | Running pods keep their files. Envoy keeps the secrets that it has. New pods with a `csi.epitaxy.isochore.github.io` volume wait on this node. | The agent restores its volumes and its fence state from `/var/lib/epitaxy/agent` when it starts. When it cannot save a fence state, it stops instead of a start with old data. |
| Probe on a node | No effect. | The node sends no telemetry. The loaded eBPF programs stay pinned in `/sys/fs/bpf/epitaxy`, so the kernel guard continues. An uninstall detaches them. |
| Engine leader | No effect. | Another replica takes the Lease about 17 seconds after its last renewal, and reads the documents and the summaries again. The breaker windows start again, so a rollout waits for new evidence. |
| API server | No effect. | `kubectl get livecboms` fails. An aggregated API that is not available also delays the deletion of namespaces. The rollout stage `TrustSync` waits. |
| OCI registry | No effect. | The engine tries again. `LiveCBOM` objects report `Verified=Unknown`. |
| cert-manager | Running certificates stay valid. | Renewals wait. The agent renews at two thirds of the lifetime of 24 hours, so you have 8 hours. |

Kubernetes objects of the rollout, for example the canary Deployment and the route weights, are ordinary objects. They continue to work while Epitaxy is down.

## Platform requirements and reasons

| Requirement | Reason |
| :--- | :--- |
| Kubernetes 1.36 | The CSI driver receives service account tokens in the secrets field, which is stable since this version. An [inventory-only installation](../getting-started/installation.md#inventory-only) has no CSI driver and needs Kubernetes 1.33. |
| Kubernetes 1.37 for some features | `PodCertificateRequest` and `ClusterTrustBundle` are stable there. |
| Linux 5.15 with BTF and cgroup v2 | The eBPF programs use CO-RE and attach to the cgroup root. |
| Gateway API v1.4, Envoy Gateway v1.10, Envoy 1.40 | Epitaxy patches the listener through `EnvoyPatchPolicy` and delivers keys through an SDS reference. |
| cert-manager v1.22 | It signs all certificates. The gate `MLDSAPrivateKeys` gives it ML-DSA keys. An inventory-only installation does not need it. |
| On GKE: Standard clusters | Autopilot does not permit the privileges. With Dataplane V2, the programs of the probe run next to those of Cilium, but Google does not support custom eBPF programs there. |

### Tested platforms

Epitaxy has no release yet, and its API version is `v1alpha1`.
The end-to-end suites run in kind clusters with Kubernetes 1.37. The suite for `inventoryOnly` also runs with 1.33. No suite runs with 1.36.
The suites for the eBPF programs run in a Linux virtual machine on arm64, with the kernels 5.15, 6.1, 6.6, 6.12, 6.18 and 7.2.
The suites use Envoy Gateway v1.10.1, Envoy 1.40.2 and cert-manager v1.22.0.
