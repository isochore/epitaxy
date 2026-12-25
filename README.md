# Epitaxy

[![CI](https://github.com/isochore/epitaxy/actions/workflows/ci.yaml/badge.svg?branch=main)](https://github.com/isochore/epitaxy/actions/workflows/ci.yaml)
[![e2e](https://github.com/isochore/epitaxy/actions/workflows/e2e.yaml/badge.svg?branch=main)](https://github.com/isochore/epitaxy/actions/workflows/e2e.yaml)

**Find the clients that still need classical TLS, and enforce post-quantum TLS on Kubernetes when none is left.**
Epitaxy shows which clients of each workload still use classical key exchange. A policy can then refuse classical handshakes, after 24 hours in which every client that Epitaxy saw offered a post-quantum group. Epitaxy also moves Deployments to ML-DSA certificates in canary steps, and rolls back when too many handshakes fail.

[Quickstart](docs/getting-started/quickstart.md) · [Documentation](docs/README.md) · [Architecture](docs/concepts/architecture.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md)

> [!WARNING]
> Epitaxy is alpha software. The API is `v1alpha1` and can change without conversion. There's no release and no published image yet, so you build from source. The tests ran in kind clusters in a Linux VM on arm64, and an earlier version passed on [two other platforms](docs/getting-started/installation.md#tested-platforms).

## Why Epitaxy

While TLS 1.3 has support for quantum-safe key exchange, and current releases of Go, OpenSSL and the JDK, and Envoy as a server, [negotiate the hybrid group `X25519MLKEM768` by default](docs/reference/interoperability.md), an upgrade doesn't finish the migration:

- Old clients and explicit group lists keep connections classical. The server falls back without an error, so you don't see which connection it is or who opened it.
- No default refuses a classical client. Before you turn classical groups off, you must know who still needs them.
- No default changes a certificate. Many clients can't verify ML-DSA yet, so a server needs a gradual change and a fast way back.
- A new image or configuration can select a classical group again, and nothing reports it.

Epitaxy starts where the defaults stop. The [overview](docs/overview.md) describes the problem and the limits of Epitaxy in more detail.

## Features

| Feature | What it does |
| :--- | :--- |
| Classical callers by name | An eBPF sensor on each node reads TLS, QUIC and SSH handshakes, and names the callers of each workload by service account or network. It doesn't terminate connections or decrypt application data. |
| Evidence before enforcement | A policy that refuses classical clients waits until each caller that Epitaxy saw offered a hybrid group for 24 hours. The 24 hours start again when a node stops reporting or loses events. A client that connects less often isn't in this evidence, and you can set a longer period. |
| Refusal in the proxy or in the kernel | Envoy Gateway rejects the handshake, or the sensor drops the connection to a pod. The application doesn't take part. |
| ML-DSA certificates with a way back | In a Deployment, a canary gets the new certificate first, and a circuit breaker compares it with the baseline. A local fuse on each node replaces a failing certificate without the control plane. On Envoy, ML-DSA is behind an alpha gate. |
| Hybrid groups where defaults don't reach | The same canary moves an Envoy Gateway listener, a Gateway backend or a Deployment that has a fixed list of classical groups. |
| Signed CBOM for each workload | Epitaxy writes a CycloneDX 1.7 cryptography bill of materials, signs it and stores it in your OCI registry. You read it with `kubectl get livecboms`. |
| Protection after the migration | Epitaxy reports downgrades, and denies new uses of an old algorithm after a date that you set. |

Epitaxy doesn't need a service mesh. See [Service meshes](docs/overview.md#service-meshes) for what it does in a cluster with one.
The [feature status](docs/overview.md#feature-status) shows what is on by default and what is behind an alpha gate.

## See it work

The summary of each workload names the callers that got a classical key exchange. This output is from the [quickstart](docs/getting-started/quickstart.md):

```sh
kubectl -n shop get workloadcryptosummary deployment-shop -o json | jq '.status.topBlockingLegacyCallers'
```

```json
[
  {
    "handshakes": 1574,
    "identity": "spiffe://cluster.local/ns/shop/sa/callers",
    "namedGroup": 29,
    "tlsVersion": 772
  }
]
```

This policy moves the Deployment to `X25519MLKEM768`, first on half of the pods, and then refuses classical handshakes:

```yaml
apiVersion: epitaxy.isochore.github.io/v1alpha1
kind: CryptoMigrationPolicy
metadata: {name: shop, namespace: shop}
spec:
  workloadSelector: {matchLabels: {app: shop}}
  targetProfile:
    certificateStrategy: ClassicalCertWithHybridKEM
    preferredTlsGroups: [X25519MLKEM768]
  credentialBindings:
    deliveryMode: ExistingCertificate
  downgradeProtection:
    mode: SocketReset
  rolloutStrategy:
    executionMode: ReplicaCanary
    canaryStepsPercent: [50]
```

When a caller offers no hybrid group, the policy doesn't enforce anything. It waits with the reason `ClassicalCallersBlockEnforcement`, and its message names the caller.

## Quick start

You need Linux 5.15 or later with BTF, Docker, kind, kubectl, Helm, jq and make. On macOS, run `make lima-up` and `make lima-shell` first. They give you a VM with all of these tools. It needs Lima 2.0, macOS 15 and Apple M3, or later versions.

```sh
git clone https://github.com/isochore/epitaxy.git
cd epitaxy

make e2e-images E2E_TAG=quickstart
export KUBECONFIG=$HOME/.kube/epitaxy-quickstart
export KIND_NODE_IMAGE=kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5
hack/e2e-kind.sh up epitaxy-quickstart $KUBECONFIG
hack/e2e-images.sh localhost:5001 quickstart
```

Then follow the [quickstart](docs/getting-started/quickstart.md#2-install-what-epitaxy-needs) from step 2. It installs Epitaxy, shows the inventory of a sample service and migrates the service.

For your own cluster, start with the [inventory-only installation](docs/getting-started/installation.md#inventory-only). It shows the classical callers and has no policies. It runs only the probe and the engine, and needs Kubernetes 1.33 or later.

The full installation needs Kubernetes 1.36 or later, cert-manager 1.22 and an OCI registry with HTTPS. Policies on a Gateway also need Envoy Gateway 1.10. The [installation guide](docs/getting-started/installation.md) has all requirements.

## How it works

```mermaid
flowchart LR
  workloads[Pods and Envoy]
  probe["Probe<br/>eBPF sensor"]
  engine["CBOM engine<br/>inventory"]
  registry[(OCI registry)]
  apiserver["API server<br/>LiveCBOM API"]
  operator["Operator<br/>rollout and breaker"]
  agent["Credential agent<br/>certificates"]

  workloads -. handshakes .-> probe
  probe -- telemetry --> engine
  engine -- signed CBOM --> registry
  registry --> apiserver
  engine -- canary results --> operator
  operator -- rollout state --> agent
  agent -- "CSI, SDS" --> workloads
```

| Component | Runs as | Language | Role |
| :--- | :--- | :--- | :--- |
| `epitaxy-probe` | DaemonSet | Rust, C (eBPF) | Reads handshakes and applies the kernel downgrade guard |
| `epitaxy-credential-agent` | DaemonSet | Rust | Delivers certificates to pods and Envoy, and applies the local fuse |
| `epitaxy-cbom-engine` | Deployment | Rust | Builds, signs and publishes the CBOM documents |
| `epitaxy-operator` | Deployment | Go | Moves policies through their stages, decides on rollbacks and serves the webhooks |
| `epitaxy-apiserver` | Deployment | Go | Verifies the CBOM documents and serves them as `LiveCBOM` objects |

The [architecture](docs/concepts/architecture.md) page shows all connections, and what happens when a component stops.

## Documentation

| Topic | Start here |
| :--- | :--- |
| Concepts | [Rollout](docs/concepts/rollout.md), [circuit breaker](docs/concepts/circuit-breaker.md), [live CBOM](docs/concepts/live-cbom.md), [security model](docs/concepts/security-model.md) |
| Guides | [Gateway listener](docs/guides/gateway-listener.md), [Gateway backend](docs/guides/gateway-backend.md), [workload pods](docs/guides/workload-pods.md), [sunset rules](docs/guides/sunset-rules.md) |
| Operations | [Monitoring](docs/operations/monitoring.md), [runbooks](docs/operations/runbooks.md), [troubleshooting](docs/operations/troubleshooting.md) |
| Reference | [API](docs/reference/api.md), [Helm values](docs/reference/helm-values.md), [metrics](docs/reference/metrics.md), [tested TLS libraries](docs/reference/interoperability.md) |

The [documentation index](docs/README.md) lists all pages and gives a reading path for each role. The same pages are on the [website](https://isochore.github.io/epitaxy/).

## Contributing

Contributions are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) has the rules for commits and pull requests, and the [development guide](docs/contributing/development.md) tells you how to build and test. The [design pages](docs/contributing/design/README.md) explain the decisions behind the code.

- To report a bug or ask for a feature, [open an issue](https://github.com/isochore/epitaxy/issues/new/choose).
- To report a vulnerability, follow the [security policy](SECURITY.md). Don't open a public issue.

All participants follow the [code of conduct](CODE_OF_CONDUCT.md). [GOVERNANCE.md](GOVERNANCE.md) describes how the project makes decisions, and [MAINTAINERS.md](MAINTAINERS.md) lists the maintainers.

## License

Epitaxy is licensed under [Apache-2.0](LICENSE).
The eBPF sources in `bpf/` are licensed under `(GPL-2.0-only OR BSD-2-Clause)`.
