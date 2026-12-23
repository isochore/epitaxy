# Valence

[![CI](https://github.com/isoyuki/valence/actions/workflows/ci.yaml/badge.svg?branch=main)](https://github.com/isoyuki/valence/actions/workflows/ci.yaml)
[![e2e](https://github.com/isoyuki/valence/actions/workflows/e2e.yaml/badge.svg?branch=main)](https://github.com/isoyuki/valence/actions/workflows/e2e.yaml)

**Post-quantum migration for the TLS of Kubernetes workloads.**
Valence shows which cryptography your workloads use now, moves them to post-quantum algorithms in canary steps, and rolls back when clients fail.

[Quickstart](docs/getting-started/quickstart.md) · [Documentation](docs/README.md) · [Architecture](docs/concepts/architecture.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md)

> [!WARNING]
> Valence is alpha software. The API is `v1alpha1` and can change without conversion. There's no release and no published image yet, so you build from source.

## Why Valence

An attacker can record TLS traffic today and decrypt it when a large quantum computer exists. TLS 1.3 has an answer, hybrid key exchange such as `X25519MLKEM768`, but the migration of a running cluster is difficult:

- You don't know which algorithms your workloads negotiate, because libraries, proxies and clients decide it at run time.
- A larger handshake can fail in a middlebox, with an old client or on a path with a small MTU.
- After the migration, a new image or configuration can go back to a classical algorithm, and nothing reports it.

The [overview](docs/overview.md) describes the problem and the limits of Valence in more detail.

## Features

- **Inventory without changes to workloads.** An eBPF sensor on each node reads TLS, QUIC and SSH handshakes. It doesn't terminate connections or decrypt application data.
- **Signed CBOM for each workload.** Valence writes a CycloneDX 1.7 cryptography bill of materials, signs it and stores it in your OCI registry. You read it with `kubectl get livecboms`.
- **Canary rollout.** A `CryptoMigrationPolicy` moves an Envoy Gateway listener, a Gateway backend or a Deployment to hybrid key exchange, and optionally to ML-DSA certificates.
- **Automatic rollback.** A circuit breaker compares the canary with the baseline. A local fuse on each node acts without the control plane.
- **Protection after the migration.** Valence reports downgrades, can reject classical handshakes in the kernel, and denies new uses of an old algorithm after a date that you set.

You can use the inventory alone. The [feature status](docs/overview.md#feature-status) shows what is on by default and what is behind an alpha gate.

## See it work

This policy from the [quickstart](docs/getting-started/quickstart.md) moves a Deployment to `X25519MLKEM768`, first on half of the pods:

```yaml
apiVersion: valence.io/v1alpha1
kind: CryptoMigrationPolicy
metadata: {name: shop, namespace: shop}
spec:
  workloadSelector: {matchLabels: {app: shop}}
  targetProfile:
    certificateStrategy: ClassicalCertWithHybridKEM
    preferredTlsGroups: [X25519MLKEM768]
  credentialBindings:
    deliveryMode: ValenceCsiEphemeral
    classicalFallbackIssuerRef: {name: classical-ca, kind: ClusterIssuer, group: cert-manager.io}
  rolloutStrategy:
    executionMode: ReplicaCanary
    canaryStepsPercent: [50]
    stepSoakDuration: 30s
    breakerWindow: 30s
    minCanarySampleHandshakes: 50
    minBaselineSampleHandshakes: 50
```

The log of a client shows one second of connections before and after the rollout (shortened):

```text
{"time":"2026-12-22T23:30:58Z","ok":15,"failed":0,"groups":{"X25519":15}}
{"time":"2026-12-22T23:33:15Z","ok":15,"failed":0,"groups":{"X25519MLKEM768":15}}
```

## Quick start

You need Linux 5.15 or later with BTF, Docker, kind, kubectl, Helm, jq and make. On macOS, run `make lima-up` and `make lima-shell` first. They give you a VM with all of these tools.

```sh
git clone https://github.com/isoyuki/valence.git
cd valence

make e2e-images E2E_TAG=quickstart
export KUBECONFIG=$HOME/.kube/valence-quickstart
export KIND_NODE_IMAGE=kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5
hack/e2e-kind.sh up valence-quickstart $KUBECONFIG
hack/e2e-images.sh localhost:5001 quickstart
```

Then follow the [quickstart](docs/getting-started/quickstart.md#2-install-what-valence-needs) from step 2. It installs Valence, shows the inventory of a sample service and migrates the service.

For your own cluster, you need Kubernetes 1.36 or later, cert-manager 1.22 and an OCI registry with HTTPS. Policies on a Gateway also need Envoy Gateway 1.10. The [installation guide](docs/getting-started/installation.md) has all requirements.

## How it works

```mermaid
flowchart LR
  workloads[Pods and Envoy]
  probe["valence-probe<br/>eBPF sensor"]
  engine["valence-cbom-engine<br/>inventory"]
  registry[(OCI registry)]
  apiserver["valence-apiserver<br/>LiveCBOM API"]
  operator["valence-operator<br/>rollout and breaker"]
  agent["valence-credential-agent<br/>certificates"]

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
| `valence-probe` | DaemonSet | Rust, C (eBPF) | Reads handshakes and applies the kernel downgrade guard |
| `valence-credential-agent` | DaemonSet | Rust | Delivers certificates to pods and Envoy, and applies the local fuse |
| `valence-cbom-engine` | Deployment | Rust | Builds, signs and publishes the CBOM documents |
| `valence-operator` | Deployment | Go | Moves policies through their stages, decides on rollbacks and serves the webhooks |
| `valence-apiserver` | Deployment | Go | Verifies the CBOM documents and serves them as `LiveCBOM` objects |

The [architecture](docs/concepts/architecture.md) page shows all connections, and what happens when a component stops.

## Documentation

| Topic | Start here |
| :--- | :--- |
| Concepts | [Rollout](docs/concepts/rollout.md), [circuit breaker](docs/concepts/circuit-breaker.md), [live CBOM](docs/concepts/live-cbom.md), [security model](docs/concepts/security-model.md) |
| Guides | [Gateway listener](docs/guides/gateway-listener.md), [Gateway backend](docs/guides/gateway-backend.md), [workload pods](docs/guides/workload-pods.md), [sunset rules](docs/guides/sunset-rules.md) |
| Operations | [Monitoring](docs/operations/monitoring.md), [runbooks](docs/operations/runbooks.md), [troubleshooting](docs/operations/troubleshooting.md) |
| Reference | [API](docs/reference/api.md), [Helm values](docs/reference/helm-values.md), [metrics](docs/reference/metrics.md), [tested TLS libraries](docs/reference/interoperability.md) |

The [documentation index](docs/README.md) lists all pages and gives a reading path for each role.

## Contributing

Contributions are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) has the rules for commits and pull requests, and the [development guide](docs/contributing/development.md) tells you how to build and test. The [design pages](docs/contributing/design/README.md) explain the decisions behind the code.

- To report a bug or ask for a feature, [open an issue](https://github.com/isoyuki/valence/issues/new/choose).
- To report a vulnerability, follow the [security policy](SECURITY.md). Don't open a public issue.

All participants follow the [code of conduct](CODE_OF_CONDUCT.md). [GOVERNANCE.md](GOVERNANCE.md) describes how the project makes decisions, and [MAINTAINERS.md](MAINTAINERS.md) lists the maintainers.

## License

Valence is licensed under [Apache-2.0](LICENSE).
The eBPF sources in `bpf/` are licensed under `(GPL-2.0-only OR BSD-2-Clause)`.
