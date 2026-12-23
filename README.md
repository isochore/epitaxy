# Valence

Valence moves the TLS of Kubernetes workloads to post-quantum cryptography, and shows you which cryptography they use now.

- An eBPF sensor on each node reads TLS, QUIC and SSH handshakes. It doesn't terminate connections.
- An inventory service writes a signed CycloneDX 1.7 cryptography bill of materials (CBOM) for each workload.
- A `CryptoMigrationPolicy` moves a Gateway listener or a Deployment to hybrid key exchange such as `X25519MLKEM768`, and optionally to ML-DSA certificates, in canary steps. A circuit breaker rolls back when clients fail.
- After the migration, Valence reports downgrades and can deny new uses of an old algorithm.

You can use the inventory alone. It changes nothing in your workloads.

## Status

Valence is alpha software, and the API can change. The components below are implemented, and end-to-end tests cover them.
There is no release and no published image yet, so you build from source. The [overview](docs/overview.md#feature-status) has the status of each feature.

| Binary | Language | Role |
| :--- | :--- | :--- |
| `valence-probe` | Rust and C eBPF | Node sensor: handshake parser, QUIC Initial decryption, kernel downgrade guard |
| `valence-credential-agent` | Rust | Envoy SDS, the `csi.valence.io` driver, local fuse and generation fence |
| `valence-cbom-engine` | Rust | Telemetry ingest, CycloneDX synthesis, signed OCI publication |
| `valence-operator` | Go | Stage state machine, cluster circuit breaker, certificate broker, webhooks |
| `valence-apiserver` | Go | Aggregated API that serves `LiveCBOM` documents |

## Quick start

You need Linux 5.15 or later with BTF, Docker, kind, kubectl, Helm and jq. On macOS, `make lima-up` and `make lima-shell` give you a VM with all of them.

```sh
make e2e-images E2E_TAG=quickstart
export KUBECONFIG=$HOME/.kube/valence-quickstart
export KIND_NODE_IMAGE=kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5
hack/e2e-kind.sh up valence-quickstart $KUBECONFIG
hack/e2e-images.sh localhost:5001 quickstart
```

Then follow the [quickstart](docs/getting-started/quickstart.md) from step 2. It installs Valence, shows the inventory of a sample service and moves the service to hybrid key exchange.

## Documentation

- [Documentation index](docs/README.md)
- [Architecture](docs/concepts/architecture.md) and [security model](docs/concepts/security-model.md)
- [Installation](docs/getting-started/installation.md) in your own cluster
- [Development guide](docs/contributing/development.md) and [contributing](CONTRIBUTING.md)

## License

Valence is licensed under [Apache-2.0](LICENSE).
The eBPF sources in `bpf/` are licensed under `(GPL-2.0-only OR BSD-2-Clause)`.
