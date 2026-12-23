# Valence documentation

Start with the [overview](overview.md), or install Valence in a local cluster with the [quickstart](getting-started/quickstart.md).

## Reading paths

| You are | Read in this order |
| :--- | :--- |
| An evaluator who has one hour | [Overview](overview.md), [Quickstart](getting-started/quickstart.md), [Rollout](concepts/rollout.md) |
| A platform engineer who installs it | [Architecture](concepts/architecture.md), [Security model](concepts/security-model.md), [Installation](getting-started/installation.md), [Monitoring](operations/monitoring.md) |
| The owner of a service that you migrate | [Rollout](concepts/rollout.md), then the guide for the place where TLS ends |
| A security engineer | [Live CBOM](concepts/live-cbom.md), [Sunset rules](guides/sunset-rules.md), [Security model](concepts/security-model.md) |
| On call | [Runbooks](operations/runbooks.md), [Troubleshooting](operations/troubleshooting.md) |
| A contributor | [Contributing](../CONTRIBUTING.md), [Development guide](contributing/development.md), [Design](contributing/design/README.md) |
| A maintainer who makes a release | [Releases](contributing/release.md) |

## Concepts

| Page | Question that it answers |
| :--- | :--- |
| [Architecture](concepts/architecture.md) | Which components exist, and what happens when one stops? |
| [Sensor](concepts/sensor.md) | What does the eBPF program see, and what not? |
| [Live CBOM](concepts/live-cbom.md) | What is in the inventory, and what do the levels mean? |
| [Rollout](concepts/rollout.md) | Which stages does a policy have, and what does each step need? |
| [Circuit breaker](concepts/circuit-breaker.md) | When does Valence stop a canary? |
| [Credentials](concepts/credentials.md) | How do certificates and trust anchors reach a pod? |
| [Security model](concepts/security-model.md) | Which privileges and threats must you accept? |

## Guides

| Page | Task |
| :--- | :--- |
| [Gateway listener](guides/gateway-listener.md) | Migrate TLS between clients and Envoy Gateway |
| [Gateway backend](guides/gateway-backend.md) | Migrate TLS between Envoy Gateway and your pods |
| [Workload pods](guides/workload-pods.md) | Migrate pods that terminate TLS, use ML-DSA certificates, drop classical connections |
| [Sunset rules](guides/sunset-rules.md) | Reject new uses of an old algorithm after a date |
| [CBOM registry](guides/cbom-registry.md) | Connect a registry, verify a document, rotate the signing key |
| [Deep discovery](guides/deep-discovery.md) | Find certificates in files and TLS libraries |
| [Alpha certificates](guides/alpha-certificates.md) | Test composite, elided and Merkle tree certificates |

## Operations

| Page | Task |
| :--- | :--- |
| [Installation](getting-started/installation.md) | Install, upgrade and uninstall |
| [Monitoring](operations/monitoring.md) | Collect metrics and set alerts |
| [Runbooks](operations/runbooks.md) | Act on an alert |
| [Troubleshooting](operations/troubleshooting.md) | Find the cause of a symptom |

## Reference

| Page | Content |
| :--- | :--- |
| [API](reference/api.md) | Fields of the custom resources and of `LiveCBOM` |
| [Helm values](reference/helm-values.md) | Values of the chart |
| [Conditions](reference/conditions.md) | Condition types and reasons, with a remedy for each |
| [Metrics](reference/metrics.md) | Metrics and labels |
| [Labels and annotations](reference/labels-and-annotations.md) | Keys that you set, and keys that Valence sets |
| [Feature gates](reference/feature-gates.md) | Alpha features |
| [Algorithms](reference/algorithms.md) | Names, codepoints and security levels |
| [Interoperability](reference/interoperability.md) | Tested TLS libraries |
| [Command line](reference/command-line.md) | Flags of the binaries |

## Contributing

| Page | Content |
| :--- | :--- |
| [Development guide](contributing/development.md) | Tools, tests and generated code |
| [Design](contributing/design/README.md) | Repository layout, decisions and their reasons |
| [Sensor design](contributing/design/sensor.md) | eBPF programs, outcome rules, verifier limits |
| [Engine design](contributing/design/engine.md) | Trust of the inputs, digest, publication |
| [Rollout design](contributing/design/rollout.md) | Stage machine, breaker, fence, certificate rotation |
| [Performance design](contributing/design/performance.md) | Targets and measurements |
| [Releases](contributing/release.md) | Steps of a release |

To report a vulnerability, follow the [security policy](../SECURITY.md).
