# Overview

This page tells you which problem Epitaxy solves, what it does and does not do, and which features are ready.

## The problem

A quantum computer of sufficient size breaks RSA, ECDSA and elliptic-curve Diffie-Hellman.
Two consequences follow, and they have different deadlines.

- **Key exchange** is urgent now. An attacker can record TLS traffic today and decrypt it later. Data that must stay secret for ten years needs a key exchange that resists quantum computers today.
- **Signatures** have more time. A forged certificate needs a quantum computer at the time of the connection.

The standard answers exist. TLS 1.3 has hybrid groups such as `X25519MLKEM768`, which combine an elliptic curve with ML-KEM.
Certificates can use ML-DSA.

Upgrades do most of the work for the key exchange. Current releases of Go, OpenSSL, rustls, nginx, HAProxy and the JDK negotiate the hybrid group with their default settings. Envoy does this as a server. As a client, it uses at most TLS 1.2 by default, but Envoy Gateway v1.10 permits TLS 1.3 for a `BackendTLSPolicy`. The [interoperability tables](reference/interoperability.md) show the result of each pair. When your clients and servers are current and nobody set a group list, you need no canary for this step.

These parts stay open after the upgrades:

- Old clients and explicit group lists keep connections classical. The server accepts them without an error, so you do not know which ones they are.
- No default refuses a classical client. A client that supports no post-quantum group loses its connection when a server requires one, so you must find these clients first.
- No default changes a certificate. An ML-DSA certificate is larger, and an old client cannot verify it.
- A changed image or configuration can go back to a classical group, and nothing reports it.

## What Epitaxy does

Epitaxy shows who still needs classical TLS, and enforces post-quantum TLS when the observed traffic permits it.
It works in four steps on each workload. You decide how far each workload goes.

1. **Observe.** An eBPF sensor on each node reads the plaintext part of TLS, QUIC and SSH handshakes, and names the callers of each workload. It does not terminate or change a connection. See [Sensor](concepts/sensor.md).
2. **Record.** An inventory service writes a cryptography bill of materials (CBOM) in CycloneDX 1.7 format for each workload. It signs the document and stores it in your OCI registry. See [Live CBOM](concepts/live-cbom.md).
3. **Migrate.** A `CryptoMigrationPolicy` moves a Gateway listener, a Gateway backend or a Deployment to hybrid key exchange, and optionally to ML-DSA certificates, in canary steps. ML-DSA on a Gateway listener is behind an alpha gate. A circuit breaker compares the canary with the baseline and rolls back. See [Rollout](concepts/rollout.md) and [Circuit breaker](concepts/circuit-breaker.md).
4. **Enforce.** A policy can reject classical handshakes, in Envoy or in the kernel. Before that, it waits for 24 hours in which each caller that Epitaxy saw offered a hybrid group. See [Callers that cannot use a hybrid group](concepts/rollout.md#callers-that-cannot-use-a-hybrid-group). Epitaxy also reports a connection that becomes weaker than before, and denies new uses of an algorithm after a date that you set. See [Sunset rules](guides/sunset-rules.md).

You can use steps 1 and 2 without a policy. They change nothing in your workloads.
For step 1 alone, there is a smaller [inventory-only installation](getting-started/installation.md#inventory-only). It needs no cert-manager and no registry, and you can change it to the full installation later.

## Service meshes

Epitaxy needs no service mesh. The sensor reads the handshakes in the kernel, and a policy changes an Envoy Gateway listener or a Deployment.

| Your cluster has | Inventory | Policies |
| :--- | :--- | :--- |
| No mesh | The TLS, QUIC and SSH handshakes of the pods, within the [limits of the sensor](concepts/sensor.md#limits) | Envoy Gateway v1.10 and Deployments |
| Istio Ambient | The tunnel of ztunnel appears at the pod that it carries, with the type `HBONE`. TLS inside the tunnel is a separate connection | The same. A policy does not configure ztunnel, so its handshakes are no evidence for a rollout |
| A sidecar mesh, for example Istio sidecars or Linkerd | The handshakes of the sidecar appear as those of its pod | Do not select pods whose sidecar terminates TLS. A policy configures the application and not the sidecar, so it would measure the wrong process |
| Cilium with WireGuard | The edge between two nodes has the tunnel type `WireGuard` | The same as without a mesh |

An end-to-end test checks the inventory with Istio Ambient. No test in a cluster covers policies with Istio Ambient, sidecar meshes, or Cilium with WireGuard.
To change the groups of a mesh, use the settings of the mesh. The inventory shows you the callers first.

## Security level of the groups

`X25519MLKEM768` and `SecP256r1MLKEM768`, the default of `preferredTlsGroups`, use ML-KEM-768. This is NIST category 3.
CNSA 2.0, the algorithm suite for US national security systems, requires ML-KEM-1024 and ML-DSA-87. The defaults do not meet it.
For this level, set `preferredTlsGroups` to `SecP384r1MLKEM1024` or `MLKEM1024`, and `targetSignatureAlgorithm` to `ML-DSA-87`. Envoy offers only `MLKEM1024` of the two groups. Fewer clients support these groups, and the [interoperability tables](reference/interoperability.md#features-as-a-client) show which ones.
The gRPC connections between the components of Epitaxy accept only `X25519MLKEM768`. The connections with the kube-apiserver, the registry, Prometheus and the OTLP endpoint do not have this rule.

## What Epitaxy does not do

- It does not implement cryptography for your application. The application, its TLS library or Envoy must support the hybrid group. Epitaxy configures it and measures the result.
- It does not decrypt application data. The sensor reads handshake messages that are plaintext on the wire, and derives the Initial keys of QUIC, which RFC 9001 section 5.2 makes public.
- It does not issue certificates. cert-manager and your issuers sign them.
- It does not migrate StatefulSets, DaemonSets or bare pods. They appear in the inventory. A policy accepts a Gateway listener or a Deployment.
- It does not migrate clients, email, disk encryption or signatures on documents. It observes TLS over TCP, QUIC and SSH.
- Its evidence does not contain a client that connects less often than once in 24 hours. You can set a longer period. See [Limits of the caller data](concepts/rollout.md#callers-that-cannot-use-a-hybrid-group).

## Feature status

Epitaxy is alpha software. The API version is `v1alpha1`, and it can change without conversion.
No release exists. You build the images from the source.
The end-to-end tests ran in kind clusters in a Linux virtual machine on arm64. [Tested platforms](getting-started/installation.md#tested-platforms) has the versions.

| Feature | Status | Needs |
| :--- | :--- | :--- |
| Inventory of TLS, QUIC and SSH handshakes | On after the installation, also with `inventoryOnly` | Linux 5.15 |
| Signed CBOM documents and `LiveCBOM` API | On after the installation | An OCI registry with HTTPS |
| Hybrid key exchange on a Gateway listener or backend | Per policy | Envoy Gateway v1.10 |
| Hybrid key exchange on native pods | Per policy | A TLS library that supports the group |
| ML-DSA certificates on native pods | Per policy | An issuer that signs ML-DSA, clients that verify it |
| ML-DSA certificates on Envoy | Alpha gate `EnvoyMLDSACertificates`, off. No end-to-end test covers it | `deliveryMode: EnvoySds`, clients that verify ML-DSA |
| Kernel guard `SocketReset` | Per policy, off by default | Native pods |
| Pod certificates from the kubelet | Per policy | Kubernetes 1.37 |
| ML-DSA keys in pod certificates | Alpha gate `PodCertificateMLDSA`, off. No test in a cluster covers it | Kubernetes 1.38 with the Kubernetes gate of the same name |
| Sunset rules | Per rule, each rule needs a confirmation | None |
| Deep discovery of certificates | Off by default | Linux 6.6. Read [its risks](guides/deep-discovery.md#risks) first |
| Composite ML-DSA, trust anchor identifiers, Merkle tree certificates | Alpha gates, off | An external issuer and TLS libraries that support the format. Only the [test peers](guides/alpha-certificates.md) of this repository are tested |

The [feature gates reference](reference/feature-gates.md) lists the names and the defaults of the gates.

## Terms

| Term | Meaning |
| :--- | :--- |
| Hybrid group | A TLS key exchange that combines a classical curve with ML-KEM. It is secure when one of the two is secure. |
| KEM level | The NIST security category (0, 1, 3 or 5) of the key exchange. 0 means that a quantum computer breaks it, that no standard gives it a category (the Kyber drafts), or that Epitaxy does not know it. |
| Signature level | The same scale for certificates and signatures. ML-DSA-44 has level 2. |
| Posture | The set of algorithms that a workload was seen to use as a server. |
| Baseline and canary | The two cohorts of a rollout: the old and the new configuration. |
| Trip | The decision of a circuit breaker to stop a canary. |
