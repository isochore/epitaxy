# Overview

This page tells you which problem Valence solves, what it does and does not do, and which features are ready.

## The problem

A quantum computer of sufficient size breaks RSA, ECDSA and elliptic-curve Diffie-Hellman.
Two consequences follow, and they have different deadlines.

- **Key exchange** is urgent now. An attacker can record TLS traffic today and decrypt it later. Data that must stay secret for ten years needs a key exchange that resists quantum computers today.
- **Signatures** have more time. A forged certificate needs a quantum computer at the time of the connection.

The standard answers exist. TLS 1.3 has hybrid groups such as `X25519MLKEM768`, which combine an elliptic curve with ML-KEM.
Certificates can use ML-DSA. The difficult part is the migration of a running cluster:

- You do not know which workloads negotiate which algorithms, because libraries, proxies and clients decide it at run time.
- A larger ClientHello or an ML-DSA certificate can fail in a middlebox, with an old client, or on a path with a small MTU.
- A client that supports no post-quantum group loses its connection when a server requires one.
- After the migration, a changed image or configuration can go back to a classical group, and nothing reports it.

## What Valence does

Valence works in four steps on each workload. You decide how far each workload goes.

1. **Observe.** An eBPF sensor on each node reads the plaintext part of TLS, QUIC and SSH handshakes. It does not terminate or change a connection. See [Sensor](concepts/sensor.md).
2. **Record.** An inventory service writes a cryptography bill of materials (CBOM) in CycloneDX 1.7 format for each workload. It signs the document and stores it in your OCI registry. See [Live CBOM](concepts/live-cbom.md).
3. **Migrate.** A `CryptoMigrationPolicy` moves a Gateway listener, a Gateway backend or a Deployment to hybrid key exchange, and optionally to ML-DSA certificates, in canary steps. A circuit breaker compares the canary with the baseline and rolls back. See [Rollout](concepts/rollout.md) and [Circuit breaker](concepts/circuit-breaker.md).
4. **Hold.** Valence reports a connection that becomes weaker than before, and can reject classical handshakes. It denies new uses of an algorithm after a date that you set. See [Sunset rules](guides/sunset-rules.md).

You can use steps 1 and 2 without a policy. They change nothing in your workloads.

## What Valence does not do

- It does not implement cryptography for your application. The application, its TLS library or Envoy must support the hybrid group. Valence configures it and measures the result.
- It does not decrypt application data. The sensor reads handshake messages that are plaintext on the wire, and derives the Initial keys of QUIC, which RFC 9001 section 5.2 makes public.
- It does not issue certificates. cert-manager and your issuers sign them.
- It does not migrate StatefulSets, DaemonSets or bare pods. They appear in the inventory. A policy accepts a Gateway listener or a Deployment.
- It does not migrate clients, email, disk encryption or signatures on documents. It observes TLS over TCP, QUIC and SSH.
- It does not see clients outside the cluster that connect less often than once in 10 minutes. See [Limits of the caller data](concepts/rollout.md#callers-that-cannot-use-a-hybrid-group).

## Feature status

Valence is alpha software. The API version is `v1alpha1`, and it can change without conversion.
No release exists. You build the images from the source.

| Feature | Status | Needs |
| :--- | :--- | :--- |
| Inventory of TLS, QUIC and SSH handshakes | On after the installation | Linux 5.15 |
| Signed CBOM documents and `LiveCBOM` API | On after the installation | An OCI registry with HTTPS |
| Hybrid key exchange on a Gateway listener or backend | Per policy | Envoy Gateway v1.10 |
| Hybrid key exchange on native pods | Per policy | A TLS library that supports the group |
| ML-DSA certificates on native pods | Per policy | An issuer that signs ML-DSA, clients that verify it |
| ML-DSA certificates on Envoy | Alpha gate `EnvoyMLDSACertificates`, off | An Envoy build whose TLS library accepts them |
| Kernel guard `SocketReset` | Per policy, off by default | Native pods |
| Pod certificates from the kubelet | Per policy | Kubernetes 1.37 |
| ML-DSA keys in pod certificates | Alpha gate `PodCertificateMLDSA`, off | Kubernetes 1.38 with the Kubernetes gate of the same name |
| Sunset rules | Per rule, each rule needs a confirmation | None |
| Deep discovery of certificates | Off by default | Linux 6.6. Read [its risks](guides/deep-discovery.md#risks) first |
| Composite ML-DSA, trust anchor identifiers, Merkle tree certificates | Alpha gates, off | Test peers. No released TLS library supports them |

The [feature gates reference](reference/feature-gates.md) lists the names and the defaults of the gates.

## Terms

| Term | Meaning |
| :--- | :--- |
| Hybrid group | A TLS key exchange that combines a classical curve with ML-KEM. It is secure when one of the two is secure. |
| KEM level | The NIST security category (0, 1, 3 or 5) of the key exchange. 0 means that a quantum computer breaks it, or that Valence knows nothing. |
| Signature level | The same scale for certificates and signatures. ML-DSA-44 has level 2. |
| Posture | The set of algorithms that a workload was seen to use as a server. |
| Baseline and canary | The two cohorts of a rollout: the old and the new configuration. |
| Trip | The decision of a circuit breaker to stop a canary. |
