# Live CBOM

This page explains the inventory of Epitaxy: what a cryptography bill of materials (CBOM) contains, when it changes, and how the API server checks a document that you read.

## Two views of one workload

| Object | Content | Use it for |
| :--- | :--- | :--- |
| `WorkloadCryptoSummary` | Levels, counters and the callers that block a migration. A few kilobytes in etcd. | Lists, dashboards, `kubectl get wcs -A` |
| `LiveCBOM` | The complete CycloneDX 1.7 document: each algorithm, protocol, certificate and connection. | Audits, evidence, tools that read CycloneDX |

Both have the same name, `<kind>-<name>` in lowercase, for example `deployment-shop`.
Epitaxy creates them for each workload that has traffic. A policy is not necessary.

A workload is a Deployment, StatefulSet, DaemonSet, CronJob or Job, a pod without one of these controllers, or a node (`Host`).
All runs of a CronJob are one workload, for example `cronjob-backup`. A Job that a person creates from a CronJob with another name is a workload of its own.
Other controllers that create pods for each task, for example a workflow engine, get one workload for each pod. The engine keeps it for 24 hours after its last connection.

```mermaid
flowchart LR
  obs[Handshakes and certificates] --> posture{Posture digest changed?}
  posture -- "no" --> counters[Update counters in the summary]
  posture -- "yes, stable for 60 s" --> doc[Write and sign the document]
  doc --> reg[(OCI registry)]
  reg --> api[API server of Epitaxy verifies]
  api --> user[kubectl get livecboms]
```

With the Helm value `inventoryOnly: true`, the cluster has the summaries and not the `LiveCBOM` API. The engine writes documents only when you set `cbom.ociRepository`. Read them from the registry with [cosign](../guides/cbom-registry.md#verify-a-document-with-cosign).

## The posture digest

A document changes only when the posture of the workload changes. More traffic of the same kind changes counters and no document.
The posture digest makes this decision. It is the SHA-256 of the components and dependencies of the document, sorted, in the canonical JSON form of RFC 8785.
Times, serial numbers and counters are not part of it.

The digest is also the tag of the document in the registry. Two workload states with the same algorithms and peers thus have the same address.

Internet scanners offer unusual groups to a public listener. An offer must not change your documents, so only these facts enter one:

- What the workload itself accepted as a server, also from a scanner.
- Connections between identities that Epitaxy verified, in both directions.
- The key exchange of connections that the workload opened to a destination outside the cluster, without the address of the destination.

Offers that the server refused appear only as counters.

### Limits

| Limit | Default |
| :--- | :--- |
| Stable time before a publication (`cbom.debounce`) | 60 seconds |
| Longest delay of a changed posture that does not become stable | 10 minutes |
| Lifetime of a connection without new traffic | 24 hours |
| Workloads and connections in the model | 10,000 and 200,000 |
| Connections and postures for each workload | 1,024 and 64 |
| Certificates that the probes find for each workload | 16 of its own and 16 of its peers |
| Own certificates for each workload, with the issued ones | 32 |
| Postures of outbound connections for each workload | 14 |
| Size of a document | 4 MiB |

The engine rejects data above a limit. It counts rejected workloads, connections and postures in `epitaxy_cbom_ingest_rejected_total`, but not rejected certificates.

## Publication and signatures

The engine pushes each document to `<cbom.ociRepository>/<clusterName>/<namespace>/<kind>-<name>`.
It attaches a Sigstore bundle with an in-toto statement. The statement names the digest of the document and holds the document as its predicate.
The engine signs with the key in the Secret `epitaxy-cbom-signing`. The chart creates an ECDSA P-256 key; you can replace it with an ML-DSA key.

The API server trusts the registry with nothing. For each `LiveCBOM`, it checks:

1. The digest of the document is the one that the summary names.
2. An attestation exists and a key in the ConfigMap `epitaxy-cbom-signing-pub` verifies it.
3. The document describes this workload and has the posture digest of its summary. A valid document of another workload is therefore not accepted.

The result is in the condition `Verified`.

| `Verified` | Meaning |
| :--- | :--- |
| `True` | The checks passed. The field `bom` holds the document. |
| `False` | The document is missing, or a check failed. The reason names the check. `bom` is empty. |
| `Unknown` | The registry did not answer. Nothing is known about the document. |

A client outside the cluster can do the same check with cosign. See [CBOM registry](../guides/cbom-registry.md#verify-a-document-with-cosign).

## Levels

Three numbers summarize a workload. They use the NIST security categories, where 1 is comparable to AES-128, 3 to AES-192 and 5 to AES-256.

- **KEM level** (`minObservedKemQuantumLevel`): the lowest level of a key exchange that the workload accepted.
- **Outbound KEM level** (`minOutboundKemQuantumLevel`): the lowest level of a key exchange with a destination outside the cluster. It is absent when Epitaxy knows no such connection.
- **Signature level** (`minObservedSignatureQuantumLevel`): the lowest level of its certificates, host keys and tokens. Both the key of a certificate and the signature of its issuer count.

| Algorithm | Level |
| :--- | :--- |
| X25519, P-256, RSA, ECDSA, Ed25519, Kyber drafts | 0 |
| X25519MLKEM768, SecP256r1MLKEM768, ML-KEM-768, ML-DSA-65 | 3 |
| SecP384r1MLKEM1024, ML-KEM-1024, ML-DSA-87 | 5 |
| ML-DSA-44 | 2 |
| ML-KEM-512 | 1 |

A level of 0 has two meanings, and the number does not separate them:

- The workload accepted a classical algorithm.
- Epitaxy knows no server posture. A workload that makes only client connections has KEM level 0.

Look at `handshakesByGroupClass` in the summary to separate the two. It counts the server handshakes of the last 10 minutes.

### Callers without a hybrid offer

The field `callerEvidence` of the summary names the callers that enforcement would cut off, for 24 hours after their last handshake. The list is complete from the time `since` to the time `until`. The field `lastGap` has the last time at which telemetry was missing, and `unobservedNodes` names the nodes from which it is missing now.
A policy that rejects classical callers waits for a full period without one. See [Callers that cannot use a hybrid group](rollout.md#callers-that-cannot-use-a-hybrid-group).

### Outbound connections

Traffic that leaves the cluster is the easiest to record. The outbound KEM level is separate, because the external server decides which group it accepts.
The field `topClassicalDestinations` of the summary names up to 10 destinations with a classical key exchange, by address prefix. It counts their handshakes until 24 hours pass without one.
When an eleventh destination arrives, the one with the fewest handshakes leaves the list.

A destination is outside when its address belongs to no pod, no Service and no node with pods. Three cases need care:

- The API server of a managed cluster and the address of an external load balancer count as outside, also for a Service of the same cluster.
- A proxy or an egress gateway in the cluster hides the destination. The proxy then has the outbound level, and not the workload behind it.
- A connection to a Service address or a node address is in neither level of the client. The server at the other end reports it.

### Levels that change late

Three effects surprise most users:

- One classical client is enough for KEM level 0, because the minimum decides. The field `topBlockingLegacyCallers` names the clients.
- For a client with a verified identity, only its newest connection counts, for 24 hours. A client that does not connect again after a migration keeps the old level for this time. If pods with the same ServiceAccount use different groups, the level changes with each connection.
- For the clients without a verified identity, each group counts for 24 hours. After a migration, one such classical handshake keeps the KEM level at 0 for this time.

The counters in `handshakesByGroupClass` have neither effect. Use them to decide whether a migration is complete.

The service account token of a pod counts for the signature level. Most clusters sign these tokens with RS256, so a workload with a mounted token has signature level 0, also with an ML-DSA certificate.
Set `automountServiceAccountToken: false` on a workload that does not use the Kubernetes API.

## What a document contains

Each document is standard CycloneDX, so other tools can read it. The components are:

- One component for each algorithm, with its primitive, curve or parameter set, and its classical and quantum levels.
- One component for each protocol configuration: version, cipher suites, group.
- One component for each certificate: fingerprint, algorithms, issuer, validity. For a peer certificate, the property `epitaxy:certificate:role` is `peer`.
- One protocol component with the role `client` and without a peer for each key exchange with a destination outside the cluster.
- One dependency from the workload to each peer. A peer inside the cluster is named by the SPIFFE ID of its service account.

Epitaxy adds facts that CycloneDX has no field for as properties with the prefix `epitaxy:`.

| Property | Content |
| :--- | :--- |
| `epitaxy:role` | `server` or `client` |
| `epitaxy:edge:peer` | The peer of a connection |
| `epitaxy:tls:namedGroup` | The negotiated group |
| `epitaxy:hybrid:secretOrder` | Order of the two secrets in a hybrid group |
| `epitaxy:tunnel` | The tunnel that carries the connection |
| `epitaxy:certificate:source` | How Epitaxy found the certificate: `issued`, `caBundle`, `wire`, `uprobe` or `mount` |
| `epitaxy:token:alg` | Signature algorithm of the tokens of the workload |
| `epitaxy:fips:mode`, `epitaxy:fips:pqStrengthClaimed` | The FIPS class, see below |
| `epitaxy:ratchet:kemLevel`, `epitaxy:ratchet:signatureLevel`, `epitaxy:ratchet:tlsVersion` | The highest values that a connection reached |

## Downgrade detection

For each authenticated caller in the Envoy access logs, the engine keeps the highest level that it saw. It does this in each stage of the policy.
A later connection with a lower level is a downgrade. While the policy is in `HybridEnforced`, `TrustSync` or `PurePQCEnforced`, the engine then sends the log event `epitaxy.security.quantum_downgrade` and increments `epitaxy_security_downgrade_anomalies_total`.

The marks are part of the document and of the summary, so they survive a new engine leader.
The ratchet needs an authenticated caller. For traffic that no Envoy listener of a policy terminates, use `epitaxy_tls_handshakes_total` with `group_class="classical"`.

## FIPS 140-3

Epitaxy does not make a module compliant. It records what the configuration can claim.

| `fips140ComplianceMode` | Rule |
| :--- | :--- |
| `Standard` | Each hybrid group qualifies when the validated module of the workload contains ML-KEM. |
| `StrictSp80056C` | For a module that validates only the elliptic curve. The approved derivation of NIST SP 800-56C puts the secret of the curve first. `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` do that, and `X25519MLKEM768` does not. |

In the strict mode, the document records `epitaxy:fips:pqStrengthClaimed` as `false`, because such a validation claims no post-quantum strength.
Envoy offers `X25519MLKEM768` and `MLKEM1024` only. A strict policy for an Envoy listener therefore stops in `PreFlight` with the reason `FipsGroupUnavailable`, unless it has `requirePreFlightChecks: false`.
