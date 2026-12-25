# Credentials

This page explains how a certificate and its key reach a workload, and how Epitaxy changes them without a restart. It also explains how callers learn to trust a new CA.

A migration of the key exchange alone needs none of this. With `deliveryMode: ExistingCertificate`, the workload [keeps its certificate](#existing-certificate).

## Keys stay on the node

The credential agent generates each private key on the node of the pod. Only the certificate signing request leaves the node.

```mermaid
sequenceDiagram
  participant K as kubelet
  participant A as Agent (node)
  participant O as Operator
  participant C as cert-manager
  K->>A: mount the volume for a pod
  A->>A: generate the key pairs
  A->>O: signing requests, with the UID of the pod
  O->>O: pod runs on this node? one policy selects it?
  O->>C: CertificateRequest
  C->>O: certificate
  O->>A: certificate and trust anchors
  A->>K: files or SDS socket are ready
```

The operator chooses the names in the certificate; the agent cannot ask for others. A pod certificate has:

- the SPIFFE ID of the service account, `spiffe://<trust domain>/ns/<namespace>/sa/<service account>`, and
- the DNS names of the Services that select the pod, `<service>.<namespace>.svc` and `<service>.<namespace>.svc.<cluster domain>`.

An Envoy listener gets the hostname of the listener. Certificates live 24 hours. The agent requests a new one after two thirds of the lifetime.

For a policy with both certificate types, the agent holds a classical and a post-quantum key pair at the same time. A step or a rollback then changes a pointer on the node and needs no new certificate.

## Delivery modes

| `deliveryMode` | Key created by | Reaches the workload as | Use it for |
| :--- | :--- | :--- | :--- |
| `EnvoySds` (default) | Agent | Secret Discovery Service on a Unix socket | Envoy Gateway listeners |
| `EpitaxyCsiEphemeral` | Agent | Files in a CSI volume | Native pods |
| `ControlPlanePodCertificateRequest` | kubelet | Files in a projected volume | Native pods on Kubernetes 1.37 that need no agent for their certificates. Requires `ReplicaCanary` |
| `ExistingCertificate` | You | Your Secret or file, as before | Hybrid key exchange without a new certificate, on listeners and pods. Requires `ClassicalCertWithHybridKEM` |

### CSI volume

The driver `csi.epitaxy.isochore.github.io` mounts a memory file system in the pod. The path is `/var/run/epitaxy/credentials` when the pod webhook adds the volume.

| File | Content |
| :--- | :--- |
| `tls.crt`, `tls.key` | The chain and key of the active cohort. Most applications read only these. |
| `ca.crt` | The trust anchors of the policy |
| `classical/`, `pqc/` | Both key pairs, for a server that can select a certificate for each client |
| `credentials.pem` | Only with an alpha certificate strategy that needs a credential list |

An update replaces all files at once through one symbolic link, as the kubelet does for a Secret. An application must open the files again to see it.
The PreFlight check `CredentialReload` rotates the certificate once and watches whether a process opens `tls.crt`.

The key file has the mode `0440` when the pod sets `fsGroup`, and `0444` otherwise. The volume belongs to one pod, so the second mode gives access to the processes of this pod only.

The file system has room for 1 MiB and 256 files and directories. Do not write to the volume. The agent does not repair a file that the pod changes or removes. The next certificate replaces it.

### SDS socket

In the mode `sds`, the volume contains the socket `sds.sock`. Envoy asks for secrets by name.

| Secret name | Content |
| :--- | :--- |
| `epitaxy/<namespace>/<policy>/baseline` | Certificate of the baseline filter chain |
| `epitaxy/<namespace>/<policy>/canary` | Certificate of the canary filter chain |
| `epitaxy/<namespace>/<policy>/trust` | Trust anchors |
| `epitaxy/<namespace>/<policy>/stek`, `.../stek-canary` | Session ticket keys |

The agent serves a secret only after the operator told it that the policy selects the pod. The name of the policy in the volume is not sufficient, because the author of the pod chooses it.
A pod that the policy selects no more keeps its last secrets until it stops, and gets no new ones.

SDS changes a certificate in a running Envoy without a new listener, so no connection closes.
The local fuse uses this in the ML-DSA stages: it puts the classical certificate into the secret `canary` on its node. In the hybrid stages, the secret has the classical certificate already.

While a policy selects the listener, a new proxy pod becomes ready only after it has its certificate and its session ticket keys. If the agent or the operator is not available, or if the issuer does not sign, the pod waits, and the other proxies serve the traffic. The wait stops all listeners of the new pod, also those without TLS. The startup probe of Envoy Gateway restarts Envoy after five minutes, and the wait starts again. A running proxy keeps the certificates that it has.

### Pod certificates

The kubelet creates the key and a `PodCertificateRequest`. The operator signs it as the signer `epitaxy.isochore.github.io/workload`, with an intermediate CA that your `ClusterIssuer` signs.
The key never passes through the agent. The cost is control: the kubelet decides when it renews, and it supports only the key types of its Kubernetes version. ML-DSA keys need Kubernetes 1.38 and an alpha gate.

The volume also has `ca.crt`, with the CAs of the policies in the namespace of the policy. For each such namespace, the operator publishes the CA of the issuer in a `ClusterTrustBundle` with the label `epitaxy.isochore.github.io/policy-namespace`.
The pod does not trust the CAs of other namespaces. To call a server there, [add a projection](../guides/workload-pods.md#trust-another-namespace) to your pod.
With another signer in `podCertificateSignerName`, `ca.crt` has all bundles of that signer. The administrator of the signer controls them.

### Existing certificate

In the mode `ExistingCertificate`, the canary changes only the groups. The policy names no issuer, Epitaxy requests and renews no certificate, and no preflight check of an issuance runs.

Epitaxy then does not do these things:

- It does not renew the certificate. You continue as before the migration.
- It does not manage session ticket keys.
- It cannot move the workload to ML-DSA certificates.

The local fuse has no fallback certificate, and only reports a trip to the operator.

Native pods need no volume of Epitaxy. Envoy pods need a volume with `mode: telemetry`: the proxy sends its access log over mutual TLS, and the agent gives it a client certificate for this connection only.
A new Envoy pod serves its listeners also when the agent has no telemetry certificate yet. The handshakes of this time are then missing in the access log, but the probe counts them.

A policy cannot change to this mode, because the running pods would keep a certificate that nobody renews. A policy for a Gateway can change from it to `EnvoySds`. The [guide](../guides/gateway-listener.md#let-epitaxy-issue-the-certificate) has the order of the steps.
To change from `EnvoySds` to this mode, point `certificateRefs` of the listeners to your own Secret first. Then delete the policy and create the new one.

## Session tickets

A TLS 1.3 session ticket lets a client resume a session. A ticket from before the migration can carry the old security level into a new connection. Envoy accepts it while it has the ticket key.

In the mode `EnvoySds`, the operator therefore manages the session ticket encryption keys (STEK) of the listener.

1. All proxies of a policy share one key ring, so a client can resume on another replica.
2. The operator creates the ring when the policy enters `HybridEnforced` for the first time. Before that, each Envoy uses its own keys, and the ring does not contain them. Older tickets thus stop at this time, and their clients do a full handshake.
3. After that, the operator puts a new key first every 24 hours. The old key still decrypts during `stekDrainDuration` (20 minutes), and the proxies remove it one after the other. A sudden change on all proxies would cause a peak of full handshakes.
4. The canary chain has its own keys. A ticket of the baseline does not resume on the canary, so each canary connection proves a full handshake.

The policy does not leave `HybridEnforced` while a drain runs.
In the other delivery modes, the application owns its tickets. The condition `SessionTicketsNotManaged` reminds you. Restart the pods, which the rollout does, or disable tickets.

## Trust distribution

Before a server can present an ML-DSA certificate, each client needs the CA that signed it. The stage `TrustSync` handles this.

1. The operator collects the CA certificates of the post-quantum issuer.
2. It writes them to the `ClusterTrustBundle` `epitaxy.isochore.github.io:workload:<namespace>.<policy>.pqc`, with the namespace of the policy in the label `epitaxy.isochore.github.io/policy-namespace`.
3. Each caller mounts bundles by signer and by this label. The kubelet updates the file in running pods.

```yaml
volumes:
- name: trust
  projected:
    sources:
    - clusterTrustBundle:
        signerName: epitaxy.isochore.github.io/workload
        labelSelector: {matchLabels: {epitaxy.isochore.github.io/policy-namespace: shop}}
        path: pqc.crt
        optional: true
```

Always select this label or the name of one bundle. All policies share the signer, and each author of a policy selects an issuer. Without the label, a caller would trust the CAs of all namespaces.
Only the operator sets the label, and the API server rejects it in `trustBundleSelector`. The other labels on a bundle are the choice of the policy author, so they do not show whose bundle it is.

The operator knows the callers from the CBOM of the workload. A caller is ready when it has one of these:

- a projected volume that selects the bundle by its name, or by the signer and the label `epitaxy.isochore.github.io/policy-namespace`,
- a projected volume with a bundle of another publisher, when `trustBundleSelector` matches the bundle and it contains the anchors,
- a SPIRE volume (`csi.spiffe.io`), when `trustBundleSelector` matches a bundle that SPIRE publishes and it contains the anchors, or
- the annotation `epitaxy.isochore.github.io/trust-synced` with the digest of the CA file, for an application that gets its CA in another way.

The label must be in `matchLabels`, or in `matchExpressions` with the operator `In`. More labels are permitted. The operator does not accept `Exists`, `NotIn` or a selector without the label.

A caller is a service account. All pods with this service account must be ready, so give each client its own service account. A client that shares the service account `default` with the server becomes ready only when the pods of the server mount the bundle too.
The CBOM keeps a caller for 24 hours after its last connection. You can thus change the service account of a client, and the stage still waits for the old one. This occurs when other pods use the old account.

Callers that are not ready are in `status.unsyncedTrustCallers`, and the stage waits.

The check has gaps. The operator does not wait for these callers, so give them the CA before you start the policy:

- callers outside the cluster,
- pods with host networking, and callers behind source address translation, for example through a `NodePort`. The sensor sees the address of a node.

A caller without the CA fails in `PurePQCCanary`, and the breaker counts it.

`ClusterTrustBundle` needs Kubernetes 1.37. A policy with `ClassicalCertWithHybridKEM` needs no trust distribution, because the certificate does not change its type.
