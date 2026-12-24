# Security model

This page tells you which privileges each component has, what an attacker gains from each one, and which attacks Valence does and does not stop.
Give it to the person who approves the installation.

## Trust boundaries

- The network is not trusted. All handshake data is attacker input. The kernel programs and the parsers have fixed limits.
- A node is trusted for its own pods only. The probe and the agent of a node can report and request only for pods that run there. The receiver checks this against the node name in the service account token.
- The registry is not trusted. The API server verifies each document before it returns one.
- The Kubernetes API and cert-manager are trusted. A person who can create a `CryptoMigrationPolicy` can change how the workload in that namespace serves TLS. Treat this permission like the permission to edit the Deployment.
- The namespace of the Envoy Gateway controller is trusted for every Gateway that this controller serves. See [The namespace of Envoy Gateway](#the-namespace-of-envoy-gateway).

## Privileges of each component

| Component | Linux privileges | Kubernetes privileges | A compromise gives |
| :--- | :--- | :--- | :--- |
| Probe | `CAP_BPF`, `CAP_NET_ADMIN`; read-only root; seccomp profile; no host PID, no host network; AppArmor `Unconfined`, SELinux type `spc_t` | Reads pods and policies. No Secrets | Metadata of the traffic on the node. With these capabilities, also the power to read and drop packets of the node |
| Probe with `inventoryOnly` | The same as the probe, but with the seccomp profile of the container runtime (`RuntimeDefault`) | The same | The same |
| Probe with deep discovery | Adds host PID, `CAP_PERFMON`, `CAP_SYS_PTRACE` to the probe | The same | All private keys and service account tokens on the node |
| Credential agent | Privileged container, because it mounts volumes into pods | Reads pods. No Secrets, cannot sign | All pods on the node, with their Secrets. Not other nodes |
| CBOM engine | None | Reads workloads and certificates. Two Secrets by name: signing key, registry password | Forged CBOM documents |
| Operator | None | Changes Deployments, Services, HTTPRoutes, pods. Reads EndpointSlices and webhook configurations. Creates `CertificateRequest`. Secrets in `valence-system` only | The cluster: it can patch Deployments in every namespace. It also signs certificates for the pods of each policy |
| API server | None | Token and access reviews. No Secrets | False answers for `LiveCBOM` |

The probe runs without an AppArmor profile, because the default profile denies writes to the BPF file system. It has the SELinux type `spc_t`, because the usual type `container_t` may not load BPF programs. The two capabilities, the seccomp profile and the read-only root file system confine the probe. With `container_t`, SELinux denies `map_create` and `prog_load`, and the probe stops. After an uninstall, the DaemonSet `valence-probe-cleanup` runs with the same two profiles and as root, but without a capability and without a token.

On a node with SELinux, a `csi.valence.isochore.github.io` volume gets the label of its pod, with the categories of the pod. A container of another pod cannot read the private key, even when it reaches the directory of the volume on the node.
The kubelet sets this label only on a volume without `readOnly: true`. The volume that the webhook adds has read-only mounts instead. Do the same in your own manifests: with `readOnly: true` on the volume, each container that reaches the directory can read the key.

A pod can change the content of its own `csi.valence.isochore.github.io` volume. The agent follows no link in the volume and does not read the files back. A pod can damage its own credentials or delay their renewal, but not those of another pod.
The agent gives certificates and session ticket keys only to a pod that the operator bound to the policy. A volume that names a policy is not sufficient.

With the Helm value `inventoryOnly: true`, only the probe and the CBOM engine run. No component is privileged, and none can change a workload.

The chart tests compare the rendered privileges with three lists: [`privileges.txt`](../../charts/valence/testdata/privileges.txt) for the default installation, [`privileges-inventory-only.txt`](../../charts/valence/testdata/privileges-inventory-only.txt) with `inventoryOnly` and [`privileges-deep-discovery.txt`](../../charts/valence/testdata/privileges-deep-discovery.txt) with deep discovery.
A change in a later version is visible in the difference of these files.

## Connections between the components

All connections use TLS 1.3 with `X25519MLKEM768`, and certificates from a CA that the chart creates for this purpose.
With `inventoryOnly`, a hook Job of the chart creates this CA and the certificate of the engine, and then discards the key of the CA. The key of the engine is in the Secret `valence-cbom-engine-tls`, and not in the Helm release. The probe mounts a ConfigMap with the CA only.
A caller authenticates with a service account token of 1 hour lifetime. The audience names one receiver, so a stolen token does not work elsewhere.
For an agent, the operator answers a signing request only when:

1. the token belongs to the service account of the agent and to a pod on the same node,
2. the target pod runs on this node, and
3. exactly one policy selects the target pod.

A policy selects pods by their labels, but a label does not prove who made a pod. The pod must therefore also run in the namespace of the policy.
The proxies of a Gateway are the one exception: they can also run in the namespace of the Envoy Gateway controller.

A policy never selects a static pod. The kubelet of a node can create the API object of a static pod, a mirror pod, in every namespace and with every label. A compromised node would otherwise get the certificate of a workload that does not run there.
Static pods stay in the inventory.

## The namespace of Envoy Gateway

By default, Envoy Gateway runs the proxies of all Gateways in the namespace of its controller. Name it in the Helm value `envoyGatewayNamespace` when it is not `envoy-gateway-system`. Valence protects this namespace automatically.

A person who can create a pod there can get the certificate of each listener that a policy with `deliveryMode: EnvoySds` moves. This is also true without Valence: a pod there can use the client certificate of the proxies and read the TLS keys of all its Gateways.
Do not give tenants access to this namespace.

An `EnvoyProxy` object gives a similar power. With it, a person selects the image and the labels of the proxy pods and can patch their Deployment. Permit tenants to create a Gateway, but not to write an `EnvoyProxy`.
When tenants need their own `EnvoyProxy`, set `provider.kubernetes.deploy.type: GatewayNamespace` in the configuration of Envoy Gateway. Each proxy then runs in the namespace of its Gateway, with an identity of its own.

## Threats

| Threat | What Valence does | What remains |
| :--- | :--- | :--- |
| An attacker records traffic and decrypts it later | Moves key exchange to hybrid groups, and shows which workloads are left | Traffic that was recorded before the migration |
| An active attacker removes the hybrid group from a handshake | TLS 1.3 protects the negotiation. Valence reports a weaker connection, and can reject it | In `AuditAndAlert`, the connection works |
| Larger handshakes break clients | PreFlight checks, canary steps, two breakers | Clients that never connect during the canary |
| Tokens signed with RS256 after TLS is migrated | Reports the token algorithm in the CBOM and in the signature level | Valence does not change tokens |
| A policy author publishes a CA for the clients of another namespace | The operator sets the namespace of the policy on each trust bundle, and the projections of Valence select it | A client that selects bundles without this label trusts the CAs of all namespaces |
| A flood of handshakes exhausts the probe | Fixed map sizes, a limit for each prefix, counters for lost data | Missing data in the inventory during the flood |
| An attacker causes failures to stop a rollout | A limit for each prefix and second | One prefix can stop the rollout of a service with up to 1,000 handshakes per second. The result is the safe state: classical or hybrid service continues |
| An attacker sends many good handshakes to hide failures | The same limit applies to good handshakes | A few prefixes can hide a small regression of a service with little traffic |
| Webhooks or rules lock the cluster | Protected namespaces, `failurePolicy: Ignore`, a break-glass annotation, a canary endpoint before each certificate change | With `failurePolicy: Fail`, a stopped operator blocks some objects outside the protected namespaces |
| A compromised node asks for certificates | Only for pods on this node, and not for mirror pods | The attacker already controls these pods |
| A tenant gives a pod the labels of a Gateway proxy | A policy selects only pods of its own namespace and of the Envoy Gateway namespace | A person who can create pods in the Envoy Gateway namespace |
| A changed document in the registry | Signature, digest and binding to the workload | A stolen signing key. Rotate it |

## Protected namespaces

Valence never changes, selects or guards workloads in these namespaces:

`kube-system`, `kube-public`, `kube-node-lease`, `valence-system`, `cert-manager`, `spire-system`, `spire`, `istio-system`, `envoy-gateway-system`, `gke-managed-system`

Add your own with the Helm value `protectedNamespaces`. The namespace in `envoyGatewayNamespace` is protected too. The webhooks exclude these namespaces twice, in the selector and in a match condition, so one wrong edit does not include them.

The chart owns the webhook configurations and the `APIService`, and the operator can only read them. Nothing restores a changed or deleted one until the next `helm upgrade`. cert-manager writes only the `caBundle` again. Permit nobody else to change them, and watch them in the audit log.

The list also protects the way back: when Valence itself fails, you can still change cert-manager, the network plugin and Valence.

## Break glass

A person in the group `valence:break-glass` or `system:masters` can set the annotation `valence.isochore.github.io/emergency-bypass: "true"` on an object. The sunset webhook then permits the object.
A `ValidatingAdmissionPolicy` rejects the annotation from everyone else. It runs in the kube-apiserver and works when the operator is down.
Each use increments `valence_admission_emergency_bypass_total`.

On a pod, the annotation only prevents the injection. The policy does not guard it there, because a rejection would block the ReplicaSet controller.

## Data that leaves the cluster

Valence sends CBOM documents to the registry that you configure, if any, and metrics to the OTLP endpoint that you configure. It contacts nothing else.
A document describes the internal structure of your cluster: workload names, peers and algorithms. Give the registry the access rules of an internal inventory.
Client addresses appear in it only as `/24` or `/48` prefixes. The probes send complete addresses to the engine, which does not store them.
