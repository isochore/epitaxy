# Security model

This page tells you which privileges each component has, what an attacker gains from each one, and which attacks Epitaxy does and does not stop.
Give it to the person who approves the installation.

Epitaxy has no release yet, and its API version is `v1alpha1`. The test suites run in kind clusters and in a Linux virtual machine on arm64.

## Trust boundaries

- The network is not trusted. All handshake data is attacker input. The kernel programs and the parsers have fixed limits.
- A node is trusted for its own pods only. The probe and the agent of a node can report and request only for pods that run there. The receiver checks this against the node name in the service account token.
- The registry is not trusted. The API server verifies each document before it returns one.
- The Kubernetes API and cert-manager are trusted. A person who can create a `CryptoMigrationPolicy` can change how the workload in that namespace serves TLS. Treat this permission like the permission to edit the Deployment.
- The namespace of the Envoy Gateway controller is trusted for every Gateway that this controller serves. See [The namespace of Envoy Gateway](#the-namespace-of-envoy-gateway).

## Privileges of each component

| Component | Linux privileges | Kubernetes privileges | A compromise gives |
| :--- | :--- | :--- | :--- |
| Probe | `CAP_BPF`, `CAP_NET_ADMIN`; read-only root; seccomp profile; no host PID, no host network; AppArmor `Unconfined`, SELinux type `spc_t` | Reads pods and policies. No Secrets | Metadata of the traffic on the node. With these capabilities, also the power to read, redirect and drop packets of the node. False telemetry for the pods of the node |
| Probe with `inventoryOnly` | The same as the probe, but with the seccomp profile of the container runtime (`RuntimeDefault`) | The same | The same |
| Probe with deep discovery | Adds host PID, `CAP_PERFMON`, `CAP_SYS_PTRACE` to the probe | The same | All private keys and service account tokens on the node |
| Credential agent | Privileged container, because it mounts volumes into pods | Reads pods. No Secrets, cannot sign | The node: all its pods, with their Secrets and service account tokens. This includes the powers of each Epitaxy component that runs there |
| CBOM engine | None | Reads workloads and certificates. Writes all `WorkloadCryptoSummary` objects. Two Secrets by name: signing key, registry password. One ConfigMap by name: the public keys | Forged CBOM documents and summaries, and false evidence for each rollout |
| Operator | None | Changes Deployments, Services, HTTPRoutes, EnvoyPatchPolicies, pods. Creates `CertificateRequest`. Reads EndpointSlices and webhook configurations. Secrets in `epitaxy-system` only | The cluster. With the Helm value `operator.namespaces`, the listed namespaces and the powers in [A compromised operator](#a-compromised-operator) |
| API server | None | Reads summaries. Token and access reviews. No Secrets | False answers for `LiveCBOM`, which the stage `TrustSync` also reads |

The probe runs without an AppArmor profile, because the default profile denies writes to the BPF file system. It has the SELinux type `spc_t`, because the usual type `container_t` may not load BPF programs. The two capabilities, the seccomp profile and the read-only root file system confine the probe. With `container_t`, SELinux denies `map_create` and `prog_load`, and the probe stops. After an uninstall, the DaemonSet `epitaxy-probe-cleanup` runs with the same two profiles and as root, but without a capability and without a token.

On a node with SELinux, a `csi.epitaxy.isochore.github.io` volume gets the label of its pod, with the categories of the pod. A container of another pod cannot read the private key, even when it reaches the directory of the volume on the node.
The kubelet sets this label only on a volume without `readOnly: true`. The volume that the webhook adds has read-only mounts instead. Do the same in your own manifests: with `readOnly: true` on the volume, each container that reaches the directory can read the key.

A pod can change the content of its own `csi.epitaxy.isochore.github.io` volume. The agent follows no link in the volume and does not read the files back. A pod can damage its own credentials or delay their renewal, but not those of another pod.
The agent gives certificates and session ticket keys only to a pod that the operator bound to the policy. A volume that names a policy is not sufficient.

With the Helm value `inventoryOnly: true`, only the probe and the CBOM engine run. No container is privileged, and no component has a permission to change a workload. The probe keeps its two capabilities.

The chart tests compare the rendered privileges with lists: [`privileges.txt`](../../charts/epitaxy/testdata/privileges.txt) for the default installation, [`privileges-inventory-only.txt`](../../charts/epitaxy/testdata/privileges-inventory-only.txt) with `inventoryOnly` and [`privileges-deep-discovery.txt`](../../charts/epitaxy/testdata/privileges-deep-discovery.txt) with deep discovery.
[`privileges-operator-cluster.txt`](../../charts/epitaxy/testdata/privileges-operator-cluster.txt) and [`privileges-operator-namespaces.txt`](../../charts/epitaxy/testdata/privileges-operator-namespaces.txt) have the permissions that `operator.namespaces` limits, without and with a list.
A change in a later version is visible in the difference of these files.

## A compromised operator

By default, `operator.namespaces` is empty, and the operator can patch and create Deployments in every namespace. An attacker with its token can start a pod with any service account and with any privilege, so the attacker has the cluster.

With a list, the ClusterRole `epitaxy-operator-workloads` has a RoleBinding in each listed namespace, and no ClusterRoleBinding. It holds each permission to change a Deployment, a Service, an HTTPRoute, an EnvoyPatchPolicy, a CertificateRequest, a pod or the specification of a policy. The pod webhook selects only the listed namespaces. The operator cannot change this selection, because it cannot write webhook configurations.

An attacker with the token and the keys of the operator can then still do this:

- Control the listed namespaces: their workloads, the service accounts and Secrets that a pod there can use, and the traffic of their Gateways. The attacker can also change each new pod there through the webhook.
- Change traffic outside the listed namespaces through shared Gateways. An HTTPRoute of a listed namespace can attach to each Gateway that accepts its namespace. With `mergeGateways` in the `EnvoyProxy`, an EnvoyPatchPolicy of a listed namespace changes all Gateways of the GatewayClass.
- Reach the nodes from a listed namespace with a privileged pod, unless Pod Security Admission forbids this pod. Enforce the level `baseline` or `restricted` in each listed namespace. Without it, the list does not contain an attacker, because a node holds the credentials of its other pods.
- Read and write the Secrets of `epitaxy-system`: the CA of the internal connections, the CA keys of pod certificates, the session ticket keys, the key that signs CBOM documents and the password of the registry. Read the Helm release there.
- Get certificates from each ClusterIssuer that cert-manager approves for `epitaxy-system`.
- Sign pod certificates of the signer `epitaxy.isochore.github.io/workload` for pods in all namespaces, and change the trust bundles of this signer.
- Change the status of all policies and sunset rules. The status of a policy selects its pods, so the attacker can send false credentials and directives to the agents for pods in each namespace that has a policy. This can stop the TLS traffic of these pods.
- Deny the creation and the change of the objects that the sunset webhook watches, in all namespaces that are not protected, and read these objects. The attacker cannot change them.
- Read what the operator reads in all namespaces, for example pods, Deployments and Services, but not Secrets.
- Take the place of the server behind the `LiveCBOM` API, because the attacker has the CA that the kube-apiserver trusts for it. The attacker must also receive the traffic of the Service `epitaxy-apiserver`.

The `ValidatingAdmissionPolicy` `epitaxy-operator` closes what RBAC cannot express. It denies the operator an `APIService` other than the one that tests a new certificate, a service account token or a Helm release as a Secret, new `externalIPs` of a Service, and a `ClusterTrustBundle` of another signer. Do not remove it: without it, each of these gives more than the list permits.

A policy in a namespace without an entry gets `TargetResolved=False` with the reason `NamespaceNotListed`, and the operator changes nothing.

## Connections between the components

The gRPC connections between the components and the access log stream of Envoy use TLS 1.3 with `X25519MLKEM768` only. Their certificates come from a CA that the chart creates for this purpose.
The other connections have no such minimum:

- The kube-apiserver and the servers for webhooks and `LiveCBOM` use the group that both sides support.
- The registry selects from the groups that Epitaxy offers.
- The probe, the engine and the agent send their metrics and the downgrade events to the OTLP collector without encryption, because they support only an `http://` endpoint.
- The `/metrics` endpoints use HTTP without encryption.

With `inventoryOnly`, a hook Job of the chart creates this CA and the certificate of the engine, and then discards the key of the CA. The key of the engine is in the Secret `epitaxy-cbom-engine-tls`, and not in the Helm release. The probe mounts a ConfigMap with the CA only.
A caller authenticates with a service account token of 1 hour lifetime. The audience names one receiver, so a stolen token does not work at another receiver. Envoy uses a client certificate in place of a token.
For an agent, the operator answers a signing request only when:

1. the token belongs to the service account of the agent and to a pod on the same node,
2. the target pod runs on this node, and
3. exactly one policy selects the target pod.

A policy selects pods by their labels, but a label does not prove who made a pod. The pod must therefore also run in the namespace of the policy.
The proxies of a Gateway are the one exception: they can also run in the namespace of the Envoy Gateway controller.

A policy never selects a static pod. The kubelet of a node can create the API object of a static pod, a mirror pod, in every namespace and with every label. A compromised node would otherwise get the certificate of a workload that does not run there.
Static pods stay in the inventory. The kernel guard never covers them, because a person can create a pod that claims to be the mirror pod of a static pod.

## The namespace of Envoy Gateway

By default, Envoy Gateway runs the proxies of all Gateways in the namespace of its controller. Name it in the Helm value `envoyGatewayNamespace` when it is not `envoy-gateway-system`. Epitaxy protects this namespace automatically.

A person who can create a pod there can get the certificate of each listener that a policy with `deliveryMode: EnvoySds` moves. This is also true without Epitaxy: a pod there can use the client certificate of the proxies and read the TLS keys of all its Gateways.
Do not give tenants access to this namespace.

An `EnvoyProxy` object gives a similar power. With it, a person selects the image and the labels of the proxy pods and can patch their Deployment. Permit tenants to create a Gateway, but not to write an `EnvoyProxy`.
When tenants need their own `EnvoyProxy`, set `provider.kubernetes.deploy.type: GatewayNamespace` in the configuration of Envoy Gateway. Each proxy then runs in the namespace of its Gateway, with an identity of its own.

## Threats

| Threat | What Epitaxy does | What remains |
| :--- | :--- | :--- |
| An attacker records traffic and decrypts it later | Moves key exchange to hybrid groups, and shows which workloads are left | Traffic that was recorded before the migration |
| An active attacker removes the hybrid group from a handshake | TLS 1.3 protects the negotiation. Epitaxy reports a weaker connection, and can reject it | In `AuditAndAlert`, the connection works |
| Larger handshakes break clients | PreFlight checks, canary steps, two breakers | Clients that never connect during the canary |
| Tokens signed with RS256 after TLS is migrated | Reports the token algorithm in the CBOM and in the signature level | Epitaxy does not change tokens |
| A policy author publishes a CA for the clients of another namespace | The operator sets the namespace of the policy on each trust bundle, and the projections of Epitaxy select it | A client that selects bundles without this label trusts the CAs of all namespaces |
| A flood of handshakes exhausts the probe | Fixed map sizes, a limit for each prefix, counters for lost data | Missing data in the inventory during the flood |
| An attacker causes failures to stop a rollout | A limit for each prefix and second. QUIC handshakes without Retry share the limit of one prefix | In the attack test, one prefix stops the rollout of a service with 1,000 handshakes per second. In the step of 5 percent, it also does this at 10,000. The result is the safe state: classical or hybrid service continues |
| An attacker sends many good handshakes to hide failures | The same limit applies to good handshakes | In the attack test, 1 to 13 prefixes hide a regression of 5 percent in a service with 100 handshakes per second. In the step of 98 percent, 2 prefixes that cause failures in the baseline are sufficient at 10,000 |
| Webhooks or rules lock the cluster | Protected namespaces, `failurePolicy: Ignore`, a break-glass annotation, a canary endpoint before each certificate change | With `failurePolicy: Fail`, a stopped operator blocks some objects outside the protected namespaces |
| A compromised node asks for certificates | Only for pods on this node, and not for mirror pods | The attacker already controls these pods |
| A tenant gives a pod the labels of a Gateway proxy | A policy selects only pods of its own namespace and of the Envoy Gateway namespace | A person who can create pods in the Envoy Gateway namespace |
| A changed document in the registry | Signature, digest and binding to the workload | A stolen signing key. Rotate it |
| A person who can write the status of a summary names a false document | A new engine leader accepts a document only from the repository of the workload and with a signature of a CBOM key. It signs no other document. A summary counts only for the workload of its own namespace and name, and for a node only in `epitaxy-system` | The pending ratchet marks and the caller evidence in this status have no signature. An older document of the same workload is also accepted |

## Protected namespaces

Epitaxy does not change, select or guard workloads in these namespaces. The one exception is the proxies of a Gateway in the namespace of the Envoy Gateway controller: a policy can select them and give them certificates. The probe also observes the workloads in these namespaces.

`kube-system`, `kube-public`, `kube-node-lease`, `epitaxy-system`, `cert-manager`, `spire-system`, `spire`, `istio-system`, `envoy-gateway-system`, `gke-managed-system`

Add your own with the Helm value `protectedNamespaces`. The namespace in `envoyGatewayNamespace` is protected too. The webhooks exclude these namespaces twice, in the selector and in a match condition, so one wrong edit does not include them.

The chart owns the webhook configurations and the `APIService`, and the operator can only read them. Nothing restores a changed or deleted one until the next `helm upgrade`. cert-manager writes only the `caBundle` again. Permit nobody else to change them, and watch them in the audit log.

The list also protects the way back: when Epitaxy itself fails, you can still change cert-manager, the network plugin and Epitaxy.

## Break glass

A person in the group `epitaxy:break-glass` or `system:masters` can set the annotation `epitaxy.isochore.github.io/emergency-bypass: "true"` on an object. The sunset webhook then permits the object.
A `ValidatingAdmissionPolicy` rejects the annotation from everyone else. It runs in the kube-apiserver and works when the operator is down.
Each use that the operator receives increments `epitaxy_admission_emergency_bypass_total`. While the operator is down, nothing counts a use.

On a pod, the annotation only prevents the injection. The policy does not guard it there, because a rejection would block the ReplicaSet controller.

## Data that leaves the cluster

Epitaxy sends CBOM documents to the registry that you configure, if any, and metrics and downgrade events to the OTLP endpoint that you configure.
The engine and the API server also contact the token server that the registry names, and send it the credentials of the registry. With the engine flag `--oidc-issuer`, which the chart does not set, the engine reads the public keys of these issuers. Epitaxy contacts no other server outside the cluster.
A document describes the internal structure of your cluster: workload names, peers and algorithms. Give the registry the access rules of an internal inventory.
A document contains no client address. The summaries and the metrics have only `/24` or `/48` prefixes. The probes and the access logs of Envoy send complete addresses to the engine, which does not store them.
