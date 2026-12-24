# Troubleshooting

This page helps you when something does not work during the installation, or when a result is not what you expect.
For an alert or a problem in a running migration, use the [runbooks](runbooks.md).

## Collect the facts first

```sh
kubectl -n valence-system get pods -o wide
kubectl get apiservice v1alpha1.agility.valence.isochore.github.io
kubectl get workloadcryptosummaries,livecboms -A
kubectl get cryptomigrationpolicies -A
kubectl -n <namespace> describe cryptomigrationpolicy <name>
```

Each component writes the reason of a failure to its log. A policy reports its state in conditions, not in events.

## Installation

| Symptom | Cause | Remedy |
| :--- | :--- | :--- |
| `install the chart in namespace valence-system` | The release has another namespace | Add `--namespace valence-system` |
| `ImagePullBackOff` | No images are published | Build and push them, and set `image.registry`. See [Installation](../getting-started/installation.md#4-build-the-images) |
| The probe stays in `CreateContainerError` for more than one minute | The agent did not install the seccomp profile on the node | Look at the agent pod of the same node |
| `the full installation needs Kubernetes 1.36 or later` | The cluster is older | Upgrade the cluster, or set `inventoryOnly=true`. See [Inventory only](../getting-started/installation.md#inventory-only) |
| `no matches for kind "CryptoMigrationPolicy"` | The installation has `inventoryOnly=true` | [Change to the full installation](../getting-started/installation.md#change-to-the-full-installation) |
| The probe exits at once | The kernel has no BTF, or is older than 5.15 | Check `/sys/kernel/btf/vmlinux` and `uname -r` on the node |
| Pods of the agent do not appear | Pod Security Admission rejects a privileged pod | Label the namespace `valence-system` with `pod-security.kubernetes.io/enforce=privileged` |
| `APIService v1alpha1.agility.valence.isochore.github.io` has no `caBundle`, or its message contains `x509` | cert-manager did not copy the CA from the Secret `valence-serving-ca` | When the Secret does not exist, read the operator log. Usually cert-manager is not ready. Otherwise read the log of `cert-manager-cainjector` |
| The APIService shows `FailedDiscoveryCheck` | The kube-apiserver does not reach the pods | Check the NetworkPolicy and the firewall for port 6443 of the pods |
| A policy reacts late to a change of a Gateway or an HTTPRoute | You installed Envoy Gateway after Valence | `kubectl -n valence-system rollout restart deployment/valence-operator` |

## The inventory is empty

No `WorkloadCryptoSummary` exists after two minutes. Follow the data from its source.

1. Make one TLS connection that you control, so that there is something to see:

   ```sh
   kubectl run probe-test --rm -i --restart=Never --image=curlimages/curl -- \
     curl -sk -o /dev/null -w '%{http_code}\n' https://kubernetes.default.svc
   ```

2. Does the probe see handshakes? The counter must increase.

   ```sh
   kubectl -n valence-system port-forward daemonset/valence-probe 9090 &
   curl -s localhost:9090/metrics | grep -E 'valence_tls_handshakes_total|valence_probe_dropped_total'
   ```

   - No line for handshakes: the probe of this node sees no traffic. Check that you look at the node of your pod.
   - Lines with `reason="owner_unknown"`: the probe does not find the pod of an address. Check that it can list pods.
   - Lines with `reason` starting with `telemetry_`: the engine does not answer.

3. Does the engine receive data? Look at its log, and at `valence_cbom_ingest_rejected_total`.

4. Does the engine write? A message with `forbidden` in its log means that the RBAC objects of the chart are missing.

## The inventory shows the wrong thing

| Observation | Explanation |
| :--- | :--- |
| `KEM-LEVEL` stays 0 after a migration | A classical handshake counts for 24 hours if the client has no verified identity, or if it did not connect again. Look at `status.handshakesByGroupClass`, which covers 10 minutes. |
| `OUTBOUND-KEM-LEVEL` is 0 | The workload opened a classical connection to a destination outside the cluster. Look at `status.topClassicalDestinations`. See [Outbound connections](../concepts/live-cbom.md#outbound-connections). |
| `KEM-LEVEL` is 0 for a workload that never serves TLS | Valence has no server posture for it. The value does not mean that it uses a weak algorithm. |
| `SIGNATURE-LEVEL` is 0 with an ML-DSA certificate | The CA or an issuer in the chain has a classical key, or the pod mounts a service account token that the cluster signs with RS256. See [Levels](../concepts/live-cbom.md#levels). |
| A caller appears as a prefix, for example `10.244.1.0/24` | The address belongs to no pod that Valence knows. It is outside the cluster, it is the address of a node, or the pod is some seconds old. Pods with host networking and clients behind source address translation have the address of a node. |
| A workload without traffic is not in the list | The inventory contains what was observed. A certificate that cert-manager issued is enough. |
| A certificate is not in the CBOM | TLS 1.3 encrypts certificates. Valence knows those of cert-manager and of the credential agent. For others, see [Deep discovery](../guides/deep-discovery.md). |
| A workload appears as `host-<node>` | A process in the network namespace of the node made the connection, for example the kubelet. |

## LiveCBOM objects

| Symptom | Cause | Remedy |
| :--- | :--- | :--- |
| The summary has no `latestCbomOciUri` | The engine did not publish yet, the push fails, or `cbom.ociRepository` is empty | Read the engine log. Typical messages are `x509`, `401` and `connection refused` |
| `Verified` is `Unknown`, `RegistryUnavailable` | The API server does not reach the registry | Check the pull Secret, the CA and the egress port. A NetworkPolicy sees the port of the pod, see [Network policies](../getting-started/installation.md#network-policies) |
| `Verified` is `False` | A check of the document failed | See the [runbook](runbooks.md#livecbom-objects-do-not-verify) |
| `forbidden` for a user | `LiveCBOM` needs its own permission | Bind the ClusterRole `valence-livecbom-reader` |

## Policies

Read the condition `TargetResolved` first, then `Conflict`, then the conditions with the prefix `PreFlight`.

| Symptom | Cause | Remedy |
| :--- | :--- | :--- |
| `WorkloadNotFound` | `workloadSelector` compares with the labels of the pod template, not of the Deployment | Correct the selector |
| `MultipleWorkloads` | The selector matches two Deployments | Make it more exact. One policy has one target |
| `UnsupportedListener` | The listener is not HTTPS with `mode: Terminate` | Valence cannot change a passthrough listener. Select the backend pods instead |
| `Conflict` is `True` | An older policy has the same Deployment or the same Gateway | Delete one of the two. For a second listener, add it to `targetRefs` of the older policy |
| `PreFlightCertificateIssuance`, `IssuerMissing` | `classicalFallbackIssuerRef` or `pqcIssuerRef` is not set | Set it, or keep your certificate with `deliveryMode: ExistingCertificate` |
| `PreFlightCertificateIssuance`, `IssuanceFailed` | The issuer rejects the request | The message has the answer of the issuer. For ML-DSA, check both cert-manager gates |
| `TrustSynced` stays `CallersUnsynced`, although the client has the bundle volume | Another pod with the same service account has no such volume. This can be a pod of the target | Give the client its own service account, or mount the bundle in each pod of the account. The old identity stays in the CBOM for 24 hours after its last connection, and counts while other pods use it |
| `TrustSynced` stays `CallersUnsynced`, and the client selects the bundle by a label of your own | A policy author of another namespace can set the same label, so the operator does not accept it | Select the label `valence.isochore.github.io/policy-namespace` with the namespace of the policy |
| `PreFlightPathMss`, `NoTelemetry` | The workload has no traffic | Send traffic |
| `PreFlightPathMss`, `PathMssBelowMinimum` | A tunnel or a VPN makes the packets small | Correct the MTU. Do not skip this check: the large handshake can fail there |
| `PreFlightCredentialReload`, `CredentialNotReloaded` | The application reads its certificate only at its start | Add a reload to the application. A certificate lives 24 hours |
| `PreFlightRuntimeGroups`, `RuntimeGroupsDisabled` | The container sets its own group list | Remove the variable that the message names |
| `PreFlightReplicaScaling`, `ReplicaCanaryHPAConflict` | An autoscaler changes the replicas | Use `UpstreamBackendWeighted`, or remove the autoscaler during the rollout |
| `PreFlightEnvoyPatchPolicyProgrammed`, `NotProgrammed`, and the message has no `jsonPointers` | `enableEnvoyPatchPolicy` is off | See [Installation](../getting-started/installation.md#2-install-envoy-gateway) |
| The same, and the message contains `jsonPointers were found` | With `EnvoySds`, the listener does not take its certificate from the agent | See [Let Valence issue the certificate](../guides/gateway-listener.md#let-valence-issue-the-certificate). `secretName` must be `valence/<namespace>/<policy>/baseline` |
| `PreFlightSdsSecretReference`, `RefsNotResolved` | `enableSDSSecretRef` is off, or the Secret does not exist | The same |
| Traffic stays classical after `HybridEnforced` | The clients offer no hybrid group | `topBlockingLegacyCallers` names them |

The [conditions reference](../reference/conditions.md) has the complete list.

## Pods

| Symptom | Cause | Remedy |
| :--- | :--- | :--- |
| A pod waits with `FailedMount` and `csi.valence.isochore.github.io` | No policy selects the pod yet | Create the policy before the pods, or wait until `TargetResolved` is `True` |
| A new Envoy pod is not ready, or its container `envoy` restarts every five minutes | It waits for its certificate. No listener of the pod accepts connections in this time | Look at the log of the agent on the node and at the operator. The pod becomes ready when the certificate arrives, or at the next start of the container |
| A pod has no annotation `valence.isochore.github.io/injected` | It started before the policy, or while the operator was down | Restart it |
| One container has no `VALENCE_TLS_GROUPS` | It has `envFrom`, or it is an init container | Set the variable yourself. The webhook does not change such a container, because it cannot see the variables from `envFrom` |
| `permission denied` for `tls.key` | The pod sets `fsGroup`, and the process is not in this group | Run the process with this supplementary group, or remove `fsGroup` |
| A gateway sends plaintext to the canary pods | The `BackendTLSPolicy` does not name the canary Service | See [Gateway backend](../guides/gateway-backend.md) |

## Report a defect

Attach the output of the first section, the logs of the operator leader and of the component, and the policy as YAML.
Remove host names and addresses that you do not want to publish. For a security problem, follow [SECURITY.md](../../SECURITY.md).
