# Conditions of CryptoMigrationPolicy

Read the conditions with:

```sh
kubectl get cryptomigrationpolicy <name> -n <namespace> -o jsonpath='{.status.conditions}'
```

Each heading is a condition type. Each row is a reason of that condition.
The condition message gives the names and the numbers for your case.

## `TargetResolved`

| Reason | Status | What happened | What you do |
|---|---|---|---|
| `Resolved` | True | The operator found the target. | Nothing. |
| `ProtectedNamespace` | False | The policy is in a protected namespace. | Move the workload and the policy to another namespace. |
| `NamespaceNotListed` | False | The Helm value `operator.namespaces` has a list without the namespace of the policy, so the operator may not change it. A deleted policy also waits here, when the operator acted on it before. | Add the namespace to the list. |
| `UnsupportedExecutionMode` | False | The operator does not know the execution mode. | Set a supported `executionMode`. |
| `SectionNameRequired` | False | An entry of `targetRefs` has no listener name. | Set its `sectionName`. |
| `GatewayRequired` | False | `DownstreamListenerWeighted` has no Gateway target, or an entry of `targetRefs` is not a Gateway. | Name only listeners of one Gateway in `targetRefs`. |
| `MultipleGateways` | False | `targetRefs` names two Gateways. | Create one policy for each Gateway. |
| `WorkloadSelectorRequired` | False | The execution mode needs a workload selector. | Set `workloadSelector`. |
| `InvalidWorkloadSelector` | False | The selector is empty or not valid. | Set a selector that selects one Deployment. |
| `WorkloadNotFound` | False | No Deployment matches the selector. | Correct the selector, or create the Deployment. |
| `MultipleWorkloads` | False | More than one Deployment matches the selector. Canary Deployments of Epitaxy do not count. | Make the selector match one Deployment. |
| `GatewayNotFound` | False | The Gateway does not exist. | Correct `targetRefs`, or create the Gateway. |
| `ListenerNotFound` | False | The Gateway has no listener with that name. | Correct the `sectionName`. |
| `UnsupportedListener` | False | The listener is not HTTPS with TLS termination. | Target an HTTPS listener in `Terminate` mode. |
| `HTTPRouteRuleUnsupported` | False | A route rule has two baseline Services, or has other backends next to the baseline Service. | Split the route rule, so that it has one backend. |

## `Conflict`

| Reason | Status | What happened | What you do |
|---|---|---|---|
| `NoConflict` | False | No other policy selects the target. | Nothing. |
| `SelectedByOlderPolicy` | True | An older policy selects the same Deployment or the same Gateway, also when it names another listener. | Delete one of the two policies. For a Gateway, name all listeners in one policy. |

## `Progressing`

| Reason | Status | What happened | What you do |
|---|---|---|---|
| `Programming` | False | A new stage or step is not programmed yet. | Wait. If it does not change, read `DataPlaneProgrammed`. |
| `Soaking` | True | The data plane is programmed, and the soak time runs. | Wait. |
| `Complete` | False | The rollout reached its last stage. | Nothing. |
| `BreakerOpen` | False | The circuit breaker tripped. | Find the cause in `status.breaker`. Then set the annotation `epitaxy.isochore.github.io/acknowledge-trip` to `status.breaker.trippedGeneration`. |
| `InsufficientCanarySamples` | True | The canary does not yet have enough fresh handshakes to pass. | Send traffic to the workload, or wait. |
| `NoHybridCallers` | True | No caller made a hybrid handshake with the canary. | Send a hybrid handshake, for example with `openssl s_client -groups X25519MLKEM768`. Or set `downgradeProtection.mode` to `AuditAndAlert`, or accept classical callers. |
| `HybridNotNegotiated` | True | Callers offered hybrid groups, but no handshake used one. | Configure the TLS library of the workload for a hybrid group. |
| `ClassicalCallersBlockEnforcement` | True | Enforcement would cut off callers that offer no hybrid group, or the evidence covers less than its period of 24 hours, or a node does not report, or `epitaxy-cbom-engine` does not update the evidence. The message has the earliest end of the wait. | Upgrade the callers, or wait. With `ProxyReject`, you can add `downgradeProtection.exemptions`. Or set `epitaxy.isochore.github.io/accept-classical-callers` to `status.stageGeneration`. |
| `CanaryPodsNotInjected` | True | Canary pods started without the pod webhook. | Make sure that the operator runs. Then delete those pods. |
| `PodsNotGuarded` | True | The kernel guard does not cover some pods. | Restart the workload. |
| `ProxyProtocolListener` | True | The listener uses the PROXY protocol. | Turn off the PROXY protocol. To keep the client address, use `externalTrafficPolicy: Local`. |

## `DataPlaneProgrammed`

| Reason | Status | What happened | What you do |
|---|---|---|---|
| `Pending` | False | A new generation is not programmed yet. | Wait. |
| `DataPlanePending` | False | A data plane object is not ready. The message names it. | Correct the object that the message names. Examples are an `EnvoyPatchPolicy` that is not accepted, and a canary Deployment that is not rolled out. |
| `AgentsPending` | False | Credential agents did not acknowledge the generation. | Examine the agent pods on the named nodes. |
| `Programmed` | True | The generation is programmed. | Nothing. |

## `RolledBack`

A trip in a canary stage does not set this condition.

| Reason | Status | What happened | What you do |
|---|---|---|---|
| `TripInHybridEnforced` | True | The breaker tripped in `HybridEnforced`, and the policy rolled back. | Find the cause. Then acknowledge the trip. |
| `TripInTrustSync` | True | The breaker tripped in `TrustSync`, and the policy rolled back. | Find the cause. Then acknowledge the trip. |
| `TripInPurePQCEnforced` | True | The breaker tripped in `PurePQCEnforced`, and the policy rolled back. | Find the cause. Then acknowledge the trip. |
| `Resumed` | False | The trip was acknowledged. | Nothing. |

## `RollbackHeld`

The breaker sees failures, and it does not roll back, because the migration is complete or `classicalSunsetDeadline` has passed. The condition is absent when there are no such failures.
The [runbook](../operations/runbooks.md#failures-after-a-finished-migration) has the steps.

| Reason | Status | What happened | What you do |
|---|---|---|---|
| `EwmaBound` | True | The failure rate is higher than the last known baseline. | Find the clients that fail. |
| `AbsoluteCeiling` | True | The failure rate is higher than `maxAbsoluteFailureBps`. | Find the clients that fail. |
| `ClusterBound` | True | The new configuration fails more often than the baseline. | Find the clients that fail. |

## `TrustSynced`

This condition can also have a reason of `TrustBundlePublished`, if publication fails.

| Reason | Status | What happened | What you do |
|---|---|---|---|
| `AnchorUnavailable` | Unknown | The post-quantum test certificate has no CA yet. | Examine `PreFlightCertificateIssuance`. |
| `CallersUnknown` | Unknown | The `LiveCBOM` of the workload is not available. | Make sure that epitaxy-apiserver and the CBOM engine run. |
| `CallersUnsynced` | False | Some callers do not trust the new anchors. They are in `status.unsyncedTrustCallers`. | Project the `ClusterTrustBundle` into the callers, by its name or by the signer and the label `epitaxy.isochore.github.io/policy-namespace`. The operator does not accept a projection by other labels only. SPIRE callers use the `csi.spiffe.io` volume, and `trustBundleSelector` must match the bundle of SPIRE. For other methods, set `epitaxy.isochore.github.io/trust-synced` on the pod. |
| `WaitingForKubelet` | Unknown | The callers select the anchors, and the kubelets did not write them yet. | Wait. |
| `Synced` | True | All in-cluster callers have the anchors. | Nothing. |

## `TrustBundlePublished`

| Reason | Status | What happened | What you do |
|---|---|---|---|
| `Published` | True | The operator published the `ClusterTrustBundle`. | Nothing. |
| `IssuerTrustBundleUnavailable` | False | The operator cannot read the trust bundle of the issuer. | Set `status.trustBundle` of the issuer. |
| `IssuerTrustBundleMismatch` | False | The trust bundle of the issuer lacks the CA of the test certificate. | Correct the trust bundle of the issuer. |
| `ClusterTrustBundleUnavailable` | False | The cluster has no `certificates.k8s.io/v1` `ClusterTrustBundle`. | Use Kubernetes 1.37 or later. |
| `TrustBundleRejected` | False | The API server rejected the bundle. | Correct the certificates that the message names. |

## `SessionTicketsNotManaged`

| Reason | Status | What happened | What you do |
|---|---|---|---|
| `DeliveryModeWithoutSds` | True | The delivery mode is not `EnvoySds`, so Epitaxy does not manage session ticket keys. | Manage the session ticket keys in the workload. |

## `ClassicalCallers`

| Reason | Status | What happened | What you do |
|---|---|---|---|
| `NoTelemetry` | Unknown | No server handshakes are reported yet. | Send traffic. Make sure that the probe runs. |
| `NodesNotObserved` | Unknown | No caller without a hybrid group is known, but the probe of a node with a pod of the workload does not report. | Make sure that `epitaxy-probe` runs on the nodes in the message. |
| `None` | False | Each caller since the start of the evidence offers a hybrid group. | Nothing. |
| `CutOffByEnforcement` | True | Some callers of the last 24 hours offer no hybrid group, and the enforced stages will cut them off. | Upgrade the callers before enforcement. |
| `Observed` | True | Some callers of the last 24 hours offer no hybrid group. `AuditAndAlert` continues to serve them. | Upgrade the callers. |

## `PodsGuarded`

The policy has this condition only with `SocketReset`, in `PurePQCCanary` and the enforced stages.

| Reason | Status | What happened | What you do |
|---|---|---|---|
| `AllGuarded` | True | The kernel guard covers each running pod. | Nothing. |
| `PodsNotGuarded` | False | The guard skips pods without the canary label and the injected annotation. | Restart the workload, so that the pod webhook configures the pods. |

## Preflight checks

Each preflight check is a condition with status `True`, `False`, or `Unknown`.
If `requirePreFlightChecks` is `false`, only a check that the policy cannot work with stops the rollout.

All checks can have these reasons:

| Reason | Status | What happened | What you do |
|---|---|---|---|
| `Passed` | True | The check passed. | Nothing. |
| `NotApplicable` | True | The check does not apply to this policy. | Nothing. |
| `Pending` | Unknown | The check has no result yet. For an external issuer, approval of the request can be pending. | Wait. Give the approver the verb `approve` on the signer. |

## `PreFlightPathMss`

| Reason | Status | What happened | What you do |
|---|---|---|---|
| `NoTelemetry` | Unknown | No caller MSS is reported yet. | Send traffic. |
| `PathMssBelowMinimum` | False | Caller paths have a small maximum segment size. | Correct the MTU of the path, or change `--preflight-min-mss`. |
| `HandshakeRetransmissions` | False | Handshakes need too many retransmissions. | Correct the packet loss, or change `--preflight-max-retrans-ratio`. |

The retransmissions include a ClientHello whose first segment did not arrive. A path that drops large packets without an ICMP error has this effect on hybrid clients.
The check cannot see a ClientHello that is lost completely. With the default ratio, it also passes when less than 2 percent of the handshakes have the problem.

## `PreFlightDataPlaneGroups`

| Reason | Status | What happened | What you do |
|---|---|---|---|
| `FipsGroupUnavailable` | False | Envoy does not offer a FIPS hybrid group. | Use an Envoy that offers `SecP256r1MLKEM768` or `SecP384r1MLKEM1024`. |
| `NoSupportedGroup` | False | Envoy offers no group of `preferredTlsGroups`. | Change `preferredTlsGroups`, or upgrade Envoy. |

## `PreFlightClientAddress`

| Reason | Status | What happened | What you do |
|---|---|---|---|
| `ProxyProtocolListener` | False | The listener uses the PROXY protocol. | Turn off the PROXY protocol, and use `externalTrafficPolicy: Local`. |

## `PreFlightCredentialDelivery`

| Reason | Status | What happened | What you do |
|---|---|---|---|
| `EnvoyCredentialUnsupported` | False | Envoy cannot serve the credential type. | Use a native workload with `deliveryMode` `EpitaxyCsiEphemeral`. |
| `DeliveryModeUnsupported` | False | The delivery mode cannot deliver the credential. | Use the delivery mode that the message names. |
| `TelemetryVolumeMissing` | False | With `ExistingCertificate`, an Envoy pod has no `csi.epitaxy.isochore.github.io` volume with `mode: telemetry` for this policy. | Set the volume in the `EnvoyProxy`, and restart the pods that the message names. |
| `NoPods` | Unknown | With `ExistingCertificate`, the Gateway has no Envoy pod. | Start at least one pod. |
| `AgentKeyUnsupported` | False | The credential agent cannot generate the key type. | Use a composite with ECDSA P-256, P-384, P-521, or Ed25519. |

## `PreFlightCertificateIssuance`

| Reason | Status | What happened | What you do |
|---|---|---|---|
| `IssuerMissing` | False | The policy has no issuer for a credential slot. | Set the issuer reference. |
| `NoPods` | Unknown | The target has no pod. | Start at least one pod. |
| `UnsupportedAlgorithm` | Unknown | The operator cannot make a test request for the algorithm. | Change `targetSignatureAlgorithm`. |
| `CompositeRequestRejected` | False | The cert-manager webhook rejects the composite CSR. | Run `kubectl label namespace <namespace> cert-manager.io/disable-validation=true`. |
| `IssuanceFailed` | False | The issuer did not issue the test certificate. | Correct the issuer. The message gives the error. |

## `PreFlightTrustAnchors`

| Reason | Status | What happened | What you do |
|---|---|---|---|
| `NotMerkleTreeCertificate` | False | The issuer does not sign Merkle Tree certificates. | Use an issuer of Merkle Tree certificates. |
| `TrustAnchorIDMissing` | False | The certificate has no usable trust anchor ID. | Correct the issuer. |
| `IssuerTrustBundleUnavailable` | False | The operator cannot read the trust bundle of the issuer. | Set `status.trustBundle` of the issuer. |
| `IssuerTrustBundleMismatch` | False | The trust bundle of the issuer lacks the CA of the test certificate. | Correct the trust bundle of the issuer. |

## `PreFlightKeyUsage`

| Reason | Status | What happened | What you do |
|---|---|---|---|
| `UnknownAlgorithm` | False | The algorithm is not in the [algorithm registry](algorithms.md). | Change `targetSignatureAlgorithm`. |
| `WrongKeyAlgorithm` | False | The test certificate has another key type. | Correct the issuer. |
| `ForbiddenKeyUsage` | False | The certificate asserts a key usage that the algorithm does not permit. | Correct the issuer profile. |
| `MissingKeyUsage` | False | The certificate asserts no signature key usage. | Correct the issuer profile. |

## `PreFlightQuicAmplification`

| Reason | Status | What happened | What you do |
|---|---|---|---|
| `AmplificationLimitExceeded` | False | The handshake is larger than the QUIC limit of 3,600 bytes. | Enable QUIC Retry. A classical certificate also fits. An ML-DSA certificate does not, also with elision. |

## `PreFlightEnvoyPatchPolicyProgrammed`

| Reason | Status | What happened | What you do |
|---|---|---|---|
| `NotProgrammed` | False | Envoy Gateway did not program the test `EnvoyPatchPolicy`. | Enable `EnvoyPatchPolicy` in Envoy Gateway. If the message has `jsonPointers were found`, point the listener to the certificate reference of the agent. |

## `PreFlightSdsSecretReference`

| Reason | Status | What happened | What you do |
|---|---|---|---|
| `DeliveryModeUnsupported` | False | `DownstreamListenerWeighted` needs `deliveryMode` `EnvoySds` or `ExistingCertificate`. | Set one of these modes. |
| `NoCertificateRef` | False | The listener has no `certificateRefs`. | Add a certificate reference to the listener. |
| `RefsNotResolved` | False | The listener does not report `ResolvedRefs=True`. | Correct the certificate reference. |

## `PreFlightCredentialReload`

| Reason | Status | What happened | What you do |
|---|---|---|---|
| `CredentialNotReloaded` | False | No process opened the rotated `tls.crt` within 5 minutes. | Make the workload reload its certificate files. |
| `NoPods` | Unknown | The policy has no scheduled pod. | Start at least one pod. |

## `PreFlightRuntimeGroups`

| Reason | Status | What happened | What you do |
|---|---|---|---|
| `RuntimeGroupsDisabled` | False | A runtime setting of the pod turns off the hybrid groups. | Remove the setting that the message names. |

## `PreFlightReplicaScaling`

| Reason | Status | What happened | What you do |
|---|---|---|---|
| `ReplicaCanaryHPAConflict` | False | A `HorizontalPodAutoscaler` scales the target of a `ReplicaCanary` policy. | Remove the autoscaler for the time of the rollout. |

## `PreFlightKernelGuard`

| Reason | Status | What happened | What you do |
|---|---|---|---|
| `SocketResetNeedsNativePods` | False | `SocketReset` cannot guard Envoy pods. | Set `downgradeProtection.mode` to `ProxyReject`. |
| `NoTelemetry` | Unknown | No node reports a kernel guard self-test. | Make sure that the probe runs. |
| `KernelGuardUnsupported` | False | The self-test failed on some nodes. | Upgrade the kernel of those nodes, or use `ProxyReject`. |
| `NodesNotReported` | Unknown | Some nodes did not report a self-test. | Examine the probe pods on those nodes. |

## `PreFlightFeatureGates`

| Reason | Status | What happened | What you do |
|---|---|---|---|
| `FeatureGateDisabled` | False | The policy needs a [feature gate](feature-gates.md) that is off. | Enable the gate. |
| `PodCertificateKeyUnsupported` | False | The API server rejects the pod certificate key type. | Enable the Kubernetes feature gate `PodCertificateMLDSA` (1.38 or later). Then restart epitaxy-operator. |

## Circuit breaker reasons

`status.breaker.reason` gives the cause of a trip.

| Reason | Cause |
|---|---|
| `ClusterBound` | The canary failure rate is above the baseline failure rate by more than the permitted excess. |
| `EwmaBound` | The canary failure rate is above the recorded baseline by more than the permitted excess. |
| `AbsoluteCeiling` | The canary failure rate is above the absolute limit. |
| `LocalFuse` | A credential agent tripped its local breaker. |
