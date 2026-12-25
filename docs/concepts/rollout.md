# Rollout

This page explains how a `CryptoMigrationPolicy` changes a workload: the stages, the canary cohorts, and the evidence that each step needs.
After you read it, you can choose an execution mode and predict what the policy does next.

## The stages

A policy moves through fixed stages. Each canary stage has steps, for example 5, 25, 50 and 98 percent.

```mermaid
stateDiagram-v2
  [*] --> Observe
  Observe --> PreFlight: soak passed, enough baseline handshakes
  PreFlight --> HybridCanary: all checks passed
  HybridCanary --> HybridCanary: next step
  HybridCanary --> HybridEnforced: last step passed
  HybridEnforced --> [*]: strategy ClassicalCertWithHybridKEM
  HybridEnforced --> TrustSync: soak passed, session keys drained
  TrustSync --> PurePQCCanary: callers trust the new CA
  PurePQCCanary --> PurePQCCanary: next step
  PurePQCCanary --> PurePQCEnforced: last step passed
  PurePQCEnforced --> [*]
  HybridEnforced --> RolledBack: trip before Complete
  TrustSync --> RolledBack: trip
  PurePQCEnforced --> RolledBack: trip
  RolledBack --> HybridCanary: acknowledged
  RolledBack --> PurePQCCanary: acknowledged, trip in PurePQCEnforced
```

| Stage | What runs | What ends it |
| :--- | :--- | :--- |
| `Observe` | The old configuration. Epitaxy measures the baseline. | `stepSoakDuration`, and `minBaselineSampleHandshakes` handshakes in the breaker window |
| `PreFlight` | The old configuration. Epitaxy checks the path, the issuers, the data plane and the nodes. | All checks pass |
| `HybridCanary` | A part of the traffic uses hybrid groups with the classical certificate. | The evidence gate of the last step |
| `HybridEnforced` | All traffic can use hybrid groups. The downgrade mode acts. | A soak. When a session ticket key drains at that time, also the end of the drain |
| `TrustSync` | As before. Epitaxy publishes the post-quantum CA and waits for the callers. | No caller in `status.unsyncedTrustCallers`, and valid test certificates |
| `PurePQCCanary` | A part of the traffic gets the post-quantum certificate. | The evidence gate of the last step |
| `PurePQCEnforced` | All traffic gets the post-quantum certificate. | It is the last stage |
| `RolledBack` | The configuration before the stage that failed | Your acknowledgement |

Key exchange comes first and certificates second, for two reasons. The key exchange protects against recorded traffic, which is the urgent risk.
And one step then changes one thing, so a failure has one possible cause.

With `certificateStrategy: ClassicalCertWithHybridKEM`, the policy ends at `HybridEnforced`. The condition `Progressing` then has the status `False` with the reason `Complete`.
From this time, failures do not roll back the policy. [Circuit breaker](circuit-breaker.md#why-a-finished-migration-does-not-roll-back) gives the reason.

## Execution modes

The mode decides how a part of the traffic reaches the new configuration. Choose it by the place where TLS ends.

| Mode | TLS ends in | How the traffic splits | Guide |
| :--- | :--- | :--- | :--- |
| `DownstreamListenerWeighted` (default) | A Gateway listener | A hash of the client IP selects one of two filter chains in Envoy | [Gateway listener](../guides/gateway-listener.md) |
| `UpstreamBackendWeighted` | The pods behind a Gateway | Route weights between two Services | [Gateway backend](../guides/gateway-backend.md) |
| `ReplicaCanary` | Pods that clients reach directly | The number of canary pods | [Workload pods](../guides/workload-pods.md) |

The weights of the first two modes are exact. In `ReplicaCanary`, kube-proxy distributes connections, so the share is the share of the replicas, rounded up. With 4 replicas, a step of 5 percent moves 1 pod, or 25 percent of the traffic.

A client keeps its cohort in the Downstream mode, because the hash input is its address. Clients behind one NAT address move together.

### Rollout sequence

This example shows one step of `ReplicaCanary`. The other modes change a filter chain or a route weight in place of the Deployments.

```mermaid
sequenceDiagram
  participant U as You
  participant O as Operator
  participant K as Kubernetes
  participant A as Agent
  participant P as Probe
  participant E as Engine
  U->>K: create CryptoMigrationPolicy
  O->>K: request test certificates, run the checks
  O->>K: create the canary Deployment, scale the target down
  K->>A: mount the CSI volume of a canary pod
  A->>O: certificate signing request
  O->>A: certificate and rollout generation
  A->>O: generation applied
  loop each second
    P->>E: counters per cohort
    E->>O: cohort slice
    O->>O: compare canary and baseline
  end
  alt evidence is good after the soak
    O->>K: next step
  else the breaker trips
    O->>K: remove the canary, wait for your acknowledgement
  end
```

## Cohorts

In the pod modes, the label `epitaxy.isochore.github.io/cohort` separates `baseline` and `canary` pods. The pod webhook configures a pod when it starts, and records this in the annotation `epitaxy.isochore.github.io/injected`.
A pod that started while the operator was down has no annotation and counts as baseline.

Each change of the data plane increments `status.rolloutGeneration`. Every counter, certificate and command carries the generation, so late data of an old step never decides about a new one.

## The evidence gate

Time alone does not complete a step. After `stepSoakDuration` (30 minutes by default), the operator asks these questions. The first one that fails gives the reason of the condition `Progressing`, and the step waits.

| Question | Reason while it waits |
| :--- | :--- |
| Can the probe see the client addresses? | `ProxyProtocolListener` |
| Does the breaker have at least `minCanarySampleHandshakes` recent canary handshakes, and did it decide to hold? | `InsufficientCanarySamples` |
| Did the pod webhook configure each canary pod? | `CanaryPodsNotInjected` |
| Did at least one canary caller offer a hybrid group? | `NoHybridCallers` |
| Did the canary select the hybrid group for the callers that offered one? | `HybridNotNegotiated` |
| Before enforcement: in the last 24 hours, was there no caller that the downgrade mode would cut off? | `ClassicalCallersBlockEnforcement` |
| In the enforced stages with `SocketReset`: does the kernel guard cover each pod? | `PodsNotGuarded` |

A step without traffic therefore waits and does not pass. The question about hybrid groups stops a rollout that changes nothing: a workload whose TLS library ignores the configuration has no failures, and also no migration.

The [conditions reference](../reference/conditions.md) lists each reason with a remedy.

## PreFlight checks

The checks find failures that a canary would show to real clients. The operator repeats them every minute, and reports each one as a condition with the prefix `PreFlight`.

| Check | Question |
| :--- | :--- |
| `PathMss` | Is the path MTU large enough for the larger handshake, and are retransmissions rare? |
| `DataPlaneGroups` | Can Envoy offer one of the preferred groups? |
| `ClientAddress` | Does the listener see real client addresses? |
| `CredentialDelivery` | Can the delivery mode carry this certificate type? With `ExistingCertificate`: does each Envoy pod have the telemetry volume? |
| `CertificateIssuance` | Does each issuer sign a test request? |
| `TrustAnchors` | Does the issuer publish a trust bundle that fits the certificate? |
| `KeyUsage` | Does the certificate have the correct key and key usage? |
| `QuicAmplification` | Does the first server flight stay below three times the client data (RFC 9000 section 8.1)? |
| `EnvoyPatchPolicyProgrammed` | Does Envoy Gateway accept the patch at weight 0? |
| `SdsSecretReference` | Is the certificate reference of the listener resolved? |
| `CredentialReload` | Does the application open the certificate file again after a rotation? |
| `RuntimeGroups` | Do the pods accept the injected group list? |
| `ReplicaScaling` | Does another controller scale the target? |
| `KernelGuard` | Did the guard pass its test on the nodes of the pods? |
| `FeatureGates` | Is the alpha gate of the strategy on? |

The check `CredentialReload` needs up to 5 minutes. It shows whether your application survives a certificate rotation, which occurs every 16 hours.
With `deliveryMode: ExistingCertificate`, the checks of the issuer, of the certificate and of its rotation do not apply.
With `requirePreFlightChecks: false`, the operator still reports each check, but a failure does not stop the policy. A policy that cannot work as written stops in each case, for example without its feature gate. Use the field only when you know why a check fails.

## Callers that cannot use a hybrid group

A caller that offers no hybrid group is safe as long as the server also offers classical groups. The field `downgradeProtection.mode` decides what happens after enforcement.

| Mode | Classical caller after enforcement |
| :--- | :--- |
| `AuditAndAlert` (default) | It continues to work. Epitaxy reports it as a [downgrade](live-cbom.md#downgrade-detection) on a Gateway listener, and as a classical handshake in the metrics everywhere. |
| `ProxyReject` | Envoy rejects the handshake, except for `exemptions`. |
| `SocketReset` | The kernel guard drops the connection. Native pods only. |

A policy with one of the two rejecting modes enters `HybridEnforced` only after 24 hours in which each caller offered a hybrid group. The message of the condition `Progressing` names the callers and the earliest time at which the wait ends.
You can accept the loss with the annotation `epitaxy.isochore.github.io/accept-classical-callers`. The annotation also ends the wait for the evidence.
The [runbook](../operations/runbooks.md#classical-callers-block-enforcement) has the steps.

The engine collects the evidence from the first server handshake of the workload, also without a policy. It is in the field `callerEvidence` of the `WorkloadCryptoSummary`, and it survives a change of the engine leader.
The engine flag `--evidence-period` changes the 24 hours.

The evidence is only as good as the telemetry, so the 24 hours start again after each gap:

- No engine ran for more than 2 minutes.
- The telemetry of a node that runs a pod of the workload has gaps of more than 2 minutes in total in one period. The field `unobservedNodes` names the nodes that send nothing now, and the policy waits while there is one.
- The probe of such a node lost an event that can hide a handshake. The metrics in [Blind spots](../operations/monitoring.md#blind-spots) show the cause.

The field `lastGap` has the time of the last gap. Without a gap, `since` is the time of the first server handshake.
The field `until` has the end of the evidence. The engine moves it every 10 minutes. The policy also waits when this time is more than 30 minutes old, because the engine then does not run.

A pod on a node that cannot run `epitaxy-probe` blocks the stage until you accept the loss with the annotation. Examples are a virtual node, and a node that `probe.nodeSelector` does not select.

This has six limits:

- A caller that connects less often than once in the period is not in the evidence. Compare with `epitaxy_tls_handshakes_total{group_class="classical"}` over a longer time before you select a rejecting mode.
- Up to 2 minutes without reports of a node in one period do not count, and up to 2 more minutes when the engine changes its leader. Such a gap occurs when a probe or the engine restarts, and when a new node starts. A caller that connected only in this time is not in the evidence.
- The time in which the workload has no pods counts as a part of the period, although no caller can connect.
- The list has 10 callers. When a caller does not fit, the policy waits as if the list named it, also when an exemption covers it.
- The gate acts when the policy enters the stage. When you change `mode` in an enforced stage, the change is active at once and passes no gate.
- After `classicalSunsetDeadline`, the operator removes the classical groups and the exemptions. In `HybridCanary`, only the canary loses them. A pod loses them at its next start.

## Who owns which field

During a rollout, the operator changes objects that you also manage. A GitOps controller must ignore these fields, or it reverts them.

| Mode | Field |
| :--- | :--- |
| Upstream | `spec.rules` of each HTTPRoute that names the Service; the selector of the Service; a second Deployment and Service with the suffix `-epitaxy-canary` |
| Replica | `spec.replicas` of the target; a second Deployment with the suffix `-epitaxy-canary` |
| Both | The annotation `epitaxy.isochore.github.io/restartedAt` in the pod template of the target |
| Downstream | An `EnvoyPatchPolicy` that the operator creates |

When you delete the policy, a finalizer restores routes, Services and replicas before the object disappears.

One workload has one policy. When two policies select the same target, the older one keeps it, and the other one gets the condition `Conflict`.
A Gateway is one workload, because the same Envoy pods serve all its listeners. One policy can name several listeners of it, and they move together: a trip that one listener causes rolls back all of them.
A policy cannot select a workload in a [protected namespace](security-model.md#protected-namespaces).
