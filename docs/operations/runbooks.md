# Runbooks

Each section starts from an alert or a symptom and ends with a check. The examples use the policy `shop` in the namespace `shop`; replace both names.

| Symptom | Section |
| :--- | :--- |
| Alert `EpitaxyBreakerTripped`, breaker `Tripped` or `HoldForReview` | [A breaker tripped](#a-breaker-tripped) |
| Alert `EpitaxyRollbackHeld`, `RollbackHeld` is `True` | [Failures after a finished migration](#failures-after-a-finished-migration) |
| `Progressing` has the reason `ClassicalCallersBlockEnforcement` | [Classical callers block enforcement](#classical-callers-block-enforcement) |
| Clients lose connections after enforcement | [Enforcement cuts off a client](#enforcement-cuts-off-a-client) |
| A policy waits for a long time | [A policy does not progress](#a-policy-does-not-progress) |
| Alert `EpitaxyDowngrade` | [A downgrade anomaly](#a-downgrade-anomaly) |
| `kubectl apply` fails with a message about a sunset rule | [A webhook blocks changes](#a-webhook-blocks-changes) |
| Alert `EpitaxyUninjectedPods`, no operator pod is ready | [The operator is down](#the-operator-is-down) |
| Pods stay in `ContainerCreating` or `Terminating` | [The agent is down](#the-agent-is-down) |
| Alert `EpitaxyCbomVerificationFails`, `Verified` is `False` | [LiveCBOM objects do not verify](#livecbom-objects-do-not-verify) |
| `ServingCertificateRotationBlocked` is `True` | [A serving certificate does not rotate](#a-serving-certificate-does-not-rotate) |
| You must stop a migration now | [Stop a migration](#stop-a-migration) |

## A breaker tripped

The canary is off already. Clients use the previous configuration, so you've time to find the cause.

1. Read the reason and the generation.

   ```sh
   kubectl -n shop get cryptomigrationpolicy shop -o jsonpath='{.status.currentStage}{"\n"}{.status.breaker}{"\n"}'
   ```

   | `reason` | Meaning |
   | :--- | :--- |
   | `ClusterBound` | The canary failed more often than the baseline |
   | `EwmaBound` | The canary failed more often than the last known baseline. The current baseline had too little traffic |
   | `AbsoluteCeiling` | More than `maxAbsoluteFailureBps` of the canary handshakes failed, and no baseline was available |
   | `LocalFuse` | On one node, at least 20 percent of the canary handshakes failed after the server's answer |

2. Find out how the handshakes failed. The label `outcome` tells you the side that stopped them, and `alert_desc` has the number of the TLS alert (RFC 8446 section 6).

   ```promql
   sum by (cohort, outcome, alert_desc) (increase(epitaxy_tls_handshake_failures_total{namespace="shop",workload=~"shop(-epitaxy-canary)?"}[1h]))
   ```

3. Match the pattern to a cause.

   | Pattern | Usual cause | What to do |
   | :--- | :--- | :--- |
   | Failures in `PurePQCCanary` only | A client can't verify ML-DSA certificates, or doesn't have the new CA | Update the client. For callers outside the cluster, give them the CA |
   | Failures in `HybridCanary`, from one network | A middlebox drops a ClientHello that needs two packets | Fix the middlebox, or keep these clients on another listener |
   | Failures from all clients | The new pods have a wrong configuration | Read the log of a canary pod, and test the target yourself with `openssl s_client -groups X25519MLKEM768` |
   | Failures in both cohorts | An outage that has no relation to the migration | Fix the outage |

4. Fix the cause. When you don't, the breaker trips again.

5. Acknowledge the trip with its exact generation. The policy starts again at the first step.

   ```sh
   G=$(kubectl -n shop get cryptomigrationpolicy shop -o jsonpath='{.status.breaker.trippedGeneration}')
   kubectl -n shop annotate cryptomigrationpolicy/shop epitaxy.isochore.github.io/acknowledge-trip="$G" --overwrite
   ```

6. Check that the breaker is `Closed`.

   ```sh
   kubectl -n shop get cryptomigrationpolicy shop -o jsonpath='{.status.breaker.state}{"\n"}'
   ```

   The state `Tripped` ignores the annotation until all agents applied the rollback. When it stays `Tripped`, the condition `DataPlaneProgrammed` names the nodes that didn't answer.

To give up the migration, delete the policy instead. See [Stop a migration](#stop-a-migration).

## Failures after a finished migration

The policy is complete, or `classicalSunsetDeadline` has passed, and the breaker sees too many failed handshakes. It doesn't roll back, because that would give all clients classical groups again, and any client can cause it. You decide.

1. Find out how the handshakes failed, with the query of [A breaker tripped](#a-breaker-tripped). Then find out who fails:

   ```sh
   kubectl -n shop get cryptomigrationpolicy shop \
     -o jsonpath='{.status.conditions[?(@.type=="ClassicalCallers")].message}{"\n"}'
   ```

2. Choose by the cause:

   - Unknown clients or scanners fail, and your own clients work. Do nothing, or block their addresses. When this is normal for the service, raise `maxAbsoluteFailureBps`.
   - Your own clients offer no hybrid group. Follow [Enforcement cuts off a client](#enforcement-cuts-off-a-client). It gives them classical groups and keeps the hybrid groups for all others.
   - The server itself fails. Fix or roll back the last change of the workload. The migration didn't change anything at this time.
   - Hybrid key exchange is the cause, and you accept classical key exchange for all clients. Delete the policy, as in [Stop a migration](#stop-a-migration).

3. Check that the condition is gone. The breaker looks at the last `breakerWindow`, so this takes 5 minutes by default.

   ```sh
   kubectl -n shop get cryptomigrationpolicy shop \
     -o jsonpath='{.status.conditions[?(@.type=="RollbackHeld")]}{"\n"}'
   ```

## Classical callers block enforcement

The policy has the mode `ProxyReject` or `SocketReset`, and the next stage would reject callers that offer no hybrid group. It enters the stage after 24 hours without such a caller.

1. Read who they are, and until when the policy waits.

   ```sh
   kubectl -n shop get cryptomigrationpolicy shop \
     -o jsonpath='{.status.conditions[?(@.type=="Progressing")].message}{"\n"}'
   kubectl -n shop get cryptomigrationpolicy shop \
     -o jsonpath='{.status.conditions[?(@.type=="ClassicalCallers")].message}{"\n"}'
   ```

   When the message names no caller, the engine does not know the callers of a full period yet. Wait until the time in the message.
   When it names nodes, their probes don't report. Find out why `epitaxy-probe` doesn't run there. The 24 hours start again when the nodes report. When the time in the message moves again and again, a probe loses events. See [Blind spots](monitoring.md#blind-spots).
   When it tells that `epitaxy-cbom-engine` does not update the summary, find out why the engine doesn't run.
   A pod appears with its namespace and service account. All other callers appear as an address prefix, also pods with host networking and clients behind source address translation.

2. Choose one of these:

   - Update the TLS library of the callers. The gate opens 24 hours after their last classical connection.
   - On a Gateway listener, exempt them by address or server name with `spec.downgradeProtection.exemptions`. An exemption has no expiry date; it ends with `classicalSunsetDeadline`.
   - Change `spec.downgradeProtection.mode` to `AuditAndAlert`. Nobody is cut off.
   - Accept the loss, as in step 3.

3. To accept, use the generation of the stage. The annotation is valid for this stage only.

   ```sh
   G=$(kubectl -n shop get cryptomigrationpolicy shop -o jsonpath='{.status.stageGeneration}')
   kubectl -n shop annotate cryptomigrationpolicy/shop epitaxy.isochore.github.io/accept-classical-callers="$G" --overwrite
   ```

4. Check that `status.currentStage` becomes `HybridEnforced`.

The evidence covers 24 hours. Before you accept, look at a longer time for clients that connect seldom:

```promql
sum(increase(epitaxy_tls_handshakes_total{namespace="shop",workload="shop",role="server",group_class="classical"}[30d]))
```

## Enforcement cuts off a client

A client can't connect since the policy entered an enforced stage, or since `classicalSunsetDeadline`.

1. Restore the service. This takes effect within some seconds and passes no gate.

   ```sh
   kubectl -n shop patch cryptomigrationpolicy shop --type=merge \
     -p '{"spec":{"downgradeProtection":{"mode":"AuditAndAlert"}}}'
   ```

   When the deadline has passed, move `spec.downgradeProtection.classicalSunsetDeadline` to a later time too. After the deadline, the servers don't offer classical groups in any mode.

2. Check with the client, or force a classical handshake:

   ```sh
   openssl s_client -connect <host>:<port> -groups X25519 </dev/null 2>/dev/null | grep 'Temp Key'
   ```

3. Update the client before you set the mode again. The change back is active at once and has no canary.

## A policy does not progress

Read the condition `Progressing` first. Its reason tells you which question of the gate is open.

```sh
kubectl -n shop get cryptomigrationpolicy shop \
  -o jsonpath='{range .status.conditions[*]}{.type}{"\t"}{.status}{"\t"}{.reason}{"\t"}{.message}{"\n"}{end}'
```

| Reason | What to do |
| :--- | :--- |
| `InsufficientCanarySamples` | Wait for traffic, or lower `minCanarySampleHandshakes`. Long-lived connections make few handshakes. |
| `NoHybridCallers` | No canary caller offers a hybrid group, so the step can't prove anything. Update at least one client. |
| `HybridNotNegotiated` | The server ignores the group list. Check that its TLS library supports the group, and see [Workload pods](../guides/workload-pods.md#configure-the-runtime). |
| `CanaryPodsNotInjected` | The canary pods started while the operator was down. Delete the pods that the message names. |
| `PodsNotGuarded` | Pods started without the webhook. Delete the pods that the message names. |
| `Programming` for more than 5 minutes | `DataPlaneProgrammed` names the nodes or the object. Check the agent on this node. |
| `ClassicalCallersBlockEnforcement` | See [the section above](#classical-callers-block-enforcement). |

In the stage `Observe`, the policy waits for `minBaselineSampleHandshakes` in the breaker window.
In the stage `PreFlight`, look for a condition with the prefix `PreFlight` that isn't `True`. In the stage `TrustSync`, look at `status.unsyncedTrustCallers`.
The [conditions reference](../reference/conditions.md) has a remedy for each reason.

## A downgrade anomaly

A connection of an enforced policy used a weaker group or TLS version than before. The label `layer` tells you who saw it.

| `layer` | Source | Did the connection work? |
| :--- | :--- | :--- |
| `proxy` | Envoy access log. The caller has a verified identity | Yes |
| `kernel` | The kernel guard (`SocketReset`) | No, it was dropped |
| `quic` | A QUIC handshake of a native pod | Yes |

1. Find the caller and the callee.

   ```promql
   sum by (namespace, caller, callee, layer, action) (increase(epitaxy_security_downgrade_anomalies_total[1h]))
   ```

2. Ask the owner of the caller about a change: a new image, a rollback, or a new TLS configuration. This is the usual cause.
   The log of the caller's Deployment tells you when it changed: `kubectl -n <namespace> rollout history deployment/<name>`.

3. When nothing changed on either side, treat it as an incident. TLS 1.3 protects the negotiation against a change on the path. A weaker result then means that one endpoint runs different code, or that somebody else uses the identity of the caller. Rotate the credentials of the caller, and keep its pods for the investigation.

4. Until you know the cause, you can reject such connections: set `downgradeProtection.mode` to `ProxyReject` on a Gateway listener, or to `SocketReset` on native pods.
   The change is active at once for all classical callers. Do the check of [Classical callers block enforcement](#classical-callers-block-enforcement) first.

## A webhook blocks changes

The message of the API server names the rule, its source and the algorithm:

```text
admission webhook "sunset.epitaxy.isochore.github.io" denied the request:
CryptoSunsetRule no-new-rsa (Company crypto policy, section 3): privateKey RSA-2048 is sunset
```

Decide which case you have.

- **The rejection is correct.** Use another algorithm.
- **The rule is wrong.** Its owner sets `action: Warn` or `confirmed: false`. The effect starts within some seconds.

  ```sh
  kubectl patch cryptosunsetrule <rule> --type=merge -p '{"spec":{"action":"Warn"}}'
  ```

- **You must deploy now, and can't reach the owner.** Use the break-glass annotation. You need the group `epitaxy:break-glass` or `system:masters`.

  ```yaml
  metadata:
    annotations:
      epitaxy.isochore.github.io/emergency-bypass: "true"
  ```

  Remove the annotation after the emergency. While the operator runs, each use raises the alert `EpitaxyEmergencyBypass`.

- **The message says `failed calling webhook`.** The operator doesn't answer, and `webhooks.sunset.failurePolicy` is `Fail`. Go to [The operator is down](#the-operator-is-down). To unblock the cluster first, set the policy to `Ignore`.

  ```sh
  kubectl patch validatingwebhookconfiguration epitaxy-sunset --type=json \
    -p '[{"op":"replace","path":"/webhooks/0/failurePolicy","value":"Ignore"}]'
  ```

  Nothing restores a changed webhook configuration. When the operator runs again, set `Fail` with the same command. Until then, `helm upgrade` stops with a conflict in Helm 4.

## The operator is down

What continues: all connections, issued certificates until they expire (24 hours), and the inventory. The local fuse replaces an ML-DSA certificate that fails.
A failing canary with hybrid groups keeps its share of the traffic until the operator is back.
What stops: rollout steps, the cluster breaker, new certificates, the pod webhook and the sunset webhook.
New pods with a `files` volume stay in `ContainerCreating`, and new Envoy proxies stay unready, because both wait for a certificate. Don't restart running ones.

You have about 8 hours. The agents renew a certificate after 16 of its 24 hours.

1. Look at the pods and the last log lines.

   ```sh
   kubectl -n epitaxy-system get pods -l app.kubernetes.io/name=epitaxy-operator
   kubectl -n epitaxy-system logs -l app.kubernetes.io/name=epitaxy-operator --tail=50 --prefix
   ```

2. Fix the usual causes.

   | Sign | Cause |
   | :--- | :--- |
   | `OOMKilled` | The cache of pods is larger than the memory limit. Raise `operator.resources` |
   | `ImagePullBackOff` | The registry or the digest in the values |
   | No pod exists | A quota or a policy of the namespace. Read the events of the ReplicaSet |
   | A pod runs, but the webhook times out | A NetworkPolicy or a firewall between the API server and port 9443 |

3. After the repair, find the pods that started in the meantime. They run without the hybrid configuration.

   ```sh
   kubectl get pods -A -l epitaxy.isochore.github.io/cohort -o json | jq -r '.items[]
     | select(.metadata.annotations["epitaxy.isochore.github.io/injected"] == null) | "\(.metadata.namespace)/\(.metadata.name)"'
   ```

   A pod without the label `epitaxy.isochore.github.io/cohort` never reached the webhook, and this list doesn't show it. The metric `epitaxy_admission_uninjected_pods` counts both kinds for each policy.

4. Restart their Deployments.

   ```sh
   kubectl -n shop rollout restart deployment/shop
   ```

## The agent is down

Running pods keep their certificates. New pods with a `csi.epitaxy.isochore.github.io` volume stay in `ContainerCreating`, and old ones can stay in `Terminating`, because the kubelet needs the driver for both.

1. Find the node.

   ```sh
   kubectl -n epitaxy-system get pods -l app.kubernetes.io/name=epitaxy-credential-agent -o wide
   kubectl -n <namespace> describe pod <pod> | tail -5
   ```

2. Read the log of the agent on this node.

   | Message | What to do |
   | :--- | :--- |
   | `driver name csi.epitaxy.isochore.github.io not found` in the pod events | The agent isn't registered. Restart the agent pod |
   | A message about the fence file | The disk of the node is full or read-only. The agent stops on purpose, because it can't remember a trip. Repair the disk, or drain the node |
   | `is selected by 0 policies, want exactly one` | No policy selects the pod, or it isn't `TargetResolved` yet. Correct `spec.workloadSelector` |

3. Restart the agent, and check that the waiting pods start.

   ```sh
   kubectl -n epitaxy-system delete pod <agent pod>
   ```

## LiveCBOM objects do not verify

The API server returns no document content when a check fails. The reason tells you which check.

```sh
kubectl get livecboms -A
kubectl -n shop get livecbom deployment-shop -o jsonpath='{.status.conditions[0].message}{"\n"}'
```

1. When all documents fail, compare the public key of the private key with the published one:

   ```sh
   kubectl -n epitaxy-system get secret epitaxy-cbom-signing -o jsonpath='{.data.key\.pem}' | base64 -d | openssl pkey -pubout
   kubectl -n epitaxy-system get configmap epitaxy-cbom-signing-pub -o jsonpath='{.data.cosign\.pub}'
   ```

   Different keys mean that somebody changed the private key first. Add the public key to the ConfigMap, as in [Rotate the signing key](../guides/cbom-registry.md#rotate-the-signing-key). The objects recover within two minutes.

2. When the status is `Unknown` with the reason `RegistryUnavailable`, check the registry, the pull Secret and the CA in `cbom.registryCAConfigMap`.

3. When one document fails and the keys are correct, somebody changed or deleted it. Treat a changed document as an incident of the registry: read its access log.
   The engine publishes the document again when the posture of the workload changes, or about 10 minutes after you restart the engine.

## A serving certificate does not rotate

The certificate of the API server is valid for 24 hours, and the operator renews it after 16. Before it uses a new one, it tests this certificate on a separate endpoint. A failed test sets a condition and keeps the old certificate, so you've up to 8 hours.

```sh
kubectl get apiservice v1alpha1.agility.epitaxy.isochore.github.io \
  -o jsonpath='{.status.conditions[?(@.type=="ServingCertificateRotationBlocked")]}{"\n"}'
```

| Reason | What to do |
| :--- | :--- |
| `CABundleNotInjected` | cert-manager didn't write the new CA into the object that the message names. Look at the log of `cert-manager-cainjector`. The object must have the annotation `cert-manager.io/inject-ca-from-secret`. When it lacks it, run `helm upgrade` with the same values. The operator tries again after 30 minutes |
| `CanaryUnavailable` | The kube-apiserver can't use the new certificate. After a change to `internalPKI.algorithm: ML-DSA-65`, set it back to `ECDSA-P256`. The operator tries again after 30 minutes |
| `IssuanceFailed` | cert-manager didn't sign. Look at the `CertificateRequest` objects in `epitaxy-system`. The operator tries again after 1 minute |

### Remove a CA from the webhooks

cert-manager adds a new CA to each `caBundle` and removes an old one only after its expiry. When somebody stole the key of the internal CA, remove the old CA yourself.

1. Delete the Secret of the CA. cert-manager creates a new CA, and the operator starts a rotation. With `internalPKI.algorithm: ML-DSA-65`, the name is `epitaxy-internal-ca-mldsa65`.

   ```sh
   kubectl -n epitaxy-system delete secret epitaxy-internal-ca
   ```

2. Wait until the Secret `epitaxy-serving-ca` holds one certificate. This takes `servingCertificates.caOverlap` plus some minutes.
3. Empty each `caBundle`. cert-manager writes it again from the Secret within some seconds.

   ```sh
   kubectl patch mutatingwebhookconfiguration epitaxy-pods --type=json \
     -p '[{"op":"remove","path":"/webhooks/0/clientConfig/caBundle"}]'
   kubectl patch validatingwebhookconfiguration epitaxy-sunset --type=json \
     -p '[{"op":"remove","path":"/webhooks/0/clientConfig/caBundle"},{"op":"remove","path":"/webhooks/1/clientConfig/caBundle"}]'
   kubectl patch apiservice v1alpha1.agility.epitaxy.isochore.github.io --type=json \
     -p '[{"op":"remove","path":"/spec/caBundle"}]'
   ```

## Stop a migration

- To hold a policy at its current step, raise `minCanarySampleHandshakes` to a number that the canary doesn't reach. The canary continues to serve its share, and the breaker can still stop it.
- To go back, delete the policy. This works in each stage.

  ```sh
  kubectl -n shop delete cryptomigrationpolicy shop
  ```

  The operator restores the routes, the Service and the replicas before the object disappears.
  Pods that the webhook configured keep the hybrid groups until they restart. Hybrid groups in these pods don't harm a classical client.

  Pods with a `csi.epitaxy.isochore.github.io` volume can't renew their certificate without a policy. Within 24 hours, change the volume back to your earlier Secret, or create the policy again.
  With `deliveryMode: ExistingCertificate`, the certificate is yours, and this step isn't necessary.
