# Rollout design

This page has the invariants of the operator and of the credential agent. [Rollout](../../concepts/rollout.md), [Circuit breaker](../../concepts/circuit-breaker.md) and [Credentials](../../concepts/credentials.md) describe the behavior.

## State and generations

The policy status holds all state of a rollout. `PlanFor` in `internal/rollout/stage.go` is a pure function of the spec, the status and the time. It gives the configuration of the data plane.
A new leader therefore computes the same plan, and `restart_test.go` stops the operator at each step to prove it. Only values that the operator can measure again stay in memory: the breaker windows, the baseline average and the connections of the agents.

| Counter | Meaning |
| :--- | :--- |
| `rolloutGeneration` | Increases with each change of the directive |
| `stageGeneration` | The generation at the entry of the current stage |
| `breaker.trippedGeneration` | The generation of the evidence that caused the trip |
| `breaker.acknowledgedGeneration` | The rollback generation at the time of the acknowledgement |

Rules:

- The status with a new generation is stored before the first agent gets the directive. A crash can lose a directive, and it can never reuse a generation for other content.
- One generation has one content. If the content changes for another reason, or an agent reports a conflict, the operator increments the generation first.
- The breaker window holds slices of one generation. Late slices cannot decide about a new step.
- Pod bindings are not part of the directive and have no generation. A pod that starts or stops must not restart a soak.

A step is programmed when the data plane reports it and each connected agent of an affected node acknowledged it. A node without a connection does not block the step. It gets the current directive when it returns.

The soak starts at the transition time of the condition `Progressing`, so it also survives a restart.

## Stage machine

`Advance` contains all transitions. These invariants are not obvious from the diagram:

- Only evidence completes a soaked step. The newest slice must be recent, belong to the current generation and give the verdict `Hold`. A feed that stopped is not evidence.
- No setting disables the evidence gate. A workload with little traffic lowers the minimum number of handshakes.
- In the Downstream mode, handshakes on the canary filter chain are also necessary. Envoy Gateway reports a patch as programmed when it translated it, and it does not report a rejection by Envoy.
- A workload that ignores the injected groups has no failures. The gate therefore needs at least one negotiated hybrid group among the callers that offered one.
- The acceptance of classical callers names the stage generation. It has no effect in a later stage or in a second attempt.
- The breaker acts in the canary stages, in the enforced stages and in `TrustSync`, except where `holdsRollback` is true: in `HybridEnforced` with the reason `Complete`, and in `HybridEnforced` and `TrustSync` after `classicalSunsetDeadline`. A rollback from there can restore classical groups, and any client can cause one.
- Where a rollback is held, the directive has no fuse and acknowledges all trips up to its own generation. Otherwise a node whose fuse tripped just before would refuse each later directive, also new session ticket keys.
- `RollbackHeld` follows the last verdict of the breaker and needs no acknowledgement. The stage does not advance while it is `True`.
- A trip in a canary stage keeps the stage and sets the weight to 0. The operator also puts the classical certificate under the canary name. Canary pods keep connections until their endpoints are gone.
- A trip in a later stage enters `RolledBack`. After `PurePQCEnforced`, the configuration is that of `HybridEnforced`. After the other stages, it is that of `Observe`.
- The PreFlight checks always run, and the status shows each result. `requirePreFlightChecks: false` ignores a failure except for a policy that cannot work: `ClientAddress`, `FeatureGates`, `CredentialDelivery` except its reasons `TelemetryVolumeMissing` and `NoPods`, and `KernelGuard` when the mode is `SocketReset` on Envoy.
- `TrustSync` evaluates the certificate checks again, because an issuer can change after PreFlight.

Pods get a new configuration only at a start. In the pod modes, the entry to `HybridEnforced`, `PurePQCCanary`, `PurePQCEnforced` and `RolledBack` restarts the target. The restart key is the entry time of the stage, so a repeated reconcile does not restart the pods again.

The webhook does not set `epitaxy.isochore.github.io/injected` on a canary pod while the plan of its replica has no canary groups. The cache of a replica can be one stage behind. The kernel guard would cut off a pod that has the annotation without the groups.

## Object writes

The operator uses server-side apply with the field manager `epitaxy-operator`. An apply that omits an owned field removes it, so each apply repeats all owned fields.
The operator reads the programmed state from the API server and not from its cache. A cached object can show the success of the previous generation.

| Object | Writer | Note |
| :--- | :--- | :--- |
| `EnvoyPatchPolicy` | Operator | Programmed only when `Accepted` and `Programmed` are true at the current object generation |
| Canary Deployment and Service | Operator | Owned by the policy |
| Target Deployment | You and the operator | The operator owns the replicas (Replica mode), the restart annotation and the cohort label of the template |
| `HTTPRoute` | You and the operator | `rules` is an atomic list, so the operator owns all of it during a canary |
| Service selector | You and the operator | An atomic map, so the operator changes one entry with a merge patch |
| STEK Secret | Operator | Stored before the directive that contains the keys |
| `ClusterTrustBundle` | Operator | A copy of the anchors of the issuer |
| Certificate requests | Operator | One for each signing request of an agent |
| Webhook configurations and the `APIService` | The Helm chart, and cert-manager for `caBundle` | The operator only reads them. An RBAC rule cannot limit `create` to a name, and no admission policy applies to a webhook configuration |
| Secret `epitaxy-serving-ca` | Leader of the operator | cert-manager copies its CA bundle to each `caBundle` |
| Canary `APIService` | Leader of the operator | Exists only during a rotation. Owned by a ClusterRole of the chart, so an uninstall removes it |

### Replica move

In `ReplicaCanary`, the operator moves replicas between two Deployments, and Kubernetes has no transaction for this. With R replicas and a step of s percent, the canary gets `ceil(R * s / 100)`. For more than one replica, it gets at most R - 1. One baseline pod must stay for the traffic after a rollback and for the comparison.

R is the sum of both Deployments. An interruption between the two writes would change this sum, and each repetition would add pods. The order and one annotation prevent it:

1. Write the canary Deployment with its new count and the annotation `epitaxy.isochore.github.io/replica-move`, which holds the previous count of the target and the total.
2. Write the target with the remaining count.

After an interruption, the target still has the previous count of the annotation, and the recorded total is correct. If the target has another count, step 2 finished, or a user or an autoscaler changed it. Then the sum is correct.

For a rollback, the operator first removes the labels of the Service selectors from the canary pods. The endpoints disappear within seconds. A scale-down first would let the pods accept connections until they stop.

### Upstream order

In `UpstreamBackendWeighted`, the target keeps all replicas. The canary pods have the labels of the target, so a baseline Service would also select them. The route weight would then not be the canary share.

To start a canary:

1. Label each target pod and its template with `epitaxy.isochore.github.io/cohort: baseline`.
2. Add this label to the selector of each baseline Service. Before step 1 is complete, this would remove endpoints.
3. Scale the canary Deployment up and wait for its rollout.
4. Set the route weight. A weight on pods that are not ready gives errors that the breaker cannot see, because the gateway answers without a handshake.

To stop it, the order is reversed: set the route weights, scale the canary to 0, wait until its pods are gone, and then widen the Services.

### Patch of the Envoy listener

Envoy Gateway generates the listener, and the operator patches the result. Envoy Gateway applies each operation of the patch alone. When one fails, the others stay, and the policy reports `Programmed=False`. The rollout then stops.

- Before each copy of a filter chain, a `test` operation compares the name of the source chain. It fails when a new version of Envoy Gateway generates another shape.
- An operation that names a secret of the agent selects its chain through a `jsonPath` filter on the baseline secret. A listener with an ordinary Secret thus never waits for a secret that only the agent has.
- The filter chain matcher replaces the normal chain selection. It must repeat each condition of the original chains, for example the server names.
- Envoy requires a threshold below the modulo. At weight 0, the operator removes the canary match instead.
- The certificate reference needs `initial_fetch_timeout: 0s`. After its default of 15 s, Envoy opens the listener without a certificate, reports that it is ready, and resets each handshake.
- The access log cluster needs an explicit maximum version of TLS 1.3, because Envoy limits a client to TLS 1.2 by default.
- All target listeners of a policy are in one patch, and the patch of a second policy would use the same indexes. The conflict key is therefore the Gateway and not the listener. The certificate broker also needs this key, because it accepts one policy for each pod.
- Envoy Gateway turns on HTTP/3 and the PROXY protocol for a port when one listener of the port asks for it. The operator therefore reads both settings for each port.
- A target listener that is not programmed has no filter chain. The operator leaves it out, so the others keep their rollback, and reports the step as not programmed.
- A PROXY protocol listener is not possible. Envoy hashes the address in the header, and the probe sees the address of the load balancer, so the cohorts would mix.

A new minor version of Envoy Gateway needs a run of `test/interop-matrix/cohort-hash` and `make kind-smoke`. Then change `SupportedEnvoyGatewayMinors` in `internal/xds`.

## Cluster breaker

`internal/breaker` evaluates the window sums of one generation after each slice. Let `p1 = k1/n1` be the failure rate of the canary and `p2 = k2/n2` that of the baseline. `z` is 1.6449 (95 percent, one-sided).

The Wilson interval of a rate `p = k/n`:

```text
d = 1 + z²/n
c = (p + z²/2n) / d
h = (z/d) · sqrt(p(1-p)/n + z²/4n²)
l = max(c - h, 0)      u = min(c + h, 1)
```

The Newcombe lower bound of the difference `p1 - p2`:

```text
L = (p1 - p2) - sqrt((p1 - l1)² + (u2 - p2)²)
```

The first condition that applies decides. The canary has at least `minCanarySampleHandshakes` here:

| Condition | Trip | Reason |
| :--- | :--- | :--- |
| The baseline has enough handshakes | `L > maxExcess` | `ClusterBound` |
| The baseline average `a` is recent enough | `l1 - a > maxExcess` | `EwmaBound` |
| Otherwise | `l1 > maxAbsolute` | `AbsoluteCeiling` |

The average is `a = 0.3 · p2 + 0.7 · a`. It changes only while the baseline has enough handshakes. It describes the baseline, so it continues over generations. An operator restart loses it, and the absolute limit applies until the baseline has enough traffic again.

The test of the bound reproduces a published example of Newcombe (1998): 56 of 70 against 48 of 80 gives 0.0524 at 95 percent, two-sided. Keep this test when you change the formula.

The evaluation runs each second on overlapping windows. The error probability of one evaluation is therefore not the probability of a false trip in a rollout. The bound has no correction for this. The margin is `maxExcess`, and the cost of a false trip is a stopped canary.

`TestFalseTrips` measures the effect with a healthy canary and 40 soaks of 30 minutes. With 0.1 percent of failures in both cohorts, no soak trips. With 2 percent, 3 soaks trip.

### Below the minimum sample

A canary with fewer than `minCanarySampleHandshakes` can trip but not pass. The same table decides, with three differences:

- The canary has at least 5 failures.
- `z` is 4.
- Under `AbsoluteCeiling`, `L > maxExcess` must be true also, as soon as the baseline has one handshake.

`TestFalseTripsBelowTheMinimumSample` gives the reason for these values. It simulates healthy canaries for 30 minutes, with 0.2 to 100 handshakes per second and different weights. The table has the largest rate of false trips over all traffic patterns.

| Failure rate of both cohorts | 5 failures, `z` = 1.6449 | 5 failures, `z` = 4 |
| :--- | :--- | :--- |
| 0% | 0% | 0% |
| 1% | 25% | 0.9% |
| 5% | 62% | 1.1% |
| 20% | 72% | 1.1% |

A larger number of failures does not replace the stricter `z`: with 30 failures and `z` = 1.6449, 65 percent of the canaries still trip at a failure rate of 20 percent. The number removes the trips from one or two failures in a handful of handshakes. With 1 failure and `z` = 4, up to 10 percent trip.
The cost is small. A canary that fails every handshake trips at the fifth failure when there is a full baseline or an average. When both cohorts have a small sample, it trips at the seventh failure in a step of 50 percent.

The last difference is for a service that has a full sample in no cohort. Without it, each service with a failure rate above `maxAbsoluteFailureBps` trips, although its baseline fails in the same way.
One case stays: at a step of 98 percent and in the enforced stages, a new window has no baseline handshake, and the ceiling decides alone. A full sample has the same property. The operator of such a service raises `maxAbsoluteFailureBps`.

### Cost of an attack

`make faults FAULT=attacks` runs the prefix limit of the probe, the slices of the engine and the breaker together, with the default values. The table has the number of `/24` or `/48` prefixes that an attacker needs. The usual callers have 2,000 prefixes and 0.1 percent of failures.

| Attack | Step | 100 handshakes/s | 1,000 handshakes/s | 10,000 handshakes/s |
| :--- | :--- | :--- | :--- | :--- |
| Force a rollback with failures in the canary | 5% | 1 | 1 | 1 |
| | 50% | 1 | 1 | 4 |
| | 98% | 1 | 1 | 6 |
| Hide a regression of 5 percent with good handshakes in the canary | 5% | 2 | 14 | 120 |
| | 50% | 13 | 129 | More than 512 |
| | 98% | 13 | 229 | More than 512 |
| Hide the same regression with failures in the baseline | 5% | 1 | 10 | 92 |
| | 50% | 1 | 5 | 50 |
| | 98% | 1 | 4 | 2 |

The breaker does not need a minimum number of failing prefixes, as the fuse does. Behind source address translation, all clients have the prefix of a node. With such a rule, the breaker would never see their failures.
A forced rollback stops the migration and keeps the protection that the service had before the canary. The seed of the cohort hash is not public, so an attacker must also find an address in the correct cohort.

Scanners fail in both cohorts, and the comparison removes them. At the step of 98 percent, a service with little traffic is sensitive: at 20 handshakes/s, scanners that start after the step cause a trip with 4 failures per minute. Scanners that were there before need 122.

A trip counts when its evidence comes from the current stage and is newer than the last trip. A fuse report can name any generation from the start of the stage to the current one, because nodes apply a step at different times.

## Local fuse

The fuse in the agent reads the outcomes of the probe on the same node. It needs no other component.

- Distinct client prefixes count, and not failures. One broken client cannot trip it, and three prefixes are the minimum whatever the policy says.
- Only an abort after the ServerHello counts. The source then completed a TCP handshake, so its address is real. A QUIC server answers before it knows this, so a QUIC handshake counts only when the server sent a Retry and the client answered it.
- A success is part of the denominator, and it never removes a failed prefix. Otherwise an attacker or a healthy client could hide a failure.
- One generation trips at most once.
- The fallback is a credential slot. In the hybrid stages, the slot of the canary and its fallback are both classical, so the trip only gives a report. The operator then sets the weight to 0. The groups are in the listener of Envoy or in the environment of the pod, and the agent writes neither.

## Fence

Three events change what a node serves: a directive, a trip and a renewal. The fence puts them in one order for each policy. It is a mutex with a small state: the generation, its digest, the policy UID and the tripped generation.

| Event | Rule |
| :--- | :--- |
| Directive with a lower generation | `STALE` |
| Same generation, same digest | `IDEMPOTENT` |
| Same generation, other digest | `CONFLICT`. The operator increments the generation. |
| Higher generation, no trip | Apply it |
| Higher generation after a trip | Apply it only when `acknowledged_trip_generation` is at or above the tripped generation, else `TRIPPED` |
| Trip with evidence of another generation | Ignore it |
| Generation 0 | Reject it. It means "no generation". |

The action runs inside the lock. An atomic counter is not sufficient: a trip between the comparison and the action would be lost or overwritten.

Order inside the lock:

1. Do the action: push the secrets, and give the files to the writer of each volume.
2. Change the state in memory.
3. Write the fence file: temporary file, fsync, rename, fsync of the directory.
4. Release the lock. The acknowledgement or the trip report goes to the operator after this point.

A volume has one writer, and the last payload wins. The files can therefore not go back to an older generation. The acknowledgement of a directive waits outside the lock until the files of the bound pods are written. If a write fails, it is `APPLY_FAILED`. Only the policy of that volume waits, because a pod can delay the writes in its own volume. A trip report waits for no file.

The action comes first because a trip must have an effect also with a slow disk. If step 3 fails, the agent stops. A running agent that cannot store its fence would accept an old directive after the next start.
A crash between steps 1 and 3 loses the state change. After a directive, the operator sends the same directive again. After a trip, the agent serves the canary certificate again until the fuse trips a second time.

The acknowledged generation is that of the rollback and not that of the trip. Nodes can trip at different generations, for example when a node still has canary connections during the rollback. An acknowledgement of the first trip only would leave the other node on its fallback without an end.
The operator puts this value on each later directive, so a node that missed the resume recovers at the next one. A directive that was built before a trip has an older value and cannot enable the canary again.

The policy UID is part of the state. A policy that is deleted and created again counts from 1. Without the UID, each node would answer `STALE` without an end.

At a connection, the agent reports its fences in the hello. A stored fence with the current generation and digest counts as an acknowledgement, and a stored trip counts as a fuse report. A restart of the operator or of an agent therefore repeats no step.

## AgentSync stream

- The operator binds each stream to a node by the token of the agent pod, and closes the stream when the token expires.
- A message enters the queue of the stream in the critical section that changes the state. One writer sends the queue. An old message can therefore never follow a new one.
- After the hello, the bindings come before the directives. An agent requests no certificate without a binding, and a directive waits for certificates.
- The bindings are a full state and replace the previous ones. A removed binding stops the renewal, and the volume keeps its credentials and its last ticket keys until the pod stops.
- The author of a pod chooses the policy in the volume. An SDS volume therefore gets ticket keys only with a current binding, as certificates do. Without it, the resource does not exist, and Envoy waits for it on the open stream.
- An agent that loses the stream keeps its bindings and continues to serve.

A node can request certificates only for its own pods, selected by exactly one policy, outside the protected namespaces.
One rule, `agentsync.Matches`, decides which pods a policy selects: the pods with the labels in the namespace of the policy, and for `DownstreamListenerWeighted` also in the namespace of the Envoy Gateway controller. That namespace is protected, so its proxies are the exception.
A mirror pod never matches. The probe and the engine have a copy of this rule, with the same test cases.
The operator compares each name in the request with the expected names. A compromised node therefore gets no identity of a workload on another node.

The private key stays on the node. A request outside the namespace of its pod cannot have an owner reference. The operator deletes such a request when the pod is gone.

## Session ticket keys

A ticket from before the enforcement continues a session that had no post-quantum key exchange or no new certificate. The first key ring has one new key. Envoy rejects all earlier tickets when it loads this ring, and their clients do a full handshake. The drain applies to each later rotation.

Envoy uses the first key for new tickets and accepts all keys. It has no option to reject a part of the tickets. The drain therefore uses the number of proxy pods: a pod drops a draining key when

```text
XXH64("<pod UID>/<epoch>", 0) mod 10000 < 10000 · t / drainDuration
```

Each agent computes this without coordination, and the share of proxies that reject old tickets increases linearly. With a few proxies, the steps are large.

The canary chain has other keys, derived with HKDF-SHA256 from the ring. A client that moves to the canary must not resume with a baseline ticket. The handshake would succeed without the canary certificate, and the breaker would count a success that proves nothing. Each node derives the same keys, so a ticket works on all proxies of the canary.

`HybridEnforced` does not end while a drain runs.

## TrustSync

A server must not present a certificate that a caller cannot verify. The callers come from the document of the workload, and each caller needs one proof:

- Its pod projects a `ClusterTrustBundle` that contains the new anchor. For a bundle of Epitaxy, the projection must name the bundle or require the label `epitaxy.isochore.github.io/policy-namespace`. A policy author controls the other labels, so a projection by them could trust the CA of another tenant.
- It mounts the SPIRE volume, and the bundle that SPIRE publishes contains the anchor. A bundle of Epitaxy is no proof here, because SPIRE does not read it.
- A person set `epitaxy.isochore.github.io/trust-synced` with the digest of the bundle.

The kubelet updates a projected volume at its next pod sync. The stage waits for 2 minutes after the publication, because no API shows the content of a volume.
The operator compares the CA of the test certificate and not the intermediate, which can change with each renewal.

The external callers are not known. The stage cannot check them, and the `Unsynced` list has only callers in the cluster.

The bundle for Trust Anchor Identifiers and Merkle Tree Certificates has a special format, because the API server cannot parse all certificate names. [The reference peers](../../../test/reference-peers/README.md#trust-bundle-file-layout) describe it. The operator copies this bundle and does not verify it, because the relying party must verify each element.

## Admission webhooks

A webhook can stop a cluster. These rules prevent it, and `internal/admission/lockout_test.go` tests them:

- The configuration excludes the protected namespaces two times, by a namespace selector and by a match condition. The handler checks the list again.
- An error or a panic in a handler gives an allowed response. The API server uses `failurePolicy` only when the call itself fails, and it treats an error response as a denial.
- The pod webhook has `failurePolicy: Ignore`. A pod without injection runs the defaults of its runtime, and it counts as baseline.
- The sunset webhook denies only a new use of an algorithm. An update of an object that already named it gets a warning, and a deletion always passes.
- The annotation for an emergency skips the webhook in a match condition, so it also works while the operator is down. A second webhook counts the use and always allows it.

### Serving certificate rotation

The webhook and the aggregated API use certificates of the internal CA. One rule keeps them valid: each `caBundle` always contains the CA of each certificate that a server can have. No order of writes and no crash then gives an untrusted server.

1. Request the new certificates.
2. Add the new CA to the Secret `epitaxy-serving-ca`. The cainjector of cert-manager adds it to the `caBundle` of both webhook configurations and of the `APIService`.
3. Create an `APIService` for a canary group with only the new CA, served with the new certificate on a separate port.
4. When the kube-apiserver reports it as available, and each `caBundle` contains the new CA, write the new certificates to the serving Secrets.
5. After the overlap, remove the old CA from the Secret.

cert-manager merges: it adds the CAs of the Secret to a `caBundle` and removes only expired ones. An old CA thus stays in the `caBundle` until it expires. The [runbook](../../operations/runbooks.md#remove-a-ca-from-the-webhooks) tells how to remove one with a stolen key.

The canary is necessary because only the kube-apiserver can tell which signature algorithms it verifies. A kube-apiserver built with Go 1.26 rejects ML-DSA certificates. Without the canary, a change of the CA to ML-DSA would stop all webhooks and the aggregated API.
A failed canary or a missing injection keeps the old certificates and sets the condition `ServingCertificateRotationBlocked`.

The canary object exists only during a rotation. An unavailable `APIService` breaks API discovery and blocks the deletion of namespaces.
A replica is ready without a certificate. The first certificate needs a ready replica behind the canary, so the other order would never start.

## Delivery modes

| Mode | Note for a change |
| :--- | :--- |
| `EnvoySds` | The server has only the state-of-the-world protocol, because Envoy Gateway configures it. It answers only for resources that exist: Envoy rejects a response that lacks a requested resource. |
| `EpitaxyCsiEphemeral` | Files change with the atomic writer pattern of the kubelet: a new directory, and then one rename of a symlink. A reader never sees a key and a certificate of different pairs. The pod can change the volume, see [below](#a-volume-that-the-pod-can-change). |
| `ControlPlanePodCertificateRequest` | A denial is final for the kubelet. The signer therefore reads the pod and the policy from the API server and not from its cache. |
| `ExistingCertificate` | The directive has no SDS plan, and the canary filter chain is a copy with other groups. |

### A listener that keeps its certificate

- The volume says `mode: telemetry`, so the agent asks only for the telemetry certificate. The mode is in the volume and not in the directive, because the agent must know it when a pod starts, also while the operator is down. An agent that does not know the value rejects the volume.
- An acknowledgement never waits for the telemetry certificate. A missing access log must not block a rollback.
- The SDS cluster of the agent is part of the patch. In the mode `EnvoySds`, Envoy Gateway generates it from the SDS Secret.
- `initial_fetch_timeout` keeps its default. A listener with its own certificate must not wait for the agent.
- A change to this mode is not possible. The running pods would keep the certificate of Epitaxy and stop its renewal without a sign. A native pod gets the volume or the Secret only at a start, so for pods the change from this mode is not possible either.
- A change from this mode to `EnvoySds` is possible on a Gateway. The listener keeps its Secret until you change `certificateRefs`, and the `jsonPath` filters leave it alone until then.

### A volume that the pod can change

A container can write to a CSI volume, and the agent works in it as root. A read-only bind mount does not prevent this: the container runtime clears the flag when it mounts the volume read-write, and it cannot set the SELinux label on a read-only mount. The agent therefore trusts no name in the volume:

- It opens the root of the mount, and then works relative to directory descriptors. It follows no link and creates each file with `O_EXCL`. The mode and the group are set on the descriptor.
- It does not read the payload. To find a change, it compares with the last payload in memory. The first write after a start always replaces the payload.
- It removes at most 1,024 entries of one directory and two levels below the root in one write. The tmpfs has 256 inodes.
- Each write has its own thread, and no lock is held. Since Linux 6.19, a process with a delegation on a directory (`F_SETDELEG`) delays each change in it for `fs.lease-break-time`, 45 seconds by default. The pod needs no privilege for this.
- After a failed write, the writer tries again every 10 seconds. The same applies to the socket after a restart of the agent.

The check `CredentialReload` sets a fanotify mark on the file system before it rotates the certificate. A mark on the file system also sees an open through the bind mount of a container. The descriptors of the events are opened with `O_NONBLOCK`, because the pod can hold a lease on a file.
