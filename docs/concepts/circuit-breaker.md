# Circuit breaker

This page explains when Epitaxy stops a canary, why it uses these statistics, and why a stopped canary cannot come back without you.
Read it before you change a threshold.

## Two breakers

| | Cluster breaker | Local fuse |
| :--- | :--- | :--- |
| Runs in | The operator | The credential agent of each node |
| Decides from | All nodes, over `breakerWindow` (5 minutes) | One node, over 10 seconds |
| Finds | Small differences between canary and baseline | A complete failure |
| Acts by | New weights, then new credentials | A report to the operator. In `PurePQCCanary` and `PurePQCEnforced`, also the classical certificate on its node, at once |
| Needs the network | Yes | For the report only |

The cluster breaker is exact and slow. The local fuse is coarse and fast.
Both use the counters of the probe. No component asks the application.

## The cluster breaker

Each second, the operator evaluates the counters of the last `breakerWindow`. Let *f* be the number of failed handshakes and *n* the number of all handshakes in a cohort.

```mermaid
flowchart TD
  a{Canary has minCanarySampleHandshakes?} -- yes --> b{Baseline has minBaselineSampleHandshakes?}
  a -- no --> s{Canary has 5 failures?}
  s -- no --> w[Wait]
  s -- "yes: the same comparisons with a stricter confidence" --> b
  b -- yes --> c[Compare the two cohorts]
  b -- no --> d{Baseline average younger than baselineEwmaMaxAge?}
  d -- yes --> e[Compare the canary with the average]
  d -- no --> g[Compare the canary with the absolute limit]
  c -- "excess above maxExcessAlertBps" --> t1[Trip ClusterBound]
  e -- "excess above maxExcessAlertBps" --> t2[Trip EwmaBound]
  g -- "rate above maxAbsoluteFailureBps" --> t3[Trip AbsoluteCeiling]
```

### Why a confidence bound

A plain comparison of two failure rates trips on noise. With 500 handshakes, one more failure changes the rate by 20 basis points.
The breaker therefore asks a different question: is the canary worse than the baseline by more than the permitted excess, with a confidence of 95 percent?

It computes the lower bound of the difference between the two rates with the method of Newcombe, which combines a Wilson interval for each cohort.
Wilson intervals stay correct when failures are rare and when the count is zero, where the normal approximation fails.

The bound has two effects that you can observe:

- With few handshakes, only a large difference trips. With many handshakes, a small one is enough.
- A trip means that a difference exists. The absence of a trip does not prove that no difference exists; it can also mean too little traffic. For this reason, a step needs `minCanarySampleHandshakes` before it can pass.

A trip does not need `minCanarySampleHandshakes`. With fewer handshakes, the breaker trips when the canary has at least 5 failures and the difference is clear with a stricter confidence.
In a step of at most 50 percent, a canary that fails every handshake therefore stops after 5 to 7 failures when the baseline has no failures. In a step of 98 percent, the baseline has few handshakes, and the canary can need more than 20 failures. A canary with fewer than 5 handshakes in `breakerWindow` never trips this breaker. Raise `breakerWindow` for such a service.

An example with the default excess of 30 basis points (0.3 percent), cohorts of equal size and a baseline without failures: a canary with 500 handshakes trips at 6 failures (1.2 percent), and a canary with 50,000 handshakes trips at 171 failures (0.34 percent).

### Why a baseline average

At a step of 98 percent, the baseline has little traffic, and the comparison loses its reference.
While the baseline has enough traffic, the operator keeps an exponentially weighted average of its failure rate. A new value has the weight 0.3.
It uses the average until it is `baselineEwmaMaxAge` old. After that, only the absolute limit of 5 percent protects the step.

### What counts

Only aborted handshakes count: alerts and closed connections during the handshake.
An HTTP error does not count. A handshake that the kernel guard blocked does not count either, because it is the intended effect of enforcement.
[Sensor outcomes](sensor.md#outcomes) defines each value.

A limit for each client prefix protects the statistics. One broken client that connects 1,000 times per second gives at most 50 handshakes and 5 failures per second and node.
A QUIC server without Retry does not verify the address of a client, so an attacker can forge it. All QUIC handshakes of such a server therefore share the limit of one prefix on each node. To give each QUIC client prefix its own limit, enable QUIC Retry in the server.
The limit does not prevent an attack. In the attack test with the default values, failures from one prefix stop the rollout of a service with 1,000 handshakes per second. In the step of 5 percent, one prefix is also sufficient at 10,000 handshakes per second. The attacker in this test sends to one node, and the limit applies to each node. The result is the safe state, and you decide when the rollout continues. See the [threat table](security-model.md#threats).

A service with little traffic is more sensitive. Five failures from one client can stop a step that has no other canary traffic. It is also sensitive to scanners at the last step. Use a last step below 98 for it, so that the baseline shows the same failures.

## The local fuse

The fuse of a node trips when, within `localEmergencyFuseWindow` (10 seconds):

- failures came from at least `localEmergencyFuseDistinctPrefixes` prefixes (8), and
- at least `localEmergencyFuseMinFailureRatioBps` of the canary handshakes failed (20 percent).

It counts only aborts after the ServerHello, where the new certificate or the new group is the likely cause. It counts a QUIC handshake only when the server used Retry.

After a trip, the agent reports it to the operator, and the operator ends the canary in the whole cluster. What the agent does on its own node depends on the stage:

- In `PurePQCCanary` and `PurePQCEnforced`, it serves the classical certificate under the name of the canary credential. New handshakes work again, also while the operator is down.
- In `HybridCanary`, `HybridEnforced` and `TrustSync`, it changes nothing. Both cohorts have the classical certificate there, and the agent cannot change the groups of Envoy or of a pod. The canary fails until the operator acts on the report. While the operator is down, it continues to fail.

The agent changes a certificate only when it delivers one. With `ExistingCertificate` and `ControlPlanePodCertificateRequest`, each trip is only a report.

A cluster with fewer client prefixes than 8 never trips the fuse. When all your callers are pods, count the pod CIDR prefixes: a `/24` for each node is common. Lower the number for a small cluster; the minimum is 3.

## Generations and the fence

A trip races with other messages. The operator can send the next step at the moment when a node trips, or a restarted agent can receive an old message.
A fence on each node decides. It works like a fencing token of a distributed lock.

- Each rollout state has a generation. An agent accepts a higher generation and rejects a lower one.
- After a trip, the agent rejects every state until one carries an acknowledgement of the generation that tripped, or of a later one.
- The agent writes the fence to disk before it reports a result, so a restart does not forget a trip that the operator knows.

When the agent cannot write the file, it stops. A node without a reliable fence must not serve canary credentials.

## After a trip

| Trip in | Effect | Resume |
| :--- | :--- | :--- |
| `HybridCanary`, `PurePQCCanary` | The canary weight becomes 0. The policy stays in the stage. | The same stage, step 1 |
| `HybridEnforced` before `Complete`, `TrustSync` | Stage `RolledBack`: classical configuration | `HybridCanary`, step 1 |
| `HybridEnforced` after `Complete`; `HybridEnforced` and `TrustSync` after `classicalSunsetDeadline` | None. The condition `RollbackHeld` reports the failures. | Not necessary |
| `PurePQCEnforced` | Stage `RolledBack`: hybrid groups with the classical certificate | `PurePQCCanary`, step 1 |

The breaker state is first `Tripped`, and then `HoldForReview` when the data plane has the rollback and each connected agent confirmed it. Epitaxy never resumes by itself, because the cause is still there.
You resume with the annotation `epitaxy.isochore.github.io/acknowledge-trip` and the exact generation of the trip. A wrong number has no effect. The [runbook](../operations/runbooks.md#a-breaker-tripped) has the commands.

A trip report that arrives after the stage changed belongs to an old generation. The operator ignores it, and no condition or metric shows it.

### Why a finished migration does not roll back

A client can make handshakes fail on purpose. During a canary, a rollback costs only time, so the breaker acts at once.
After the migration, the same rollback would give all clients classical groups again. An attacker could then cause a downgrade from a distance, and record traffic that a quantum computer can read later.

For this reason, the breaker only reports when the condition `Progressing` has the reason `Complete` in `HybridEnforced`, and in `HybridEnforced` and `TrustSync` after `classicalSunsetDeadline`. The local fuse is off there.
The condition `RollbackHeld` is `True` while the failures continue, and the metric `epitaxy.rollout.rollback_held` is 1. The [runbook](../operations/runbooks.md#failures-after-a-finished-migration) tells you what to do.
A trip in `PurePQCEnforced` rolls back in each case, because the target of that rollback still has hybrid key exchange.

## Change a threshold

| You want | Change | Side effect |
| :--- | :--- | :--- |
| Faster detection | Lower `breakerWindow` | Fewer samples, so a step waits longer for evidence |
| A rollout for a service with little traffic | Lower `minCanarySampleHandshakes` | A step passes with less evidence, so only large failures stop it |
| Fewer trips from a known bad client group | Raise `maxExcessAlertBps` | You accept this share of failing clients |
| More protection at the last step | Use a last step below 98 | The baseline keeps enough traffic for a comparison |
