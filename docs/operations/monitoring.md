# Monitoring

This page tells you what to watch after the installation, and gives alert expressions for Prometheus.
The [metrics reference](../reference/metrics.md) lists all metrics and labels.

## Collect the metrics

Each component serves Prometheus metrics on port 9090 at `/metrics`, without TLS. The NetworkPolicies of the chart permit nobody by default, so name the namespace of Prometheus:

```yaml
# values.yaml
networkPolicy:
  metricsFrom:
  - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: monitoring}}
```

With the Prometheus operator, one `PodMonitor` covers all components:

```yaml
apiVersion: monitoring.coreos.com/v1
kind: PodMonitor
metadata: {name: epitaxy, namespace: monitoring}
spec:
  namespaceSelector: {matchNames: [epitaxy-system]}
  selector: {matchLabels: {app.kubernetes.io/part-of: epitaxy}}
  podMetricsEndpoints:
  - targetPort: 9090
    relabelings:
    - {sourceLabels: [__meta_kubernetes_pod_label_app_kubernetes_io_name], targetLabel: component}
```

To send the same metrics with OTLP over gRPC, set the Helm value `otlpEndpoint`. All components use it. Use an `http://` address: the probe, the engine and the agent do not support `https://` yet, and then write an error to their log.

Only the leader of the engine and of the operator has current values for its workloads. Use `sum` or `max` over the pods, not an average.

## Progress of the migration

These queries answer the question "how far are we?".

| Question | Query |
| :--- | :--- |
| Share of hybrid and pure ML-KEM handshakes | `sum(rate(epitaxy_tls_handshakes_total{role="server",group_class=~"hybrid_mlkem\|pure_mlkem"}[1h])) / sum(rate(epitaxy_tls_handshakes_total{role="server"}[1h]))` |
| Workloads that still answer with a classical group | `sum by (namespace, workload) (increase(epitaxy_tls_handshakes_total{role="server",group_class="classical"}[7d])) > 0` |
| Quantum-vulnerable assets, by use | `sum by (crypto_role) (epitaxy_cbom_quantum_vulnerable_assets)` |
| Workloads that break a sunset rule | `sum by (rule, action) (epitaxy_cbom_sunset_violations)` |

Other answers are in the objects. The first command shows the state of each policy. The second one shows the handshakes of the last 10 minutes whose client offered no hybrid group:

```sh
kubectl get cryptomigrationpolicies -A
kubectl get workloadcryptosummaries -A -o custom-columns=\
'NAMESPACE:.metadata.namespace,NAME:.metadata.name,NO-HYBRID-OFFER:.status.handshakesWithoutHybridOffer'
```

During a `ReplicaCanary` or upstream rollout, the canary pods have their own value of the label `workload`, with the suffix `-epitaxy-canary`.

## Alerts

Adjust the thresholds and the severity to your service.

```yaml
groups:
- name: epitaxy
  rules:
  # A person must look at each trip. The rollout waits until then.
  - alert: EpitaxyBreakerTripped
    expr: sum by (namespace, policy, stage, tier, trigger_reason) (increase(epitaxy_rollout_circuit_breaker_trips_total[15m])) > 0
    labels: {severity: warning}
    annotations: {runbook: docs/operations/runbooks.md#a-breaker-tripped}

  # Clients fail after a finished migration. Epitaxy does not roll back by itself.
  - alert: EpitaxyRollbackHeld
    expr: max by (namespace, policy) (epitaxy_rollout_rollback_held) > 0
    for: 2m
    labels: {severity: critical}
    annotations: {runbook: docs/operations/runbooks.md#failures-after-a-finished-migration}

  # A connection became weaker than it was: an attack, or a wrong configuration.
  - alert: EpitaxyDowngrade
    expr: sum by (namespace, caller, callee, layer) (increase(epitaxy_security_downgrade_anomalies_total[10m])) > 0
    labels: {severity: critical}
    annotations: {runbook: docs/operations/runbooks.md#a-downgrade-anomaly}

  # Somebody used the break-glass annotation.
  - alert: EpitaxyEmergencyBypass
    expr: sum by (exported_namespace, namespace, resource) (increase(epitaxy_admission_emergency_bypass_total[10m])) > 0
    labels: {severity: warning}
    annotations: {runbook: docs/operations/runbooks.md#a-webhook-blocks-changes}

  # Pods started while the pod webhook did not answer.
  - alert: EpitaxyUninjectedPods
    expr: max by (namespace, policy) (epitaxy_admission_uninjected_pods) > 0
    for: 30m
    labels: {severity: warning}
    annotations: {runbook: docs/operations/runbooks.md#the-operator-is-down}

  # Documents do not verify: a wrong key, or a changed document.
  - alert: EpitaxyCbomVerificationFails
    expr: sum by (reason) (increase(epitaxy_apiserver_cbom_verification_failures_total[15m])) > 0
    for: 15m
    labels: {severity: critical}
    annotations: {runbook: docs/operations/runbooks.md#livecbom-objects-do-not-verify}

  - alert: EpitaxyComponentDown
    expr: |
      kube_deployment_status_replicas_available{namespace="epitaxy-system"} == 0
      or kube_daemonset_status_number_unavailable{namespace="epitaxy-system"} > 0
    for: 10m
    labels: {severity: warning}
```

The labels `namespace` of an Epitaxy metric and of the scrape target can conflict. Prometheus then renames the one of Epitaxy to `exported_namespace`. Set `honorLabels: true` in the `PodMonitor` to keep the names of Epitaxy.

A stopped rollout makes no metric. A policy that waits for evidence is a normal state for hours in a service with little traffic. Look at the condition `Progressing` in your weekly review, or export it with kube-state-metrics.

### Blind spots

A dashboard that shows no classical traffic is only as good as the sensor behind it. These alerts tell you when the sensor lost data. A lost event that can hide a handshake also starts the [evidence before enforcement](../concepts/rollout.md#callers-that-cannot-use-a-hybrid-group) again.

```yaml
  - alert: EpitaxyProbeLosesEvents
    expr: sum by (pod, ring) (rate(epitaxy_probe_ringbuf_dropped_events_total[5m])) > 0
    for: 15m
    labels: {severity: warning}

  - alert: EpitaxyProbeDropsData
    expr: sum by (pod, reason) (rate(epitaxy_probe_dropped_total[5m])) > 1
    for: 15m
    labels: {severity: warning}

  - alert: EpitaxyEngineRejectsData
    expr: sum by (source, reason) (rate(epitaxy_cbom_ingest_rejected_total[5m])) > 0
    for: 15m
    labels: {severity: warning}
```

| Signal | Usual cause |
| :--- | :--- |
| `ringbuf_dropped_events` | A flood of handshakes, or a probe with too little CPU |
| `dropped{reason="owner_unknown"}` | Very short pods that end before the probe reads them from the API |
| `dropped{reason=~"telemetry_.*"}` | The engine is not reachable |
| `ingest_rejected` | A limit of the model, or a probe that reports a pod of another node |

## Capacity

| Component | Memory and CPU use | Limit in the chart |
| :--- | :--- | :--- |
| Probe | 83 MiB and 1.2 percent of one CPU at 1,000 TLS handshakes per second. 141 MiB with 10,000 open handshakes | 512 MiB |
| Engine | A test keeps it below 512 MiB with 10,000 workloads and 200,000 connections, the limits of the model | 1 GiB |
| API server | At most 256 MiB of cached documents, and 16 parallel requests to the registry | 768 MiB |
| Operator | Grows with the number of pods, because it caches them | 1 GiB |

The probe values are from one Linux 7.0 virtual machine with 8 CPUs on arm64. Measure your own nodes before you lower a limit.

## Logs

All components write to standard error. For a rollout, read the log of the operator leader first:

```sh
kubectl -n epitaxy-system get lease epitaxy-operator -o jsonpath='{.spec.holderIdentity}{"\n"}'
kubectl -n epitaxy-system logs <pod>
```

The event `epitaxy.security.quantum_downgrade` is an OTLP log record. It has the caller, the callee, the old and the new level, and the groups. It is visible only when `otlpEndpoint` is set; the metric is always available.
