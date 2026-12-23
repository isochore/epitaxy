# Migrate a Gateway listener

This guide moves an HTTPS listener of an existing Envoy Gateway to hybrid post-quantum key exchange.
At the end, clients that support `X25519MLKEM768` use it, and you decide what happens to the others.

The example has the Gateway `edge` with the listener `https` in the namespace `edge`. Replace these names and `edge.example.com` with your own.

## Requirements

- Envoy Gateway v1.10 with the settings `enableEnvoyPatchPolicy` and `enableSDSSecretRef`. See [Installation](../getting-started/installation.md#2-install-envoy-gateway).
- A listener with the protocol HTTPS and `mode: Terminate`.
- An issuer of cert-manager that can sign for the hostname of the listener. Valence requests the certificate itself, so your clients must trust this issuer.
- Real client addresses. Set `externalTrafficPolicy: Local`, or use a load balancer that keeps the source address.
- No PROXY protocol on the listener. Envoy then sees an address that the probe cannot see, and the two cohorts would be mixed. The policy stops in `PreFlight` with the reason `ProxyProtocolListener`.

First look at the state of the listener:

```sh
kubectl get clienttrafficpolicies -A
```

When a `ClientTrafficPolicy` sets `ecdhCurves` without a hybrid group, the listener is classical now. Without this setting, Envoy Gateway v1.10 offers `X25519MLKEM768` already.
The policy then still adds the certificate renewal, the protection against downgrades and the preparation for ML-DSA.

Leave the `ClientTrafficPolicy` as it is. Valence changes the groups in the canary chain, and in the other chain at enforcement.

## 1. Create the policy

```yaml
# policy.yaml
apiVersion: valence.io/v1alpha1
kind: CryptoMigrationPolicy
metadata: {name: edge, namespace: edge}
spec:
  targetRefs:
  - {group: gateway.networking.k8s.io, kind: Gateway, name: edge, sectionName: https}
  targetProfile:
    certificateStrategy: ClassicalCertWithHybridKEM
    preferredTlsGroups: [X25519MLKEM768]
  credentialBindings:
    deliveryMode: EnvoySds
    classicalFallbackIssuerRef: {name: classical-ca, kind: ClusterIssuer, group: cert-manager.io}
  rolloutStrategy:
    executionMode: DownstreamListenerWeighted
    canaryStepsPercent: [5, 25, 50, 98]
  downgradeProtection: {mode: AuditAndAlert}
```

```sh
kubectl apply -f policy.yaml
```

The policy starts in the stage `Observe` and changes nothing for `stepSoakDuration`, 30 minutes by default. Do steps 2 and 3 in this time.
When you need longer, raise `stepSoakDuration` first.

A hash of the client address selects the cohort, so a step of 5 percent needs many addresses.
With fewer than about 50 client addresses, start with 50 percent.

### More than one listener

Name each HTTPS listener that the policy moves, also when the listeners have different ports:

```yaml
  targetRefs:
  - {group: gateway.networking.k8s.io, kind: Gateway, name: edge, sectionName: https}
  - {group: gateway.networking.k8s.io, kind: Gateway, name: edge, sectionName: admin}
```

The listeners go through the steps together, and one certificate has all their hostnames. Do step 3 for each listener.
A second policy for the same Gateway gets the condition `Conflict`. The policy does not change listeners that it does not name.

You can add a listener later. It gets the configuration of the current stage at once, without canary steps. Use this order:

1. Add the listener to `targetRefs`.
2. Restart the Envoy pods. A running pod gets the new hostname in its certificate only at the next renewal.
3. Change `certificateRefs` of the listener.

## 2. Give Envoy the credential volume

Valence does not change pods in the namespace of Envoy Gateway. You add the volume in the `EnvoyProxy` object of your Gateway.

Create a Secret that points to the socket in this volume. It contains no key.

```yaml
# sds.yaml
apiVersion: v1
kind: Secret
metadata: {name: edge-sds, namespace: edge}
type: gateway.envoyproxy.io/sds
stringData:
  url: unix:///var/run/valence/sds/sds.sock
  secretName: valence/edge/edge/baseline      # valence/<namespace>/<policy>/baseline
```

Add the volume to the `EnvoyProxy`. When your Gateway has none, create it and name it in `spec.infrastructure.parametersRef` of the Gateway.

```yaml
# envoyproxy.yaml
apiVersion: gateway.envoyproxy.io/v1alpha1
kind: EnvoyProxy
metadata: {name: edge, namespace: edge}
spec:
  provider:
    type: Kubernetes
    kubernetes:
      envoyDeployment:
        pod:
          volumes:
          - name: valence-sds
            csi:
              driver: csi.valence.io
              volumeAttributes: {mode: sds, policy: edge/edge}      # <namespace>/<policy>
        container:
          volumeMounts:
          - {name: valence-sds, mountPath: /var/run/valence/sds}
```

```sh
kubectl apply -f sds.yaml -f envoyproxy.yaml
kubectl -n envoy-gateway-system rollout status deployment \
  -l gateway.envoyproxy.io/owning-gateway-name=edge --timeout=5m
```

Envoy Gateway replaces the proxies one after the other. A new proxy that stays in `ContainerCreating` has no policy that selects it. Check the names in `volumeAttributes`.

## 3. Take the certificate from the agent

Change the listener from your certificate Secret to the SDS Secret:

```sh
kubectl -n edge patch gateway edge --type=json \
  -p '[{"op":"replace","path":"/spec/listeners/0/tls/certificateRefs/0/name","value":"edge-sds"}]'

kubectl -n edge get gateway edge \
  -o jsonpath='{range .status.listeners[0].conditions[*]}{.type}={.status}{"\n"}{end}'
```

```text
Programmed=True
Accepted=True
ResolvedRefs=True
```

Envoy changes the certificate without closing a connection. Keep the old Secret until the end of the migration.

When you manage the Gateway with GitOps, commit this change there.

## 4. Watch the rollout

```sh
kubectl -n edge get cryptomigrationpolicy edge -w
```

The policy goes through `PreFlight` and the steps of `HybridCanary`. Valence creates an `EnvoyPatchPolicy` that adds a second filter chain. It belongs to the operator; do not edit it.

```sh
kubectl -n edge get envoypatchpolicy
```

```text
NAME           ACCEPTED   PROGRAMMED   AGE
valence-edge   True       True         3m12s
```

To see the reason for a wait, read the conditions:

```sh
kubectl -n edge get cryptomigrationpolicy edge \
  -o jsonpath='{range .status.conditions[*]}{.type}{"\t"}{.status}{"\t"}{.reason}{"\t"}{.message}{"\n"}{end}'
```

After the last step, the stage is `HybridEnforced`. The policy then drains the session tickets of the old configuration for `stekDrainDuration` (20 minutes), and `Progressing` gets the reason `Complete`.

Test it with OpenSSL 3.5 or later:

```sh
openssl s_client -connect edge.example.com:443 -groups X25519MLKEM768 </dev/null 2>/dev/null | grep 'Negotiated TLS'
```

```text
Negotiated TLS1.3 group: X25519MLKEM768
```

## 5. Decide about classical clients

In the mode `AuditAndAlert`, classical clients continue to work. Look at who they are:

```sh
kubectl -n edge get cryptomigrationpolicy edge \
  -o jsonpath='{.status.conditions[?(@.type=="ClassicalCallers")].message}{"\n"}'
```

```text
in the last 24h, these callers offered no hybrid group: spiffe://cluster.local/ns/edge/sa/old-clients; mode AuditAndAlert keeps serving them
```

When you are ready to reject them, use one of these:

- `downgradeProtection.mode: ProxyReject`. Envoy rejects a client that offers no hybrid group. List exceptions in `exemptions`, by `sourceCIDRs` or `serverNames`.
- `downgradeProtection.classicalSunsetDeadline`. From this time on, the classical groups and all exemptions are gone.

When you set the mode before the rollout, the policy waits before enforcement until 24 hours pass without a classical client, or until you accept the loss:

```sh
G=$(kubectl -n edge get cryptomigrationpolicy edge -o jsonpath='{.status.stageGeneration}')
kubectl -n edge annotate cryptomigrationpolicy/edge valence.io/accept-classical-callers="$G" --overwrite
```

When you set it in the stage `HybridEnforced`, it is active at once. Read [Callers that cannot use a hybrid group](../concepts/rollout.md#callers-that-cannot-use-a-hybrid-group) first.

A rejected client sees this error:

```text
remote error: tls: handshake failure
```

To restore these clients, set the mode to `AuditAndAlert`. They connect again after some seconds.

`SocketReset` is not possible on a Gateway, because the guard works on a complete pod and an Envoy pod can serve other listeners.

## Go back

```sh
kubectl -n edge patch gateway edge --type=json \
  -p '[{"op":"replace","path":"/spec/listeners/0/tls/certificateRefs/0/name","value":"edge-tls"}]'
kubectl -n edge delete cryptomigrationpolicy edge
```

Do it in this order. Without the policy, the agent does not renew the certificate of the SDS Secret.
Then remove the volume from the `EnvoyProxy`.

## ML-DSA certificates

The strategy `PureMLDSA` or `DualStackECDSAAndMLDSA` on a listener needs the feature gate `EnvoyMLDSACertificates`, which is off. The TLS library of the released Envoy builds does not accept ML-DSA certificates.
On native pods, you can use them now. See [Workload pods](workload-pods.md#move-to-ml-dsa-certificates).

## Next steps

- [Gateway backend](gateway-backend.md) migrates the connection from Envoy to your pods.
- [Monitoring](../operations/monitoring.md) has the alert for downgrades.
