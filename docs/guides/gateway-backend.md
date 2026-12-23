# Migrate a Gateway backend

This guide moves the connection between Envoy Gateway and your pods to hybrid post-quantum key exchange.
Use it when a service has TLS and its clients reach it through a Gateway. The split between old and new pods is exact, because Envoy distributes the requests by weight.

The example has the Deployment `store`, the Service `store` and the HTTPRoute `store` in the namespace `store`. The Gateway is `web`.

## Requirements

- The pods terminate TLS themselves, and a `BackendTLSPolicy` tells Envoy to use TLS.
- The TLS library of the application supports `X25519MLKEM768`, and the application reads its groups from the configuration that Valence injects. See [Configure the runtime](workload-pods.md#configure-the-runtime).
- The application opens its certificate file again after a change.
- No GitOps controller reverts the fields that Valence changes: `spec.rules` of the HTTPRoute, and the selector of the Service.
- The backends of the HTTPRoute that name the Service are in the namespace of the policy.

An autoscaler can stay. In this mode, Valence does not change the replicas of your Deployment.

## 1. Check that Envoy offers the hybrid group

Envoy is the TLS client of this connection. The summary of your workload shows whether it is ready. The value 0 means that each client offered a hybrid group:

```sh
kubectl -n store get workloadcryptosummary deployment-store \
  -o jsonpath='{.status.handshakesWithoutHybridOffer}{"\n"}'
```

Envoy Gateway v1.10 offers `X25519MLKEM768` to backends by default. When your `EnvoyProxy` sets `backendTLS.ecdhCurves` without it, add it:

```yaml
apiVersion: gateway.envoyproxy.io/v1alpha1
kind: EnvoyProxy
metadata: {name: web, namespace: store}
spec:
  backendTLS:
    minVersion: "1.3"
    ecdhCurves: [X25519MLKEM768, X25519]
```

`X25519` in the list keeps classical backends working. The setting applies to all backends of the Gateway.
Without a hybrid offer, the rollout waits with the reason `NoHybridCallers`.

## 2. Extend the BackendTLSPolicy

During the canary stages, Valence creates a second Service with the suffix `-valence-canary`. Envoy uses TLS only for Services that a `BackendTLSPolicy` names.

> **Do not skip this step.** Without the second entry, Envoy sends plaintext to the canary pods. The requests fail, and the breaker does not see a TLS failure.

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: BackendTLSPolicy
metadata: {name: store, namespace: store}
spec:
  targetRefs:
  - {group: "", kind: Service, name: store}
  - {group: "", kind: Service, name: store-valence-canary}
  validation:
    hostname: store.store.svc
    caCertificateRefs: [{group: "", kind: ConfigMap, name: classical-ca}]
```

```sh
kubectl -n store patch backendtlspolicy store --type=json \
  -p '[{"op":"add","path":"/spec/targetRefs/-","value":{"group":"","kind":"Service","name":"store-valence-canary"}}]'
```

The CA in `caCertificateRefs` must include the CA of the issuer that you use in step 3.

## 3. Create the policy

```yaml
# policy.yaml
apiVersion: valence.io/v1alpha1
kind: CryptoMigrationPolicy
metadata: {name: store, namespace: store}
spec:
  workloadSelector: {matchLabels: {app: store}}      # labels of the pod template
  targetProfile:
    certificateStrategy: ClassicalCertWithHybridKEM
    preferredTlsGroups: [X25519MLKEM768]
  credentialBindings:
    deliveryMode: ValenceCsiEphemeral
    classicalFallbackIssuerRef: {name: classical-ca, kind: ClusterIssuer, group: cert-manager.io}
  rolloutStrategy:
    executionMode: UpstreamBackendWeighted
    canaryStepsPercent: [5, 25, 50, 98]
```

```sh
kubectl apply -f policy.yaml
```

The certificate of Valence contains the DNS names of the Services that select the pod. The field `hostname` of the `BackendTLSPolicy` must be one of them, for example `store.store.svc`.

## 4. Move the pods to the credential volume

Replace the certificate volume of the Deployment. Keep its name and mount path, so that the application finds the same files.

```yaml
      volumes:
      - name: credentials
        csi:
          driver: csi.valence.io
          readOnly: true
          volumeAttributes: {mode: files, policy: store/store}      # <namespace>/<policy>
```

```sh
kubectl -n store rollout status deployment/store
```

The webhook of Valence also adds the group list for the runtime. The pods are baseline now: they still use the classical groups.

## 5. Watch the rollout

```sh
kubectl -n store get cryptomigrationpolicy store -w
```

In `HybridCanary`, a second Deployment with new pods runs next to the old one, and the route has two weights:

```sh
kubectl -n store get deployment,service
kubectl -n store get httproute store -o jsonpath='{.spec.rules[0].backendRefs}{"\n"}'
```

```text
NAME                                   READY   UP-TO-DATE   AVAILABLE   AGE
deployment.apps/store                  2/2     2            2           12m
deployment.apps/store-valence-canary   1/1     1            1           3s

NAME                           TYPE        CLUSTER-IP      EXTERNAL-IP   PORT(S)    AGE
service/store                  ClusterIP   10.96.154.218   <none>        8443/TCP   12m
service/store-valence-canary   ClusterIP   10.96.242.45    <none>        8443/TCP   1s

[{"group":"","kind":"Service","name":"store","port":8443,"weight":80},{"group":"","kind":"Service","name":"store-valence-canary","port":8443,"weight":20}]
```

This example has a step of 20 percent.

The operator adds the canary Service to the route only after this Service has a ready endpoint. Until then, the route keeps its weights, and the message of the condition `DataPlaneProgrammed` gives the reason:

```sh
kubectl -n store get cryptomigrationpolicy store \
  -o jsonpath='{.status.conditions[?(@.type=="DataPlaneProgrammed")].message}{"\n"}'
```

After the last step, Valence restarts your Deployment with the new configuration, restores the route and scales the canary Deployment to 0.
For this time, the number of pods is higher than normal. Check the quota of the namespace.

```json
[{"group":"","kind":"Service","name":"store","port":8443,"weight":1}]
```

## 6. Check the result

```sh
kubectl -n store get workloadcryptosummary deployment-store -o jsonpath='{.status.handshakesByGroupClass}{"\n"}'
```

```json
{"classical":645,"hybridMLKEM":2311}
```

The classical handshakes are from the time before the migration. The counter covers 10 minutes, so this number becomes 0.

Envoy keeps connections to a backend open. The number of handshakes is therefore much lower than the number of requests, and a step can wait for `minCanarySampleHandshakes`.
For a service with few new connections, lower this value.

## Reject classical connections

Set `downgradeProtection.mode: SocketReset` when only the Gateway and hybrid clients connect to these pods. The guard also drops classical connections from other pods.
See [Drop classical connections](workload-pods.md#drop-classical-connections-in-the-kernel).

## Go back

```sh
kubectl -n store delete cryptomigrationpolicy store
```

The operator restores the route and the Service before the policy disappears. Then change the volume back to your Secret within 24 hours. The certificate in the volume is not renewed without a policy.
