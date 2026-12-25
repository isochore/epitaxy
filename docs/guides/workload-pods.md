# Migrate workload pods

This guide moves a Deployment that terminates TLS itself to hybrid post-quantum key exchange, and then to ML-DSA certificates.
Use it for services that clients reach without a Gateway. It also shows a rollback, the kernel guard and pod certificates.

The example continues the [quickstart](../getting-started/quickstart.md): the Deployment `shop` in the namespace `shop`. All commands work in that cluster.

## Requirements

- A Deployment. Epitaxy does not change StatefulSets, DaemonSets or bare pods.
- A TLS library with `X25519MLKEM768`: OpenSSL 3.5, Go 1.24, JDK 27, or rustls with the aws-lc-rs provider.
- No HorizontalPodAutoscaler on the Deployment during the rollout. With an autoscaler, use the mode of the [Gateway backend](gateway-backend.md).
- Enough quota for more pods. A second Deployment with canary pods runs during the canary stages.

## Configure the runtime

Epitaxy cannot change the TLS library of your application. The pod webhook writes the group list into the environment of each container, and the application must use it.

| Library | What the webhook sets | What you do |
| :--- | :--- | :--- |
| OpenSSL 3.5 or later | `OPENSSL_CONF` with a generated file that includes `/etc/ssl/openssl.cnf` | Nothing, when the application reads the OpenSSL configuration and sets no groups itself |
| JDK 27 or later | `-Djdk.tls.namedGroups=...` at the end of `JDK_JAVA_OPTIONS` | Nothing, when the `java` launcher starts the application |
| Go, rustls | `EPITAXY_TLS_GROUPS`, a list with commas | Read the variable in the application |

The value for a policy with `preferredTlsGroups: [X25519MLKEM768]` is `X25519MLKEM768,x25519,secp256r1`. The two classical groups are part of the list until `classicalSunsetDeadline`.

A Go server reads it like this:

```go
var ids = map[string]tls.CurveID{
	"X25519MLKEM768": tls.X25519MLKEM768, "x25519": tls.X25519, "secp256r1": tls.CurveP256,
}

var groups []tls.CurveID
for _, name := range strings.Split(os.Getenv("EPITAXY_TLS_GROUPS"), ",") {
	if id, ok := ids[name]; ok {
		groups = append(groups, id)
	}
}
config := &tls.Config{CurvePreferences: groups} // nil selects the defaults of Go
```

When the OpenSSL configuration of your image has another path, name it in the annotation `epitaxy.isochore.github.io/openssl-conf-include` of the pod template.

The webhook keeps `OPENSSL_CONF`, `EPITAXY_TLS_GROUPS` and a JDK group list that the container sets. When `JDK_JAVA_OPTIONS` has no group list, the webhook adds one to its value. It skips init containers, and containers with `envFrom`, because it cannot see what they already set. Configure those yourself.
When a setting removes the hybrid groups, for example `GODEBUG=tlsmlkem=0`, the policy stops in `PreFlight` with the reason `RuntimeGroupsDisabled`.

## Move to hybrid key exchange

The [quickstart](../getting-started/quickstart.md#6-migrate-the-service) does this step by step. For your own Deployment, the order is:

1. Create the policy, with `executionMode: ReplicaCanary`, `deliveryMode: ExistingCertificate` and `certificateStrategy: ClassicalCertWithHybridKEM`. `workloadSelector` compares with the labels of the pod template.

2. Wait until `currentStage` is `HybridEnforced`. Epitaxy starts the canary pods, and restarts the Deployment at enforcement.

The pods keep the certificate volume of your Deployment, and you renew the certificate as before.

The share of the traffic is the share of the pods. With 4 replicas, a step of 5 percent is 1 pod, which gets 25 percent.

## Let Epitaxy issue the certificate

With `deliveryMode: EpitaxyCsiEphemeral`, the credential agent creates the key on the node, and Epitaxy renews the certificate every 16 hours. The ML-DSA certificates of the next section need this mode.

- The certificate has the SPIFFE ID of the service account and the DNS names of the Services that select the pod. The issuer must sign both. Clients must trust the CA of `classicalFallbackIssuerRef`.
- The application must open its certificate file again after a change. The check `CredentialReload` tests this.
- A policy for pods cannot change to or from `ExistingCertificate`. Delete it and create a new one. The new policy starts at `Observe`, so pods that start now have classical groups again until the canary.

1. Create the policy with this mode and the issuer.

   ```yaml
     credentialBindings:
       deliveryMode: EpitaxyCsiEphemeral
       classicalFallbackIssuerRef: {name: classical-ca, kind: ClusterIssuer, group: cert-manager.io}
   ```

2. Replace the certificate volume of the Deployment with a `csi.epitaxy.isochore.github.io` volume that names the policy. Keep the name of the volume and the mount path.

   ```yaml
         volumes:
         - name: credentials
           csi:
             driver: csi.epitaxy.isochore.github.io
             volumeAttributes: {mode: files, policy: shop/shop}      # <namespace>/<policy>
   ```

   Set `readOnly: true` on the mount, not on the volume. On nodes with SELinux, the kubelet relabels only a volume without it, and the label keeps the containers of other pods away from the key.

   When the Deployment has no such volume, the webhook adds one at `/var/run/epitaxy/credentials`.
   A pod that starts before the policy is resolved waits in `ContainerCreating`, so create the policy first.

The next section does this for the quickstart.

## Move to ML-DSA certificates

Do this when all clients can verify an ML-DSA certificate. It needs Kubernetes 1.37, and both ML-DSA feature gates of cert-manager.

1. Give the clients the new trust anchors. Each client pod mounts the `ClusterTrustBundle` of the policy by the namespace of the policy. The bundle does not exist yet, so set `optional`.

   ```yaml
         volumes:
         - name: trust
           projected:
             sources:
             - configMap: {name: classical-ca, items: [{key: ca.crt, path: classical.crt}]}
             - clusterTrustBundle:
                 signerName: epitaxy.isochore.github.io/workload
                 labelSelector: {matchLabels: {epitaxy.isochore.github.io/policy-namespace: shop}}
                 path: pqc.crt
                 optional: true
   ```

   The clients of the quickstart have this volume already. The application must read the files again when they change, or restart.
   The clients need a service account that they do not share with other pods. The policy does not check each kind of caller; read the gaps in [Trust distribution](../concepts/credentials.md#trust-distribution), which also lists the other methods.

2. Replace the policy, and move the pods to the credential volume. The new policy has both issuers and the strategy `DualStackECDSAAndMLDSA`.

   ```sh
   kubectl -n shop delete cryptomigrationpolicy shop
   kubectl apply -f docs/getting-started/quickstart/policy-mldsa.yaml
   kubectl -n shop wait cryptomigrationpolicy/shop --for=condition=TargetResolved --timeout=2m
   kubectl -n shop patch deployment shop --type=json -p '[{
     "op": "replace", "path": "/spec/template/spec/volumes/0",
     "value": {"name": "credentials", "csi": {"driver": "csi.epitaxy.isochore.github.io",
       "volumeAttributes": {"mode": "files", "policy": "shop/shop"}}}}]'
   kubectl -n shop get cryptomigrationpolicy shop -w
   ```

   When your policy has the mode `EpitaxyCsiEphemeral` already, do not delete it. Set `certificateStrategy`, `targetSignatureAlgorithm` and `pqcIssuerRef` in it. It then continues from `HybridEnforced`.

   The stages after `HybridEnforced` are `TrustSync`, `PurePQCCanary` and `PurePQCEnforced`. In `TrustSync`, the policy waits for the callers and for the kubelets. This takes two to three minutes, because the kubelet reads a new bundle only from time to time. At the end of the stage, these commands show the bundle and this message:

   ```sh
   kubectl get clustertrustbundle epitaxy.isochore.github.io:workload:shop.shop.pqc
   kubectl -n shop get cryptomigrationpolicy shop \
     -o jsonpath='{.status.conditions[?(@.type=="TrustSynced")].message}{"\n"}{.status.unsyncedTrustCallers}{"\n"}'
   ```

   ```text
   all 1 in-cluster callers have the PQC trust anchors
   ```

3. Look at the result.

   ```sh
   kubectl -n shop wait cryptomigrationpolicy/shop --for=jsonpath='{.status.conditions[?(@.type=="Progressing")].reason}'=Complete --timeout=10m
   kubectl -n shop logs deployment/callers --tail=1
   ```

   ```json
   {"time":"2026-12-23T14:46:58.909937497Z","ok":15,"failed":0,"groups":{"X25519MLKEM768":15},"sigs":{"ML-DSA":15},"servers":{"shop-59d8df96fc-4d22d":6,"shop-59d8df96fc-9qnp9":1,"shop-59d8df96fc-rcd4r":4,"shop-59d8df96fc-zggp9":4}}
   ```

   When the stage changes to `PurePQCEnforced`, some old pods still serve the ECDSA certificate. The policy is `Complete` after they are gone.

The volume now has both key pairs:

| File | Content |
| :--- | :--- |
| `tls.crt`, `tls.key` | The active certificate. It is the ML-DSA certificate in the pods that serve it, and the classical one in the others |
| `classical/`, `pqc/` | Both certificates, for a server that can choose |

### Which strategy to choose

A server that reads only `tls.crt` presents one certificate to all clients. A client that does not know ML-DSA then fails, with `DualStackECDSAAndMLDSA` too.
Epitaxy handles `PureMLDSA` and `DualStackECDSAAndMLDSA` the same way: both put the two key pairs in the volume.

When clients without ML-DSA remain, use one of these:

- Load `classical/` and `pqc/` in the server, and select the certificate by the `signature_algorithms` of the ClientHello. OpenSSL does this when you configure two certificates.
- Stay on `ClassicalCertWithHybridKEM` until they are updated. The key exchange is protected in the meantime.

## See a rollback

This section shows what a client without ML-DSA causes. Do it in the quickstart cluster only.

1. Start a client that rejects ML-DSA certificates, and watch the policy. The client has its own service account. With the account `default` of the server pods, a later `TrustSync` would wait for these pods for 24 hours.

   ```sh
   kubectl -n shop create serviceaccount old-client
   kubectl -n shop run old-client --image=localhost:5001/epitaxy-e2e-peer:quickstart --restart=Never \
     --overrides='{"spec":{"serviceAccountName":"old-client"}}' -- \
     get -addr=shop.shop.svc:8443 -rate=15 -reject-mldsa
   kubectl -n shop get cryptomigrationpolicy shop -w
   ```

   Within about 10 seconds, the stage is `RolledBack`:

   ```sh
   kubectl -n shop get cryptomigrationpolicy shop -o jsonpath='{.status.breaker}{"\n"}'
   ```

   ```json
   {"reason":"AbsoluteCeiling","state":"HoldForReview","trippedAt":"2026-12-23T00:02:37Z","trippedGeneration":11}
   ```

   The reason can also be `EwmaBound` or `LocalFuse`. It names the check that saw the failures first.

2. After some seconds, read the log of the client. Its connections work again, with the ECDSA certificate:

   ```sh
   kubectl -n shop logs old-client --tail=1
   ```

   ```json
   {"time":"2026-12-23T00:02:40.453883268Z","ok":15,"failed":0,"groups":{"X25519MLKEM768":15},"sigs":{"ECDSA":15},"servers":{"shop-7c4c6d9bc5-464tj":5,"shop-7c4c6d9bc5-jx7k5":4,"shop-7c4c6d9bc5-zxt5f":6}}
   ```

   The agent changed the certificate files in the running pods. Then the operator replaced the pods. The hybrid key exchange stays, because only the certificate failed.

3. Remove the cause and acknowledge the trip. The policy starts `PurePQCCanary` again.

   ```sh
   kubectl -n shop delete pod/old-client serviceaccount/old-client
   G=$(kubectl -n shop get cryptomigrationpolicy shop -o jsonpath='{.status.breaker.trippedGeneration}')
   kubectl -n shop annotate cryptomigrationpolicy/shop epitaxy.isochore.github.io/acknowledge-trip="$G" --overwrite
   ```

The runbook [A breaker tripped](../operations/runbooks.md#a-breaker-tripped) tells you how to find the cause in a real case.

## Drop classical connections in the kernel

With `downgradeProtection.mode: SocketReset`, the sensor drops a connection to these pods that has no hybrid group or a TLS version before 1.3. The application does not take part.

1. Read who would lose the connection.

   ```sh
   kubectl -n shop get cryptomigrationpolicy shop \
     -o jsonpath='{.status.conditions[?(@.type=="ClassicalCallers")].message}{"\n"}'
   ```

   ```text
   every caller since 2026-12-21T08:14:05Z offers a hybrid group
   ```

   Check that the time is more than 24 hours ago. In the quickstart cluster, you know all clients and can continue. For clients that connect less often, use the [query for a longer time](../operations/runbooks.md#classical-callers-block-enforcement).

2. Set the mode, and check that the guard covers all pods.

   ```sh
   kubectl -n shop patch cryptomigrationpolicy shop --type=merge \
     -p '{"spec":{"downgradeProtection":{"mode":"SocketReset"}}}'
   kubectl -n shop get cryptomigrationpolicy shop \
     -o jsonpath='{.status.conditions[?(@.type=="PodsGuarded")].message}{"\n"}'
   ```

   ```text
   the kernel guard covers every running pod of the policy
   ```

   In an enforced stage, the mode is active at once, without a canary. When you set it before the rollout, the policy stops before enforcement while classical callers exist.

3. Test it with a client that offers only `x25519`.

   ```sh
   kubectl -n shop create serviceaccount classical-client
   kubectl -n shop run classical-client --image=localhost:5001/epitaxy-e2e-peer:quickstart --restart=Never \
     --overrides='{"spec":{"serviceAccountName":"classical-client"}}' -- \
     get -addr=shop.shop.svc:8443 -rate=5 -groups=x25519
   kubectl -n shop wait pod/classical-client --for=condition=Ready --timeout=1m
   ```

   Read its log after some seconds:

   ```sh
   kubectl -n shop logs classical-client --tail=1
   ```

   The log shows only failures with `connection reset by peer`. A TLS 1.3 client sends its last handshake message before the reset arrives. Some clients therefore report the reset as an error of the first request, and not of the handshake.

These failures do not trip the breaker, because they are intended.
To restore classical clients, set the mode to `AuditAndAlert`. New connections work after some seconds.

To guard a pod without a policy, set the label `epitaxy.isochore.github.io/ratchet-strict: "true"` on it. The label has no gate, so check the callers first.

`SocketReset` does not guard QUIC and does not guard Envoy pods. [Sensor](../concepts/sensor.md#the-kernel-guard) explains how the guard works.

## Use pod certificates of the kubelet

With `deliveryMode: ControlPlanePodCertificateRequest`, the kubelet creates the key and requests the certificate. The operator signs it. Use this mode when your rules do not permit another component to handle keys.
It needs Kubernetes 1.37 and `ReplicaCanary`. ML-DSA keys need Kubernetes 1.38 and two alpha gates, so use the strategy `ClassicalCertWithHybridKEM`.

1. Create the policy with this delivery mode and `classicalFallbackIssuerRef`. Remove the certificate volume from your Deployment, and let the application read `tls.crt` and `tls.key` in `/var/run/epitaxy/credentials`.

2. Wait until the policy selects the pods, then start the pods. The webhook adds the volume only for a resolved policy.

   ```sh
   kubectl -n <namespace> wait cryptomigrationpolicy/<policy> --for=condition=TargetResolved --timeout=2m
   kubectl -n <namespace> rollout restart deployment/<name>
   ```

3. Check the requests.

   ```sh
   kubectl -n <namespace> get podcertificaterequests
   ```

   Each pod has one request with the signer `epitaxy.isochore.github.io/workload` and the state `Issued`.

The certificate chain has an intermediate CA of Epitaxy below your `ClusterIssuer`. Clients need only the CA of the issuer.

### Trust another namespace

The file `ca.crt` in the volume has the CAs of the policies in the same namespace only. When your pod calls a server in another namespace, for example `payments`, add a volume to the pod:

```yaml
volumes:
- name: payments-ca
  projected:
    sources:
    - clusterTrustBundle:
        signerName: epitaxy.isochore.github.io/workload
        labelSelector: {matchLabels: {epitaxy.isochore.github.io/policy-namespace: payments}}
        path: ca.crt
        optional: true
```

Mount it at a path of its own, and let the application read this file too. An application that can read only one CA file can select more than one namespace with an expression:

```yaml
labelSelector:
  matchExpressions:
  - {key: epitaxy.isochore.github.io/policy-namespace, operator: In, values: [shop, payments]}
```

A CA is not limited to the names of its namespace. Select only namespaces whose policy authors you trust.

## Go back

```sh
kubectl -n shop delete cryptomigrationpolicy shop
```

The operator restores the replicas and removes the canary Deployment. Running pods keep their groups and their present certificate.
Nobody renews a certificate of Epitaxy without a policy. When the Deployment has a `csi.epitaxy.isochore.github.io` volume, change it back to your Secret within 24 hours.
