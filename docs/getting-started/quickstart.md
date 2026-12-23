# Quickstart

In this tutorial, you install Valence in a local kind cluster and look at the cryptography of a running service. Then you move the service to hybrid post-quantum key exchange.
No client loses a connection, and you see each step in the client log.

No images are published, so the first step builds them from the source. The build is the longest part. The other steps need about 10 minutes.

## Before you start

You need Linux 5.15 or later with BTF, 4 CPUs and 8 GiB of memory for the cluster, and these tools: Docker, kind, kubectl, Helm, jq and make.
Run the commands in the root directory of this repository.

On macOS, the kernel of Docker Desktop is not sufficient. Use the Lima VM of the repository, which contains all tools. Run all later commands in its shell:

```sh
make lima-up
make lima-shell
```

## 1. Build the images and create the cluster

```sh
make e2e-images E2E_TAG=quickstart

export KUBECONFIG=$HOME/.kube/valence-quickstart
export KIND_NODE_IMAGE=kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5
hack/e2e-kind.sh up valence-quickstart $KUBECONFIG
hack/e2e-images.sh localhost:5001 quickstart
```

The cluster has four nodes with Kubernetes 1.37, and an image registry at `localhost:5001`. The last command pushes the images and writes the file `bin/e2e-images.yaml` with their digests.

## 2. Install what Valence needs

Valence needs cert-manager and an OCI registry with HTTPS. The file `platform.yaml` creates two certificate authorities and a registry inside the cluster.

```sh
helm upgrade --install cert-manager oci://quay.io/jetstack/charts/cert-manager --version v1.22.0 \
  --namespace cert-manager --create-namespace --wait \
  --set crds.enabled=true \
  --set featureGates=MLDSAPrivateKeys=true \
  --set webhook.featureGates=MLDSAPrivateKeys=true

kubectl apply -f docs/getting-started/quickstart/platform.yaml
kubectl wait --for=condition=Ready clusterissuer/classical-ca clusterissuer/pqc-ca --timeout=2m
kubectl -n registry rollout status deployment/registry --timeout=2m
```

Give Valence the CA of the registry:

```sh
kubectl -n cert-manager get secret classical-ca -o jsonpath='{.data.tls\.crt}' | base64 -d > ca.crt
kubectl create namespace valence-system
kubectl -n valence-system create configmap valence-cbom-registry-ca --from-file=ca.crt
```

## 3. Install Valence

```sh
helm upgrade --install valence charts/valence --namespace valence-system --wait --timeout 10m \
  --values bin/e2e-images.yaml --values docs/getting-started/quickstart/values.yaml
kubectl wait --for=create apiservice/v1alpha1.agility.valence.io --timeout=5m
kubectl wait --for=condition=Available apiservice/v1alpha1.agility.valence.io --timeout=5m
```

## 4. Start a service with classical TLS

The file `shop.yaml` creates an HTTPS server with four pods, which offers only classical groups, and two clients.
The clients open 15 connections per second each, and also offer the hybrid group `X25519MLKEM768`. Many current clients do this.

```sh
kubectl create namespace shop
kubectl -n shop create configmap classical-ca --from-file=ca.crt
kubectl apply -f docs/getting-started/quickstart/shop.yaml
kubectl -n shop rollout status deployment/shop deployment/callers --timeout=2m
kubectl -n shop logs deployment/callers --tail=1
```

```json
{"time":"2026-12-22T23:30:58.814007784Z","ok":15,"failed":0,"groups":{"X25519":15},"sigs":{"ECDSA":15},"servers":{"shop-988f64b8-bphmg":6,"shop-988f64b8-fdhqk":4,"shop-988f64b8-jzhf6":5}}
```

All 15 handshakes used `X25519`. A quantum computer can decrypt a recording of this traffic later.

## 5. Look at the inventory

You did not configure anything for the shop. Valence observes all workloads. Wait about one minute:

```sh
kubectl get workloadcryptosummaries,livecboms -n shop
```

```text
NAME                                                   KEM-LEVEL   OUTBOUND-KEM-LEVEL   SIGNATURE-LEVEL   QUIC   TUNNELS   OBSERVED
workloadcryptosummary.valence.io/deployment-callers    0                                0                                  24s
workloadcryptosummary.valence.io/deployment-shop       0                                0                                  4s

NAME                                          VERIFIED   REASON     DIGEST         COMPONENTS   GENERATED
livecbom.agility.valence.io/deployment-shop   True       Verified   4ac4d8b24db8   7            42s
```

`KEM-LEVEL` 0 means that a quantum computer breaks the key exchange. The summary names the clients:

```sh
kubectl -n shop get workloadcryptosummary deployment-shop -o json \
  | jq '.status | {handshakesByGroupClass, handshakesWithoutHybridOffer, topBlockingLegacyCallers}'
```

```json
{
  "handshakesByGroupClass": {
    "classical": 1574
  },
  "handshakesWithoutHybridOffer": 0,
  "topBlockingLegacyCallers": [
    {
      "handshakes": 1574,
      "identity": "spiffe://cluster.local/ns/shop/sa/callers",
      "namedGroup": 29,
      "tlsVersion": 772
    }
  ]
}
```

`handshakesWithoutHybridOffer` is 0: each client is ready, and only the server is not. The group 29 is `X25519`.

`LiveCBOM` is the complete record in CycloneDX 1.7 format, signed and stored in the registry:

```sh
kubectl -n shop get livecbom deployment-shop -o json | jq '[.bom.components[].name]'
```

```json
["AES-128-GCM", "ECDSA-P256", "RSA-2048", "X25519", "shop.shop.svc", "Classical CA", "TLSv1.3"]
```

`RSA-2048` comes from the service account tokens that the cluster signs.

## 6. Migrate the service

The policy asks for `X25519MLKEM768`, first on 50 percent of the pods, for 30 seconds:

```sh
kubectl apply -f docs/getting-started/quickstart/policy.yaml
```

The pods get their certificates from Valence now. Replace the Secret volume of the Deployment with a `csi.valence.io` volume that names the policy:

```sh
kubectl -n shop patch deployment shop --type=json -p '[{
  "op": "replace", "path": "/spec/template/spec/volumes/0",
  "value": {"name": "credentials", "csi": {"driver": "csi.valence.io",
    "volumeAttributes": {"mode": "files", "policy": "shop/shop"}}}}]'
kubectl -n shop rollout status deployment/shop --timeout=3m
```

Watch the policy. Press Ctrl+C when the stage is `HybridEnforced`, after about 2 minutes.

```sh
kubectl -n shop get cryptomigrationpolicy shop -w
```

The stages are:

| Stage | What happened |
| :--- | :--- |
| `Observe` | Valence measured the failure rate of the old configuration |
| `PreFlight` | It requested a test certificate, and checked that each pod opens a rotated certificate file |
| `HybridCanary` | 2 of 4 pods ran the new configuration. The breaker compared their failures with the others |
| `HybridEnforced` | All pods run it |

At the end, the condition `Progressing` has the reason `Complete`:

```sh
kubectl -n shop wait cryptomigrationpolicy/shop --for=jsonpath='{.status.conditions[?(@.type=="Progressing")].reason}'=Complete --timeout=5m
```

## 7. See the result

```sh
kubectl -n shop logs deployment/callers --tail=1
```

```json
{"time":"2026-12-22T23:33:15.814006658Z","ok":15,"failed":0,"groups":{"X25519MLKEM768":15},"sigs":{"ECDSA":15},"servers":{"shop-6485d96b9c-8rbdz":2,"shop-6485d96b9c-kvhvf":4,"shop-6485d96b9c-ntn4g":2,"shop-6485d96b9c-qfck6":7}}
```

All handshakes use the hybrid group. Now count the failed connections since you created the policy:

```sh
start=$(kubectl -n shop get cryptomigrationpolicy shop -o jsonpath='{.metadata.creationTimestamp}')
kubectl -n shop logs -l app=callers --tail=-1 --since-time=$start | jq -s 'map(.failed) | add'
```

```text
0
```

Earlier lines can show some failures, because the clients started before the server was ready.

Look at the inventory again:

```sh
kubectl -n shop get workloadcryptosummary deployment-shop -o json | jq '.status.handshakesByGroupClass'
```

```json
{
  "hybridMLKEM": 1285
}
```

In this quickstart, the counters cover one minute. The default is 10 minutes.

`KEM-LEVEL` changes to 3 after the next update of the summary. It can also stay 0 for 24 hours, if Valence saw a classical handshake before it knew the identity of the client, or if a classical client did not connect again. The counters show the change at once. See [Levels](../concepts/live-cbom.md#levels).

The signature level is 0 because the certificate is ECDSA, as the policy asks. Key exchange is the urgent part, because an attacker can record traffic today.

## 8. Clean up

```sh
hack/e2e-kind.sh down valence-quickstart $KUBECONFIG
rm ca.crt
```

On macOS, leave the VM with `exit` and stop it with `make lima-down`.

## Next steps

- [Rollout](../concepts/rollout.md) explains the stages and the evidence that each step needs.
- [Workload pods](../guides/workload-pods.md) continues with ML-DSA certificates, and shows a rollback.
- [Gateway listener](../guides/gateway-listener.md) does the same for traffic from outside the cluster.
- [Installation](installation.md) covers your own cluster.
