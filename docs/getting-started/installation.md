# Installation

This page tells you how to install Epitaxy in your own cluster, check it, upgrade it and remove it.
For a first look in a local cluster, use the [quickstart](quickstart.md).

The installation changes no workload. Epitaxy starts with the inventory, and a workload changes only when you create a `CryptoMigrationPolicy`.

There are two installations. Both have the same chart.

- The full installation has the inventory, the policies and the `LiveCBOM` API.
- [Inventory only](#inventory-only) shows which workload and which client negotiate which groups. It has fewer requirements and no privileged container.

## Requirements

| Part | Full installation | Inventory only |
| :--- | :--- | :--- |
| Kubernetes | 1.36 or later. 1.37 or later for ML-DSA certificates on workloads (`ClusterTrustBundle`) and for pod certificates | 1.33 or later |
| Nodes | Linux 5.15 or later with BTF (`/sys/kernel/btf/vmlinux`), cgroup v2, a mounted `/sys/fs/bpf`, x86-64 or arm64 | The same |
| cert-manager | v1.22 | Not used |
| OCI registry | HTTPS, with a certificate that the engine can verify. Plain HTTP is not supported | Optional |
| Envoy Gateway | v1.10 with Gateway API v1.4, only for policies on a Gateway | Not used |
| Helm | 3 or 4, with OCI support | 3 or 4 |

On Google Kubernetes Engine (GKE), use a Standard cluster. With private nodes, the default firewall can [limit the control plane to the ports 443 and 10250](https://docs.cloud.google.com/kubernetes-engine/docs/how-to/private-clusters) of the nodes. Then add a rule for the pod ports 9443 and 9444 of the operator and 6443 of the API server.

The agent runs a privileged container, and the probe needs `CAP_BPF` and `CAP_NET_ADMIN`. With inventory only, there is no agent, and the probe needs the same capabilities. A cluster with Pod Security Admission must permit this in `epitaxy-system`.
The [security model](../concepts/security-model.md) lists all privileges.

### Tested platforms

The end-to-end tests ran in kind with Kubernetes 1.37 and Helm 4, in a Linux virtual machine on arm64. The test of the inventory-only installation uses Kubernetes 1.33.
No test installs the chart with Helm 3, or the full installation on Kubernetes 1.36. On x86-64, the recorded results are only benchmarks of the probe.

A development version passed the end-to-end tests on two other platforms on 2026-12-23. Later versions are not tested there:

- GKE 1.37.3 with Dataplane V2 and Container-Optimized OS. Google [does not support custom eBPF programs](https://docs.cloud.google.com/kubernetes-engine/docs/concepts/dataplane-v2) on these nodes, and can change its own programs. Test each new GKE version in a separate cluster first. If you need the support of Google, use a cluster without Dataplane V2.
- One node with SELinux in enforcing mode: Rocky Linux 10.3, CRI-O 1.37 and container-selinux 2.250. Other distributions, and containerd with SELinux, are not tested.

## Inventory only

Build the images as in [step 4](#4-build-the-images). Then install the chart with one value:

```sh
helm upgrade --install epitaxy charts/epitaxy \
  --namespace epitaxy-system --create-namespace --wait \
  --values bin/e2e-images.yaml --set inventoryOnly=true
```

Set `clusterName` too when you collect the data of more than one cluster.

```sh
kubectl -n epitaxy-system get pods
```

```text
NAME                                   READY   STATUS    RESTARTS   AGE
epitaxy-cbom-engine-5cf855bf76-f9jbb   1/1     Running   0          105s
epitaxy-cbom-engine-5cf855bf76-sbl2b   1/1     Running   0          105s
epitaxy-probe-br7zn                    1/1     Running   0          105s
epitaxy-probe-q9xw7                    1/1     Running   0          105s
epitaxy-probe-tl7wp                    1/1     Running   0          105s
epitaxy-probe-z95lr                    1/1     Running   0          105s
```

After about one minute, each workload with TLS, QUIC or SSH traffic has a summary. `kubectl get workloadcryptosummaries -A` lists all of them. This cluster has a server and two clients in the namespace `demo`:

```sh
kubectl get workloadcryptosummaries -n demo
```

```text
NAME                    KEM-LEVEL   OUTBOUND-KEM-LEVEL   SIGNATURE-LEVEL   QUIC   TUNNELS   OBSERVED
deployment-new-client   0                                0                                  36s
deployment-old-client   0                                0                                  96s
deployment-server       0                                0                                  36s
```

`KEM-LEVEL` 0 of `deployment-server` means that the server accepted a classical key exchange. A workload that serves no TLS, such as the two clients, always has 0. The status has the counters of the last 10 minutes and names the client:

```sh
kubectl -n demo get workloadcryptosummary deployment-server \
  -o jsonpath='{.status.handshakesByGroupClass}{"\n"}{.status.topBlockingLegacyCallers}{"\n"}'
```

```text
{"classical":96,"hybridMLKEM":96}
[{"handshakes":96,"identity":"spiffe://cluster.local/ns/demo/sa/old-client","namedGroup":29,"tlsVersion":772,"withoutHybridOffer":96}]
```

The old client is the ServiceAccount `old-client`, and the group 29 is `X25519`; the [algorithms reference](../reference/algorithms.md) has all numbers. `withoutHybridOffer` counts the handshakes in which the client offered no hybrid group. [Live CBOM](../concepts/live-cbom.md) explains the other fields.

### What is missing

- Policies and sunset rules. The cluster does not know these types, so `kubectl apply` of a policy fails with `no matches for kind "CryptoMigrationPolicy"`.
- The `LiveCBOM` API, the credential agent, the CSI driver, the operator, and all webhooks.
- [Deep discovery](../guides/deep-discovery.md). The chart refuses it together with `inventoryOnly`.
- The counters from the access logs of Envoy, and the downgrade detection that uses them.
- The CBOM documents, while `cbom.ociRepository` is empty. When you set it, the engine signs and pushes each document as in the full installation. Do [step 3](#3-prepare-the-registry) first, and read a document with [cosign](../guides/cbom-registry.md#verify-a-document-with-cosign).

The sensor still obeys the pod label `epitaxy.isochore.github.io/ratchet-strict: "true"`, and drops classical connections to a pod that has it. See [the kernel guard](../concepts/sensor.md#the-kernel-guard).

Without a registry, a new engine leader starts from the summaries. They keep the callers without a hybrid offer (up to 10 for each workload) and the classical destinations.
The levels, the counters and the other connections come back with the next traffic. A workload without new traffic shows no key exchange until then.

### Renew the certificate

A hook Job creates the certificate of the engine. It is valid for 10 years, the same as the internal CA of the full installation, because nothing renews it between two runs of Helm.
Each `helm upgrade` replaces it when less than half of this time is left.

To replace it now, delete the Secret and run `helm upgrade` again with the same values:

```sh
kubectl -n epitaxy-system delete secret epitaxy-cbom-engine-tls
helm upgrade epitaxy charts/epitaxy --namespace epitaxy-system --reuse-values --wait
```

The engine and the probes read the new files without a restart, after the kubelet updated them. This takes up to about two minutes. A probe that must connect again in this time waits, and keeps a limited amount of data.

### Change to the full installation

The full installation needs Kubernetes 1.36. Do the steps [1](#1-install-cert-manager) to [3](#3-prepare-the-registry) below, and then:

```sh
helm upgrade epitaxy charts/epitaxy --namespace epitaxy-system --wait --timeout 10m \
  --reuse-values --set inventoryOnly=false --set cbom.ociRepository=<registry host>/<path>
```

cert-manager then replaces the certificate in the Secret `epitaxy-cbom-engine-tls`. The inventory continues. Some telemetry can get lost while the probes restart, because the old probes do not trust the new certificate. In a test cluster with four nodes, this took one minute.
The ConfigMap `epitaxy-cbom-engine-ca` has no use after this. You can delete it.

The other direction is not possible with an upgrade, because policies and volumes can be in use. [Uninstall](#uninstall) Epitaxy, delete its CRDs, and install it again. While the CRDs of the policies exist, the cluster accepts a policy that nothing acts on.

### Remove it

```sh
helm uninstall epitaxy --namespace epitaxy-system --wait
kubectl delete crd workloadcryptosummaries.epitaxy.isochore.github.io
kubectl delete namespace epitaxy-system
```

The uninstall also detaches the eBPF programs on each node. See [Programs on the nodes](#programs-on-the-nodes) when it reports a node.

`helm uninstall` keeps the CRD with all summaries, and the objects that the hook Jobs created.
With a registry, save the ConfigMap `epitaxy-cbom-signing-pub` before you delete the namespace. Without this public key, nobody can verify the published documents.

The steps below are for the full installation.

## 1. Install cert-manager

Epitaxy uses cert-manager for its internal certificates and for the certificates of your workloads.

```sh
helm upgrade --install cert-manager oci://quay.io/jetstack/charts/cert-manager --version v1.22.0 \
  --namespace cert-manager --create-namespace --wait \
  --set crds.enabled=true \
  --set featureGates=MLDSAPrivateKeys=true \
  --set webhook.featureGates=MLDSAPrivateKeys=true
```

The two gates let cert-manager create and accept ML-DSA keys. Set both: the webhook rejects an ML-DSA request without its gate, also when another issuer signs it.
You can leave them out when you use hybrid key exchange only.

## 2. Install Envoy Gateway

Skip this step when no policy will target a Gateway.

```sh
helm upgrade --install eg oci://docker.io/envoyproxy/gateway-helm --version v1.10.1 \
  --namespace envoy-gateway-system --create-namespace --wait \
  --set config.envoyGateway.extensionApis.enableEnvoyPatchPolicy=true \
  --set config.envoyGateway.extensionApis.enableSDSSecretRef=true
```

`EnvoyPatchPolicy` lets Epitaxy add the canary filter chain. The SDS secret reference lets a listener take its certificate from the credential agent. Only policies with `deliveryMode: EnvoySds` need it.

When you use another namespace, set the Helm value `envoyGatewayNamespace` of Epitaxy to it. Tenants must not have access to this namespace; the [security model](../concepts/security-model.md#the-namespace-of-envoy-gateway) gives the reason.

Install Envoy Gateway before Epitaxy. The operator looks for the Gateway API and Envoy Gateway types when it starts, and watches only the types that exist.
When you add them later, restart it:

```sh
kubectl -n epitaxy-system rollout restart deployment/epitaxy-operator
```

## 3. Prepare the registry

Choose a repository prefix for the CBOM documents. Then create the namespace and two Secrets. Use an account that can push for the first one, and a read-only account for the second one.

```sh
kubectl create namespace epitaxy-system

kubectl -n epitaxy-system create secret docker-registry epitaxy-cbom-registry \
  --docker-server=<registry host> --docker-username=<push user> --docker-password=<password>

kubectl -n epitaxy-system create secret docker-registry epitaxy-cbom-registry-pull \
  --docker-server=<registry host> --docker-username=<pull user> --docker-password=<password>
```

Both Secrets are optional for a registry without authentication.

When a private CA signed the certificate of the registry, give Epitaxy this CA:

```sh
kubectl -n epitaxy-system create configmap epitaxy-cbom-registry-ca --from-file=ca.crt=<CA file>
```

## 4. Build the images

No images are published. Build them from the source, and push them to a registry that your nodes can read.
The build runs in Docker on Linux, or in the Lima VM on macOS. See the [development guide](../contributing/development.md).

```sh
make e2e-images E2E_REGISTRY=<your registry> E2E_TAG=<tag>
hack/e2e-images.sh <your registry> <tag>
```

The script pushes the images and writes their digests to `bin/e2e-images.yaml`, a values file for the chart.
You can instead set `image.registry` and `image.tag`.

## 5. Install the chart

Write a values file.

```yaml
# values.yaml
clusterName: production-1          # part of each repository path; use a unique name for each cluster
trustDomain: cluster.local         # SPIFFE trust domain of the workload identities
cbom:
  ociRepository: registry.example.com/security/cbom
  registryCAConfigMap: ""          # epitaxy-cbom-registry-ca for a private CA
otlpEndpoint: ""                   # OTLP over gRPC, for example http://otel-collector.monitoring.svc:4317
networkPolicy:
  metricsFrom:
  - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: monitoring}}
```

The release namespace must be `epitaxy-system`.

```sh
helm upgrade --install epitaxy charts/epitaxy \
  --namespace epitaxy-system --create-namespace --wait --timeout 10m \
  --values bin/e2e-images.yaml --values values.yaml
```

The [Helm values reference](../reference/helm-values.md) describes each value. These have consequences that you must know before the installation:

| Value | Decide now because |
| :--- | :--- |
| `clusterName` | It is part of each document. A change creates new repositories and leaves the old ones. |
| `internalPKI.algorithm` | `ML-DSA-65` protects the connections between the components also against forged certificates. It needs the cert-manager gate, and a Kubernetes API server that accepts ML-DSA. Epitaxy tests this before it changes a certificate. |
| `webhooks.sunset.failurePolicy` | With `Fail`, a stopped operator blocks changes of the watched objects outside the protected namespaces. This also applies to the first minutes of the installation, until the operator has its certificate. |
| `protectedNamespaces` | Add the namespaces that your cluster needs to start, for example the one of your network plugin. |
| `operator.namespaces` | A list limits the operator to the workloads of these namespaces. Without it, a compromised operator controls the cluster. The namespaces must exist first. Delete the policies of a namespace before you remove it from the list, because the operator can no longer clean up there. See [A compromised operator](../concepts/security-model.md#a-compromised-operator). |
| `envoyGatewayNamespace` | It must be the namespace of the Envoy Gateway controller. A policy selects no proxy in another namespace, except in its own. |
| `deepDiscovery.enabled` | Keep it off, and read [Deep discovery](../guides/deep-discovery.md) first. |

### Network policies

The chart installs a NetworkPolicy for each component. Three cases need a value:

- Prometheus must scrape port 9090. Name its namespace in `networkPolicy.metricsFrom`; the default permits nobody.
- A NetworkPolicy sees the port of the pod, not of the Service. When your registry runs in the cluster and its Service uses another port, add the pod port to `networkPolicy.extraEgressPorts`.
- When the kube-apiserver endpoints use another port than 443 or 6443, set `networkPolicy.kubeAPIServerPorts`.

## 6. Verify

The operator issues the certificate of the API server after its start. Wait for the API:

```sh
kubectl wait --for=condition=Available apiservice/v1alpha1.agility.epitaxy.isochore.github.io --timeout=5m
kubectl -n epitaxy-system get pods
```

Expect one probe and one agent for each node, and two pods each for the operator, the engine and the API server:

```text
NAME                                   READY   STATUS    RESTARTS   AGE
epitaxy-apiserver-d685c97f4-nkzqf      1/1     Running   0          45s
epitaxy-apiserver-d685c97f4-t2tgj      1/1     Running   0          45s
epitaxy-cbom-engine-5fd95789d7-78bnz   1/1     Running   0          45s
epitaxy-cbom-engine-5fd95789d7-drtqj   1/1     Running   0          45s
epitaxy-credential-agent-2bscf         2/2     Running   0          45s
epitaxy-operator-cdb7bcfd4-hfbws       1/1     Running   0          45s
epitaxy-operator-cdb7bcfd4-mhgv5       1/1     Running   0          45s
epitaxy-probe-2pf96                    1/1     Running   0          45s
```

A probe can show `CreateContainerError` for some seconds. It waits until the agent installs its seccomp profile on the node.

After about one minute, the inventory has entries:

```sh
kubectl get workloadcryptosummaries -A
kubectl get livecboms -A
```

An empty list means that no TLS, QUIC or SSH handshake occurred, or that telemetry does not arrive. See [Troubleshooting](../operations/troubleshooting.md#the-inventory-is-empty).

## Upgrade

1. Read the changes of the new version. The API is `v1alpha1` and can change.
2. Build and push the new images.
3. Run the same `helm upgrade --install` command. The CRDs are templates of the chart, so the upgrade updates them.

You can upgrade during a rollout. The stage and the generation are in the status of the policy, and the agents keep their fence on disk. The breaker windows start again, so the current step needs new evidence.

## Uninstall

This section is for the full installation. For inventory only, see [Remove it](#remove-it).

Pods with a `csi.epitaxy.isochore.github.io` volume cannot terminate without the agent, and a changed route stays changed without the operator. Remove the uses first.

1. Delete all policies. The operator restores the routes, the Services and the replicas.

   ```sh
   kubectl delete cryptomigrationpolicies --all --all-namespaces
   ```

2. Remove the `csi.epitaxy.isochore.github.io` volumes from your Deployments and `EnvoyProxy` objects, and restart pods that got the volume from the webhook.
3. Uninstall.

   ```sh
   helm uninstall epitaxy --namespace epitaxy-system --wait
   ```

A check runs before anything is deleted. When something is still in use, the uninstall stops and prints a list:

```text
delete the policies first, then restart the pods without the volume, and uninstall again; still in use:
  CryptoMigrationPolicy shop/shop
  Pod shop/shop-6485d96b9c-8rbdz with a csi.epitaxy.isochore.github.io volume
to keep Epitaxy instead, run: helm rollback epitaxy 1 --namespace epitaxy-system
```

Helm 4 prints the list as one log line with `\n` between the entries, and then the error `Job Failed`. Helm marks the release as `uninstalling` at this point, but nothing is removed. To keep Epitaxy, run the `helm rollback` command from the message.

### Programs on the nodes

The eBPF programs of the probe stay attached when a probe stops, because an upgrade must have no gap. After the uninstall of both installations, the DaemonSet `epitaxy-probe-cleanup` detaches them on each node. `helm uninstall` waits up to three minutes for it.

When a node is down, the uninstall is complete, but Helm reports an error. The log of the Job `epitaxy-wait-cleanup` names the node. The DaemonSet then stays, and detaches the programs when the node is back. Delete it after that, and before you install Epitaxy again:

```sh
kubectl -n epitaxy-system get pods -l app.kubernetes.io/name=epitaxy-probe-cleanup -o wide
kubectl -n epitaxy-system delete daemonset epitaxy-probe-cleanup
```

`helm uninstall --no-hooks` does not detach the programs. A node that left the selection of `probe.nodeSelector` before the uninstall also keeps them. A restart of the node removes them, and this command on the node does the same:

```sh
sudo rm -r /sys/fs/bpf/epitaxy
```

Attached programs without a probe use some CPU time for each packet, and send nothing. The kernel guard of a policy with a floor also stays active.

### Objects that stay

These objects stay after an uninstall, because a mistake would lose data:

| Object | Delete it with |
| :--- | :--- |
| The three CRDs and all their objects | `kubectl delete crd cryptomigrationpolicies.epitaxy.isochore.github.io cryptosunsetrules.epitaxy.isochore.github.io workloadcryptosummaries.epitaxy.isochore.github.io` |
| Secret `epitaxy-cbom-signing`, ConfigMap `epitaxy-cbom-signing-pub` | `kubectl delete namespace epitaxy-system` |
| The documents in the registry | The tools of your registry |

Without the public key, nobody can verify the published documents. Save `epitaxy-cbom-signing-pub` before you delete the namespace.
