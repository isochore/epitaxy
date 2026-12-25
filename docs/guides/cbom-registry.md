# CBOM registry

This guide shows how to connect Epitaxy to an OCI registry and how to verify a CBOM document outside the cluster. It also shows how to change the signing key without a gap.

## Requirements for the registry

- HTTPS. The engine and the API server do not use plain HTTP.
- The OCI distribution API. With the referrers API of version 1.1, the engine uses it. Otherwise it stores the signature under a tag, and cosign finds both.
- Artifacts with their own media types. Most registries accept them; some need a setting.
- Repositories that appear with the first push. Epitaxy creates one repository for each workload. When your registry needs a definition for each repository, for example Amazon ECR, configure the creation at push.

A repository has the path `<ociRepository>/<clusterName>/<namespace>/<kind>-<name>`. The tag of a document is its posture digest. Epitaxy deletes nothing; use the retention rules of the registry.

## Set the credentials

Use two accounts. The engine pushes and the API server only reads, so a person who controls the API server cannot replace a document.

```sh
kubectl -n epitaxy-system create secret docker-registry epitaxy-cbom-registry \
  --docker-server=registry.example.com --docker-username=<push user> --docker-password=<password>
kubectl -n epitaxy-system create secret docker-registry epitaxy-cbom-registry-pull \
  --docker-server=registry.example.com --docker-username=<pull user> --docker-password=<password>
```

With `inventoryOnly: true`, nothing pulls, so the second Secret is not necessary.

Then set the Helm values `cbom.ociRepository`, and `cbom.registryCAConfigMap` for a private CA. See [Installation](../getting-started/installation.md#3-prepare-the-registry).

Check the result:

```sh
kubectl get workloadcryptosummary deployment-shop -n shop -o jsonpath='{.status.latestCbomOciUri}{"\n"}'
kubectl get livecbom deployment-shop -n shop -o jsonpath='{.status.conditions}{"\n"}'
```

```text
registry.example.com/security/cbom/production-1/shop/deployment-shop@sha256:7bc2d639de8c17368580937cb824649a60a650710ca953890c68b803ce1b81ef
[{"lastTransitionTime":"2026-12-22T23:36:50Z","message":"The artifact matches its digest and has an attestation signed by a CBOM verification key.","reason":"Verified","status":"True","type":"Verified"}]
```

With `inventoryOnly: true`, the second command fails, because the cluster has no `LiveCBOM` API.
An empty first line means that the engine published nothing yet. `epitaxy_cbom_publications_total` counts the results.

The engine sends its credential only to the host in `cbom.ociRepository` and to the token service that this registry names.

To move to another registry, create the credentials for it and change `cbom.ociRepository`. The engine then publishes a new document for each workload with traffic and does not read the old ones. A change of `clusterName` has the same effect. The [ratchet marks](../concepts/live-cbom.md#downgrade-detection) in the old documents start again.

## Read a document

```sh
kubectl get livecbom deployment-shop -n shop -o json | jq .bom > shop.cdx.json
```

The file is a CycloneDX 1.7 document, and each tool that supports this version can read it.
To permit a person to read these objects, bind the ClusterRole `epitaxy-livecbom-reader`.

## Verify a document with cosign

The API server verifies each document already. Use cosign when a person outside the cluster must check one, for example an auditor.
You need cosign 3 and the public key.

1. Get the public key, and create an empty trusted root. Epitaxy does not write to a transparency log, so cosign must not ask for one.

   ```sh
   kubectl -n epitaxy-system get configmap epitaxy-cbom-signing-pub -o jsonpath='{.data.cosign\.pub}' > cosign.pub
   echo '{"mediaType":"application/vnd.dev.sigstore.trustedroot+json;version=0.1"}' > trusted-root.json
   ```

2. Get the address of the document.

   ```sh
   URI=$(kubectl get workloadcryptosummary deployment-shop -n shop -o jsonpath='{.status.latestCbomOciUri}')
   ```

3. Verify it. Add `--registry-cacert ca.crt` for a registry with a private CA.

   ```sh
   cosign verify-attestation --key cosign.pub --type cyclonedx \
     --trusted-root trusted-root.json --rekor-threshold 0 --timestamp-threshold 0 "$URI"
   ```

   The result is a line of JSON with the document, and this text:

   ```text
   WARNING: Skipping tlog verification is an insecure practice that lacks transparency and auditability verification for the attestation.

   Verification for registry.example.com/security/cbom/production-1/shop/deployment-shop@sha256:7bc2d639... --
   The following checks were performed on each of these signatures:
     - The cosign claims were validated
     - Existence of the claims in the transparency log was verified offline
     - The signatures were verified against the specified public key
   ```

   The warning is expected. A wrong key gives `no matching attestations` and a nonzero exit code.

`cosign.pub` can hold several keys during a rotation. cosign reads only the first one, so split the file and try each key.

cosign cannot verify an ML-DSA signature. With an ML-DSA signing key, use the API server of Epitaxy for the verification.

## Use your own signing key

The chart creates an ECDSA P-256 key when the Secret `epitaxy-cbom-signing` does not exist. To bring your own key, create the Secret and the ConfigMap before the installation.

```sh
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out key.pem
openssl pkey -in key.pem -pubout -out cosign.pub
kubectl -n epitaxy-system create secret generic epitaxy-cbom-signing --from-file=key.pem
kubectl -n epitaxy-system create configmap epitaxy-cbom-signing-pub --from-file=cosign.pub
```

For an ML-DSA key, use `openssl genpkey -algorithm ML-DSA-65 -out key.pem` with OpenSSL 3.5 or later.

## Rotate the signing key

The order matters. When the new private key is active before the new public key, the API server rejects all new documents.

1. Create the new key pair as above, as `key-new.pem` and `cosign-new.pub`.

2. Publish both public keys. Put the new one first, so cosign users get it.

   ```sh
   kubectl -n epitaxy-system get configmap epitaxy-cbom-signing-pub -o jsonpath='{.data.cosign\.pub}' > cosign-old.pub
   cat cosign-new.pub cosign-old.pub > cosign.pub
   kubectl -n epitaxy-system create configmap epitaxy-cbom-signing-pub --from-file=cosign.pub \
     --dry-run=client -o yaml | kubectl apply -f -
   ```

3. Wait two minutes. The kubelet needs up to one minute for the file, and the API server reads it every 30 seconds.

4. Replace the private key. kubectl prints a warning about a missing annotation the first time; ignore it.

   ```sh
   kubectl -n epitaxy-system create secret generic epitaxy-cbom-signing --from-file=key.pem=key-new.pem \
     --dry-run=client -o yaml | kubectl apply -f -
   ```

   The engine finds the new key within one minute, and signs the published documents again. It signs 16 documents every 5 seconds, so 10,000 documents need about 52 minutes.

5. Wait until no document has a signature of the old key only.

   ```sh
   kubectl -n epitaxy-system port-forward deployment/epitaxy-cbom-engine 9090 &
   curl -s localhost:9090/metrics | grep epitaxy_cbom_attestations
   ```

   ```text
   epitaxy_cbom_attestations{signing_key="current"} 1
   epitaxy_cbom_attestations{signing_key="other"} 16
   ```

   Before the engine has read the new key, `current` still means the old key, and `other` is 0. Wait until you saw the number of `other` go up and then down to 0, or wait at least two minutes after step 4.

   Keep the old public key until then. A new leader accepts a document only with a signature of the current key or of a key in this ConfigMap. Otherwise it publishes a new document after 10 minutes, and the ratchet marks of the old one start again.

   Only the leader reports this metric. When you get no line, forward the port of the other pod. The rotation is complete when `other` is 0 again.

6. Remove the old public key.

   ```sh
   kubectl -n epitaxy-system create configmap epitaxy-cbom-signing-pub --from-file=cosign.pub=cosign-new.pub \
     --dry-run=client -o yaml | kubectl apply -f -
   ```

Older documents in the registry, which no workload uses now, keep the old signature. Save the old public key for as long as you keep these documents.

After a theft of the key, do steps 1, 2 and 4 without the wait, and remove the old key at once. `LiveCBOM` objects then report `Verified=False` until the engine has signed them again.
