# Alpha certificates

This guide lets you test three certificate formats whose use in TLS is still a draft.
Two of them make a post-quantum handshake smaller, and one signs with two algorithms. Use this guide to see their effect, and to prepare your own CA or TLS library.

> **Use a test cluster only.** The issuer of this guide keeps its keys in memory. Only the test peers of this repository are tested. For composite certificates, they use private codepoints, so other TLS libraries cannot complete the handshake. The formats can change with each draft, without compatibility.

## The three features

| Feature gate | What it changes | Specification of the format | Reason to test it |
| :--- | :--- | :--- | :--- |
| `CompositeMLDSA` | One certificate has an ML-DSA key and a classical key. A signature is valid only when both parts are | RFC 10073, and the TLS draft `draft-ietf-tls-composite-mldsa` | The certificate stays safe when one of the two algorithms breaks |
| `TrustAnchorIDs` | The client names the CA certificates that it has. The server leaves these out of the handshake | `draft-ietf-tls-trust-anchor-ids` | 5,570 bytes of certificates and not 11,095, for ML-DSA-65 with one intermediate |
| `MerkleTreeCertificates` | A short proof of membership in a log replaces the signature of the CA | `draft-ietf-plants-merkle-tree-certs` | 2,167 bytes for a client that knows a recent state of the log, and 4,596 for the others |

All three need pods with `deliveryMode: EpitaxyCsiEphemeral`. They do not work on Envoy.

## Requirements

- The cluster of the [quickstart](../getting-started/quickstart.md), steps 1 to 3, or another test cluster with Kubernetes 1.37.
- cert-manager with both ML-DSA gates.
- An external issuer that supports the format. cert-manager cannot sign any of the three. This guide uses the reference CA of the repository.

## 1. Build the reference CA and the peers

```sh
make reference-peers-images
kind load docker-image reference-ca:dev reference-peer:dev --name epitaxy-quickstart
kubectl apply -f test/reference-peers/deploy/reference-ca.yaml
kubectl -n reference-ca rollout status deployment/reference-ca --timeout=2m
```

The manifest also gives two permissions that each external issuer needs: cert-manager may approve requests for it, and the operator may read its trust bundle.

## 2. Turn the gates on

```yaml
# alpha-values.yaml
featureGates:
  CompositeMLDSA: true
  TrustAnchorIDs: true
  MerkleTreeCertificates: true
operator:
  externalIssuers:
  - {group: reference-ca.epitaxy.isochore.github.io, resources: [referenceclusterissuers]}
```

```sh
helm upgrade epitaxy charts/epitaxy --namespace epitaxy-system --reuse-values --wait --values alpha-values.yaml
```

A policy that needs a gate which is off stops in `PreFlight` with the reason `FeatureGateDisabled`.

## 3. Migrate a workload to composite certificates

[`composite.yaml`](alpha-certificates/composite.yaml) creates an issuer, a server, a client and a policy in the namespace `composite`.

```sh
kubectl apply -f docs/guides/alpha-certificates/composite.yaml
kubectl -n composite create configmap classical-ca --from-file=ca.crt
kubectl -n composite get cryptomigrationpolicy web -w
```

The file `ca.crt` is the one from step 2 of the quickstart. The policy goes through all stages to `PurePQCEnforced` in about 5 minutes. Then read the last handshake of the client:

```sh
kubectl -n composite logs deployment/client --tail=1 | jq -c
```

```json
{"certificateBytes":11497,"chainLength":2,"group":"X25519MLKEM768","leafKey":"1.3.6.1.5.5.7.6.45","ok":true,"reply":"ok"}
```

`leafKey` is the OID of `id-MLDSA65-ECDSA-P256-SHA512`.

The namespace has the label `cert-manager.io/disable-validation: "true"`. The webhook of cert-manager checks the signature of each request and does not know composite keys. Without the label, the policy stops with the reason `CompositeRequestRejected`.
The label turns off the validation of all cert-manager objects in this namespace.

## 4. Test the other two formats

Copy the file, replace each `composite` with a new name, and change these values:

| Value | Trust anchor identifiers | Merkle tree certificates |
| :--- | :--- | :--- |
| Name, also the value of `--tls` | `tai` | `mtc` |
| `spec` of the issuer | `{mode: X509, algorithm: ML-DSA-65, trustAnchorID: "32473.21"}` | `{mode: MerkleTree, trustAnchorID: "32473.22", landmarkInterval: 30s}` |
| `certificateStrategy` | `PureMLDSA` | `CompactMerkleTreeCertExperimental` |
| `enableTrustAnchorIdElision` | `true` | Not set |
| `targetSignatureAlgorithm` | `ML-DSA-65` | `ML-DSA-44` |
| `--credentials` of the server | `/tls/credentials.pem` | `/tls/credentials.pem` |

`credentials.pem` contains more than one certificate path. The server selects one for each client.

At the end, the log of the client shows the short form:

| Fields of the log | Trust anchor identifiers | Merkle tree certificates |
| :--- | :--- | :--- |
| `leafKey` | `2.16.840.1.101.3.4.3.18` (ML-DSA-65) | `2.16.840.1.101.3.4.3.17` (ML-DSA-44) |
| Short form | `matchedTrustAnchor` is `true`, `chainLength` is 1 | `landmarkRelative` and `trustedSubtree` are `true` |

`make test-alpha-kind` checks these fields for all three formats in its own cluster.

A client that does not have the trust anchor, or that has no recent state of the log, gets the longer form. No client needs both.

## Use your own issuer

Epitaxy works with each issuer that implements the `CertificateRequest` contract of cert-manager. For trust anchor identifiers and Merkle tree certificates, it must also:

- write its trust anchors as PEM to `status.trustBundle` of the issuer object. The operator copies them into the `ClusterTrustBundle` and needs the permission from `operator.externalIssuers`;
- include a trust anchor identifier in each CA certificate;
- for Merkle tree certificates only, write the credential list to the annotation `<API group of the issuer>/credentials` of the `CertificateRequest`.

The [description of the reference peers](../../test/reference-peers/README.md) defines the file formats.

## Clean up

```sh
kubectl delete -f docs/guides/alpha-certificates/composite.yaml
kubectl delete -f test/reference-peers/deploy/reference-ca.yaml
```

Then set the three gates to `false` and upgrade the release again.
