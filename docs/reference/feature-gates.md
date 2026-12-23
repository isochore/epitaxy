# Feature gates

Each feature gate of Valence is alpha and off by default. Only valence-operator has the gates.

Set them with the Helm value `featureGates`:

```yaml
featureGates:
  EnvoyMLDSACertificates: true
```

The chart passes the value to the operator flag `--feature-gates`, as `Name=true,Name=false` pairs.
The operator does not start if a name is unknown.

If a policy needs a gate that is off, the condition `PreFlightFeatureGates` is `False`
with the reason `FeatureGateDisabled`.

| Feature gate | A policy needs it when | It also controls |
|---|---|---|
| `CompositeMLDSA` | `certificateStrategy` is `CompositeMLDSA`. | |
| `MerkleTreeCertificates` | `certificateStrategy` is `CompactMerkleTreeCertExperimental`. | |
| `TrustAnchorIDs` | `enableTrustAnchorIdElision` is `true`, and the strategy is not `ClassicalCertWithHybridKEM` or `CompactMerkleTreeCertExperimental`. | The delivery of the credential list to the servers. |
| `EnvoyMLDSACertificates` | `targetSignatureAlgorithm` is an ML-DSA algorithm, `executionMode` is `DownstreamListenerWeighted`, and the strategy is not `ClassicalCertWithHybridKEM`. | |
| `PodCertificateMLDSA` | `targetSignatureAlgorithm` is an ML-DSA algorithm, `deliveryMode` is `ControlPlanePodCertificateRequest`, and the strategy is not `ClassicalCertWithHybridKEM`. | ML-DSA keys in the pod webhook and in the pod certificate signer. |

`PodCertificateMLDSA` also needs the Kubernetes feature gate `PodCertificateMLDSA`
(Kubernetes 1.38 or later) on the kube-apiserver and the kubelets.
