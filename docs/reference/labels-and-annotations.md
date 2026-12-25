# Labels, annotations, and finalizers

## Keys that you set

| Key | Kind | On | Values |
|---|---|---|---|
| `epitaxy.isochore.github.io/acknowledge-trip` | annotation | `CryptoMigrationPolicy` | The value of `status.breaker.trippedGeneration`. It releases a breaker in state `HoldForReview`. |
| `epitaxy.isochore.github.io/accept-classical-callers` | annotation | `CryptoMigrationPolicy` | The value of `status.stageGeneration`. It accepts callers without a hybrid group for that stage. |
| `epitaxy.isochore.github.io/trust-synced` | annotation | caller pod | `sha256:<hex>`, the digest of the trust anchor bundle. It states that the pod trusts that bundle. |
| `epitaxy.isochore.github.io/emergency-bypass` | annotation | pods and policed objects | `true`. The pod webhook and the sunset webhook skip the object. The operator counts each use that it receives. |
| `epitaxy.isochore.github.io/openssl-conf-include` | annotation | pod | The absolute path of the OpenSSL configuration that the generated file includes. |
| `epitaxy.isochore.github.io/ratchet-strict` | label or annotation | pod | `true`. The probe uses the strict floor for the pod. It has no effect on static pods and in protected namespaces. |

## Keys that Epitaxy sets

Do not change these keys.

| Key | Kind | Set by | On | Values |
|---|---|---|---|---|
| `epitaxy.isochore.github.io/rollout` | finalizer | operator | `CryptoMigrationPolicy` | None. The operator removes the data plane changes before the deletion completes. |
| `epitaxy.isochore.github.io/injected` | annotation | pod webhook | pod | The rollout generation at which the webhook changed the pod. |
| `epitaxy.isochore.github.io/openssl-conf` | annotation | pod webhook | pod | The generated OpenSSL configuration. A downward API volume projects it. |
| `epitaxy.isochore.github.io/cohort` | label | operator | pod template, Service selector | `canary` or `baseline`. |
| `epitaxy.isochore.github.io/canary-of` | label | operator | canary Deployment pods | The name of the target Deployment. |
| `epitaxy.isochore.github.io/replica-move` | annotation | operator | canary Deployment | `<from>/<total>`: the replicas of the target before the last move, and the sum of both Deployments. |
| `epitaxy.isochore.github.io/restartedAt` | annotation | operator | pod template | A key that changes when the operator restarts the pods. |
| `epitaxy.isochore.github.io/policy` | annotation | operator | `CertificateRequest` | `<namespace>/<name>` of the policy. |
| `epitaxy.isochore.github.io/slot` | annotation | operator | `CertificateRequest` | The credential slot. |
| `epitaxy.isochore.github.io/slot` | label | operator | `ClusterTrustBundle` | The credential slot. |
| `epitaxy.isochore.github.io/pod-uid` | annotation | operator | `CertificateRequest` | The UID of the pod that the certificate is for. |
| `epitaxy.isochore.github.io/policy-namespace` | label | operator | `ClusterTrustBundle` | The namespace of the policy. Callers select the bundles by it. |
| `epitaxy.isochore.github.io/current-root` | annotation | operator | `ClusterTrustBundle` | The current root certificate. |
| `epitaxy.isochore.github.io/previous-roots` | annotation | operator | `ClusterTrustBundle` | Roots that stay in the bundle after a root change. |
| `epitaxy.isochore.github.io/previous-roots-until` | annotation | operator | `ClusterTrustBundle` | The time (RFC 3339) when the operator removes the previous roots. |

## Signer name

`epitaxy.isochore.github.io/workload` is the default signer name for `PodCertificateRequest` objects.
It is not a label or an annotation.
