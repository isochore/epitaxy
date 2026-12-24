# Labels, annotations, and finalizers

## Keys that you set

| Key | Kind | On | Values |
|---|---|---|---|
| `valence.yukiku.me/acknowledge-trip` | annotation | `CryptoMigrationPolicy` | The value of `status.breaker.trippedGeneration`. It releases a breaker in state `HoldForReview`. |
| `valence.yukiku.me/accept-classical-callers` | annotation | `CryptoMigrationPolicy` | The value of `status.stageGeneration`. It accepts callers without a hybrid group for that stage. |
| `valence.yukiku.me/trust-synced` | annotation | caller pod | `sha256:<hex>`, the digest of the trust anchor bundle. It states that the pod trusts that bundle. |
| `valence.yukiku.me/emergency-bypass` | annotation | pods and policed objects | `true`. The pod webhook and the sunset webhook skip the object. The operator counts each use. |
| `valence.yukiku.me/openssl-conf-include` | annotation | pod | The absolute path of the OpenSSL configuration that the generated file includes. |
| `valence.yukiku.me/ratchet-strict` | label or annotation | pod | `true`. The probe uses the strict floor for the pod. |

## Keys that Valence sets

Do not change these keys.

| Key | Kind | Set by | On | Values |
|---|---|---|---|---|
| `valence.yukiku.me/rollout` | finalizer | operator | `CryptoMigrationPolicy` | None. The operator removes the data plane changes before the deletion completes. |
| `valence.yukiku.me/injected` | annotation | pod webhook | pod | The rollout generation at which the webhook changed the pod. |
| `valence.yukiku.me/openssl-conf` | annotation | pod webhook | pod | The generated OpenSSL configuration. A downward API volume projects it. |
| `valence.yukiku.me/cohort` | label | operator | pod template, Service selector | `canary` or `baseline`. |
| `valence.yukiku.me/canary-of` | label | operator | canary Deployment pods | The name of the target Deployment. |
| `valence.yukiku.me/replica-move` | annotation | operator | canary Deployment | `<from>/<total>`: the replicas of the target before the last move, and the sum of both Deployments. |
| `valence.yukiku.me/restartedAt` | annotation | operator | pod template | A key that changes when the operator restarts the pods. |
| `valence.yukiku.me/policy` | label | operator | session ticket key Secret | `<namespace>.<name>` of the policy. |
| `valence.yukiku.me/policy` | annotation | operator | `CertificateRequest` | `<namespace>/<name>` of the policy. |
| `valence.yukiku.me/slot` | annotation | operator | `CertificateRequest` | The credential slot. |
| `valence.yukiku.me/slot` | label | operator | `ClusterTrustBundle` | The credential slot. |
| `valence.yukiku.me/pod-uid` | annotation | operator | `CertificateRequest` | The UID of the pod that the certificate is for. |
| `valence.yukiku.me/policy-namespace` | label | operator | `ClusterTrustBundle` | The namespace of the policy. Callers select the bundles by it. |
| `valence.yukiku.me/current-root` | annotation | operator | `ClusterTrustBundle` | The current root certificate. |
| `valence.yukiku.me/previous-roots` | annotation | operator | `ClusterTrustBundle` | Roots that stay in the bundle after a root change. |
| `valence.yukiku.me/previous-roots-until` | annotation | operator | `ClusterTrustBundle` | The time (RFC 3339) when the operator removes the previous roots. |

## Signer name

`valence.yukiku.me/workload` is the default signer name for `PodCertificateRequest` objects.
It is not a label or an annotation.
