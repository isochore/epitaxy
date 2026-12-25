# Sunset rules

This guide shows how to stop new uses of an old algorithm after a date, without an effect on what already runs.
At the end, the API server rejects a new RSA certificate in one namespace, and an existing one continues to work.

## How a rule works

A `CryptoSunsetRule` names algorithms, a date and an action. The operator evaluates it for objects that name an algorithm in `spec`.

| Object | Field |
| :--- | :--- |
| cert-manager `Certificate` | `spec.privateKey`; without it, the cert-manager default RSA 2048 |
| Envoy Gateway `ClientTrafficPolicy`, `Backend`, `EnvoyProxy` | `ecdhCurves` |
| `CryptoMigrationPolicy` | `preferredTlsGroups`, `targetSignatureAlgorithm` |
| `Deployment`, `StatefulSet`, `DaemonSet` | The groups of the classical callers of the workload, and the Kyber draft groups when they were seen. Warning only, because a rejection would also block the repair |

Four rules prevent damage:

- A rule has no effect until a person sets `confirmed: true`.
- Only a **new** use is rejected. An update of an object that already uses the algorithm passes with a warning.
- Objects in [protected namespaces](../concepts/security-model.md#protected-namespaces) always pass.
- When the operator cannot decide, the object passes. When no operator answers, the Helm value `webhooks.sunset.failurePolicy` decides. Its default `Ignore` lets the object pass.

## 1. Find out what a rule would match

Create the rule with the action `Warn`. A warning blocks nothing.

```yaml
# rule.yaml
apiVersion: epitaxy.isochore.github.io/v1alpha1
kind: CryptoSunsetRule
metadata: {name: no-new-rsa}
spec:
  match:
  - algorithmClasses: [RSA]
  notAfter: "2026-01-01T00:00:00Z"
  action: Warn
  namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: shop}}
  source: Company crypto policy, section 3
  confirmed: true
```

```sh
kubectl apply -f rule.yaml
kubectl get cryptosunsetrules
```

```text
NAME         NOTAFTER               ACTION   CONFIRMED
no-new-rsa   2026-01-01T00:00:00Z   Warn     true
```

Then look at the metric `epitaxy_cbom_sunset_violations{rule="no-new-rsa"}`. It counts the workloads whose CBOM contains a match, after the date of the rule.
An RSA rule also matches workloads that use service account tokens with RS256, not only certificates.

For a rule about TLS groups, `status.matchedWorkloads` gives the number of workloads before the date. This field compares only the groups of classical callers and the Kyber draft groups. It stays empty for a rule about certificates.

The field `source` is required. A person who is blocked in three years must learn from the message who decided this.

## 2. See the warning

```sh
kubectl -n shop create -f - <<'EOF'
apiVersion: cert-manager.io/v1
kind: Certificate
metadata: {name: legacy}
spec:
  secretName: legacy
  dnsNames: [legacy.example.com]
  privateKey: {algorithm: RSA, size: 2048}
  issuerRef: {name: classical-ca, kind: ClusterIssuer}
EOF
```

```text
Warning: CryptoSunsetRule no-new-rsa (Company crypto policy, section 3): privateKey RSA-2048 is sunset
certificate.cert-manager.io/legacy created
```

The rule is effective some seconds after you create it.

## 3. Reject new uses

```sh
kubectl patch cryptosunsetrule no-new-rsa --type=merge -p '{"spec":{"action":"Deny"}}'
```

Create a second certificate with another name:

```text
Error from server (Forbidden): error when creating "STDIN": admission webhook "sunset.epitaxy.isochore.github.io" denied the request:
CryptoSunsetRule no-new-rsa (Company crypto policy, section 3): privateKey RSA-2048 is sunset
```

A change of the first certificate still works:

```sh
kubectl -n shop label certificate legacy team=pay
```

```text
Warning: CryptoSunsetRule no-new-rsa (Company crypto policy, section 3): privateKey RSA-2048 is sunset
certificate.cert-manager.io/legacy labeled
```

## Templates for NIST dates

[`config/samples/sunset`](../../config/samples/sunset) has three templates. All have `confirmed: false`, because the date is your decision.

| File | Matches | Date | Action |
| :--- | :--- | :--- | :--- |
| `nist-ir-8547-deprecated.yaml` | RSA, ECDSA, EdDSA, ECDH, FFDH | 2031-01-01 | `Warn` |
| `nist-ir-8547-disallowed.yaml` | The same | 2036-01-01 | `Deny` |
| `obsolete-draft-kem.yaml` | The Kyber draft groups | None, active after the confirmation | `Warn` |

Other frameworks have other dates. Write your own rule and cite the source.

## More exact matches

- `maxKeySizeBits: 2048` with `algorithmClasses: [RSA]` matches RSA keys of 2048 bits or fewer. It matches only algorithms that have a key size.
- `groupCodepoints: [25497]` matches one TLS group by its number, here `0x6399`.
- Several entries in `match` are alternatives.

## Pass a rejection in an emergency

A member of the group `epitaxy:break-glass` adds the annotation `epitaxy.isochore.github.io/emergency-bypass: "true"` to the object. The API server rejects the annotation from other people.
The steps are in the [runbook](../operations/runbooks.md#a-webhook-blocks-changes).

## Monitor violations

`epitaxy_cbom_sunset_violations{rule="no-new-rsa"}` is the number of workloads whose observed posture matches after the date.
Alert on this number and not on rejections. A rejection stops a new use, and the number shows the old ones.

## Remove a rule

```sh
kubectl delete cryptosunsetrule no-new-rsa
```
