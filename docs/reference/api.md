# API Reference

## Packages
- [agility.epitaxy.isochore.github.io/v1alpha1](#agilityepitaxyisochoregithubiov1alpha1)
- [epitaxy.isochore.github.io/v1alpha1](#epitaxyisochoregithubiov1alpha1)


## agility.epitaxy.isochore.github.io/v1alpha1

Package v1alpha1 holds the agility.epitaxy.isochore.github.io/v1alpha1 API types that
epitaxy-apiserver serves.

### Resource Types
- [LiveCBOM](#livecbom)



#### LiveCBOM



LiveCBOM serves the signed CycloneDX bill of materials of one workload. epitaxy-apiserver serves it.
The name is the name of the WorkloadCryptoSummary.





| Field | Description | Default | Validation |
| --- | --- | --- | --- |
| `apiVersion` _string_ | `agility.epitaxy.isochore.github.io/v1alpha1` | | |
| `kind` _string_ | `LiveCBOM` | | |
| `metadata` _[ObjectMeta](https://kubernetes.io/docs/reference/generated/kubernetes-api/v1.37/#objectmeta-v1-meta)_ | Refer to Kubernetes API documentation for fields of `metadata`. |  |  |
| `spec` _[LiveCBOMSpec](#livecbomspec)_ | Always empty. |  |  |
| `bom` _[RawExtension](https://kubernetes.io/docs/reference/generated/kubernetes-api/v1.37/#rawextension-runtime-pkg)_ | CycloneDX 1.7 JSON from the OCI registry. Absent unless condition Verified is True. |  |  |
| `status` _[LiveCBOMStatus](#livecbomstatus)_ | Source of the document and the verification result. |  |  |


#### LiveCBOMSpec



LiveCBOMSpec is empty.



_Appears in:_
- [LiveCBOM](#livecbom)



#### LiveCBOMStatus



LiveCBOMStatus describes the document.



_Appears in:_
- [LiveCBOM](#livecbom)

| Field | Description | Default | Validation |
| --- | --- | --- | --- |
| `digest` _string_ | Posture digest, sha256:<64 hex digits>. |  |  |
| `ociUri` _string_ | OCI reference of the document. |  |  |
| `generatedAt` _[Time](https://kubernetes.io/docs/reference/generated/kubernetes-api/v1.37/#time-v1-meta)_ | metadata.timestamp of a verified document. |  |  |
| `conditions` _[Condition](https://kubernetes.io/docs/reference/generated/kubernetes-api/v1.37/#condition-v1-meta) array_ | Condition Verified: True when bom is served, False with the verification failure, Unknown when<br />the registry is unavailable. |  |  |



## epitaxy.isochore.github.io/v1alpha1

Package v1alpha1 holds the epitaxy.isochore.github.io/v1alpha1 API types.

### Resource Types
- [CryptoMigrationPolicy](#cryptomigrationpolicy)
- [CryptoSunsetRule](#cryptosunsetrule)
- [WorkloadCryptoSummary](#workloadcryptosummary)



#### BreakerStatus



BreakerStatus is the state of the circuit breaker of one policy.



_Appears in:_
- [CryptoMigrationPolicyStatus](#cryptomigrationpolicystatus)

| Field | Description | Default | Validation |
| --- | --- | --- | --- |
| `state` _string_ | Closed, Tripped (the rollback is not programmed yet) or HoldForReview (waits for an acknowledgement). |  | Enum: [Closed Tripped HoldForReview] <br /> |
| `trippedGeneration` _integer_ | Rollout generation that tripped. Acknowledge this value with the annotation epitaxy.isochore.github.io/acknowledge-trip. |  |  |
| `reason` _string_ | Bound that tripped: ClusterBound, EwmaBound, AbsoluteCeiling or LocalFuse. |  | Enum: [ClusterBound EwmaBound AbsoluteCeiling LocalFuse] <br /> |
| `trippedAt` _[Time](https://kubernetes.io/docs/reference/generated/kubernetes-api/v1.37/#time-v1-meta)_ | Time of the trip. |  |  |
| `acknowledgedGeneration` _integer_ | Rollback generation that the last acknowledgement reviewed. It covers every trip up to it: another<br />node can trip at the rollback generation, before its canary connections end. |  |  |


#### CallerEvidence



CallerEvidence names the callers that offered no hybrid and no pure ML-KEM group. The rollout enters
an enforced stage of mode ProxyReject or SocketReset after a full period without such a caller.



_Appears in:_
- [WorkloadCryptoSummaryStatus](#workloadcryptosummarystatus)

| Field | Description | Default | Validation |
| --- | --- | --- | --- |
| `since` _[Time](https://kubernetes.io/docs/reference/generated/kubernetes-api/v1.37/#time-v1-meta)_ | The engine knows every such caller since this time. It starts again at each gap: no engine ran<br />for more than two minutes, more than two minutes of telemetry from a node of the workload are<br />missing in one period, or the probe of such a node lost events. |  |  |
| `until` _[Time](https://kubernetes.io/docs/reference/generated/kubernetes-api/v1.37/#time-v1-meta)_ | The list is complete until this time. The engine updates it about every ten minutes, and only<br />for the workload of a policy. |  | Optional: \{\} <br /> |
| `periodSeconds` _integer_ | How long a caller counts after its last handshake. |  | Minimum: 1 <br /> |
| `callers` _[ClassicalPeer](#classicalpeer) array_ | The callers, at most 10, the most used first. |  | MaxItems: 10 <br /> |
| `omittedLastSeen` _[Time](https://kubernetes.io/docs/reference/generated/kubernetes-api/v1.37/#time-v1-meta)_ | Last handshake of a caller that is not in the full list. Unset when the list is complete. |  | Optional: \{\} <br /> |
| `lastGap` _[Time](https://kubernetes.io/docs/reference/generated/kubernetes-api/v1.37/#time-v1-meta)_ | Time of the last gap. Unset when there was none. |  | Optional: \{\} <br /> |
| `unobservedNodes` _string array_ | Nodes of the workload that send no telemetry now. |  | MaxItems: 64 <br /> |


#### CanaryRolloutSpec



CanaryRolloutSpec sets how the canary grows and when the circuit breaker trips.



_Appears in:_
- [CryptoMigrationPolicySpec](#cryptomigrationpolicyspec)

| Field | Description | Default | Validation |
| --- | --- | --- | --- |
| `executionMode` _string_ | Where the canary split happens: DownstreamListenerWeighted (default, Envoy Gateway listener),<br />UpstreamBackendWeighted (route backends) or ReplicaCanary (replicas of a Deployment). | DownstreamListenerWeighted | Enum: [DownstreamListenerWeighted UpstreamBackendWeighted ReplicaCanary] <br />Optional: \{\} <br /> |
| `requirePreFlightChecks` _boolean_ | Holds PreFlight until every check passes. With false, only the checks that the policy cannot work<br />without stop it. The default is true. | true | Optional: \{\} <br /> |
| `canaryStepsPercent` _integer array_ | Canary shares in percent, strictly ascending, 1 to 99. The default is 5, 25, 50, 98. | [5 25 50 98] | MaxItems: 10 <br />MinItems: 1 <br />items:Maximum: 99 <br />items:Minimum: 1 <br />Optional: \{\} <br /> |
| `stepSoakDuration` _[Duration](https://kubernetes.io/docs/reference/generated/kubernetes-api/v1.37/#duration-v1-meta)_ | Minimum time of each step and of Observe before the policy advances. The default is 30m. | 30m | Optional: \{\} <br /> |
| `minCanarySampleHandshakes` _integer_ | Canary handshakes in the breaker window that a step needs before it can pass. With fewer handshakes,<br />the breaker trips only on clear evidence of failure. The default is 500. | 500 | Minimum: 1 <br />Optional: \{\} <br /> |
| `minBaselineSampleHandshakes` _integer_ | Baseline handshakes that Observe needs, and that the breaker needs to compare with the baseline.<br />The default is 500. | 500 | Minimum: 1 <br />Optional: \{\} <br /> |
| `maxExcessAlertBps` _integer_ | Maximum canary failure rate above the baseline, in basis points, before the breaker trips.<br />The default is 30. | 30 | Maximum: 5000 <br />Minimum: 1 <br />Optional: \{\} <br /> |
| `maxAbsoluteFailureBps` _integer_ | Maximum canary failure rate in basis points when there is no baseline. It also bounds the share of<br />hybrid offers that may get a classical group. The default is 500. | 500 | Maximum: 10000 <br />Minimum: 1 <br />Optional: \{\} <br /> |
| `breakerWindow` _[Duration](https://kubernetes.io/docs/reference/generated/kubernetes-api/v1.37/#duration-v1-meta)_ | Length of the sliding window of the breaker. The default is 5m. | 5m | Optional: \{\} <br /> |
| `baselineEwmaMaxAge` _[Duration](https://kubernetes.io/docs/reference/generated/kubernetes-api/v1.37/#duration-v1-meta)_ | Maximum age of the baseline average that the breaker uses when the window has too few baseline<br />handshakes. The default is 30m. | 30m | Optional: \{\} <br /> |
| `callerPrefixHandshakeCap` _integer_ | Maximum handshakes of one caller address prefix (/24 or /48) that count in one second, so that one caller<br />cannot decide the verdict. The default is 50. | 50 | Minimum: 1 <br />Optional: \{\} <br /> |
| `callerPrefixAlertCap` _integer_ | Maximum failures of one caller address prefix that count in one second. The default is 5. | 5 | Minimum: 1 <br />Optional: \{\} <br /> |
| `localEmergencyFuseDistinctPrefixes` _integer_ | Distinct caller prefixes with failures on one node that trip the local fuse. The default is 8.<br />A trip in the ML-DSA stages restores the classical certificate on the node; in the hybrid stages it is<br />only a report to the operator. | 8 | Minimum: 3 <br />Optional: \{\} <br /> |
| `localEmergencyFuseWindow` _[Duration](https://kubernetes.io/docs/reference/generated/kubernetes-api/v1.37/#duration-v1-meta)_ | Window in which the local fuse counts failures. The default is 10s. | 10s | Optional: \{\} <br /> |
| `localEmergencyFuseMinFailureRatioBps` _integer_ | Minimum failure ratio on a node, in basis points, that the local fuse needs to trip. The default is 2000. | 2000 | Maximum: 10000 <br />Minimum: 1 <br />Optional: \{\} <br /> |


#### ClassicalPeer



ClassicalPeer is a peer of classical handshakes.



_Appears in:_
- [CallerEvidence](#callerevidence)
- [WorkloadCryptoSummaryStatus](#workloadcryptosummarystatus)

| Field | Description | Default | Validation |
| --- | --- | --- | --- |
| `identity` _string_ | SPIFFE ID, or the address prefix of a peer without one. |  |  |
| `namedGroup` _integer_ | Negotiated TLS group. 0 for SSH. |  |  |
| `tlsVersion` _integer_ | TLS version as a wire value. 0 for SSH. |  |  |
| `handshakes` _integer_ | Handshakes with this peer since the engine knows it. |  |  |
| `lastSeen` _[Time](https://kubernetes.io/docs/reference/generated/kubernetes-api/v1.37/#time-v1-meta)_ | Time of the last handshake. |  |  |


#### CohortHashStatus



CohortHashStatus is the deterministic split of callers into canary and baseline.



_Appears in:_
- [CryptoMigrationPolicyStatus](#cryptomigrationpolicystatus)

| Field | Description | Default | Validation |
| --- | --- | --- | --- |
| `seed` _string_ | Hash seed, 16 hex digits. Fixed for the life of the policy. |  | Pattern: `^[0-9a-f]\{16\}$` <br /> |
| `weightBps` _integer_ | Canary share in basis points. |  | Maximum: 10000 <br />Minimum: 0 <br /> |


#### CredentialBindingsSpec



CredentialBindingsSpec selects the delivery of certificates and keys to the workload.



_Appears in:_
- [CryptoMigrationPolicySpec](#cryptomigrationpolicyspec)

| Field | Description | Default | Validation |
| --- | --- | --- | --- |
| `deliveryMode` _string_ | EnvoySds (default) serves Envoy Gateway proxies over SDS. EpitaxyCsiEphemeral mounts a csi.epitaxy.isochore.github.io<br />volume. ControlPlanePodCertificateRequest uses Kubernetes pod certificates and needs ReplicaCanary.<br />ExistingCertificate changes only the key exchange: the workload keeps its certificate, and you renew it.<br />It needs certificateStrategy ClassicalCertWithHybridKEM and no issuer. | EnvoySds | Enum: [EnvoySds EpitaxyCsiEphemeral ControlPlanePodCertificateRequest ExistingCertificate] <br />Optional: \{\} <br /> |
| `pqcIssuerRef` _[ExternalIssuerReference](#externalissuerreference)_ | Issuer of the post-quantum certificate. Required unless certificateStrategy is ClassicalCertWithHybridKEM. |  | Optional: \{\} <br /> |
| `classicalFallbackIssuerRef` _[ExternalIssuerReference](#externalissuerreference)_ | Issuer of the classical certificate (ECDSA P-256). |  | Optional: \{\} <br /> |
| `podCertificateSignerName` _string_ | Signer of pod certificates. The Epitaxy signer only issues for the default, epitaxy.isochore.github.io/workload. | epitaxy.isochore.github.io/workload | Optional: \{\} <br /> |
| `trustBundleSelector` _[LabelSelector](https://kubernetes.io/docs/reference/generated/kubernetes-api/v1.37/#labelselector-v1-meta)_ | Labels of the bundles of other publishers, for example SPIRE. TrustSync accepts a caller of such a bundle when<br />it contains the post-quantum CA. The operator also copies matchLabels to the ClusterTrustBundle of the policy.<br />Callers must select that bundle by the label epitaxy.isochore.github.io/policy-namespace, which only the operator sets. |  | Optional: \{\} <br /> |
| `rotateSessionTicketsOnEnforce` _boolean_ | Manages the session ticket keys from the start of enforcement, for EnvoySds only. All proxies share one<br />key ring, and a new key comes every 24 hours. The default is true. | true | Optional: \{\} <br /> |
| `stekDrainDuration` _[Duration](https://kubernetes.io/docs/reference/generated/kubernetes-api/v1.37/#duration-v1-meta)_ | Time over which the proxies drop the old session ticket keys. The default is 20m. | 20m | Optional: \{\} <br /> |


#### CryptoMigrationPolicy



CryptoMigrationPolicy moves one workload to post-quantum TLS in stages, with a circuit breaker that rolls back.
Short name: cmp.





| Field | Description | Default | Validation |
| --- | --- | --- | --- |
| `apiVersion` _string_ | `epitaxy.isochore.github.io/v1alpha1` | | |
| `kind` _string_ | `CryptoMigrationPolicy` | | |
| `metadata` _[ObjectMeta](https://kubernetes.io/docs/reference/generated/kubernetes-api/v1.37/#objectmeta-v1-meta)_ | Refer to Kubernetes API documentation for fields of `metadata`. |  |  |
| `spec` _[CryptoMigrationPolicySpec](#cryptomigrationpolicyspec)_ | The workload, the target cryptography and the rollout settings. |  |  |
| `status` _[CryptoMigrationPolicyStatus](#cryptomigrationpolicystatus)_ | The progress of the rollout. The operator writes it. |  | Optional: \{\} <br /> |


#### CryptoMigrationPolicySpec







_Appears in:_
- [CryptoMigrationPolicy](#cryptomigrationpolicy)

| Field | Description | Default | Validation |
| --- | --- | --- | --- |
| `workloadSelector` _[LabelSelector](https://kubernetes.io/docs/reference/generated/kubernetes-api/v1.37/#labelselector-v1-meta)_ | Selects the Deployment for ReplicaCanary and UpstreamBackendWeighted. It must match exactly one<br />Deployment in the namespace of the policy. |  | Optional: \{\} <br /> |
| `targetRefs` _LocalPolicyTargetReferenceWithSectionName array_ | The listeners (sectionName) for DownstreamListenerWeighted, all of one Gateway in the namespace of<br />the policy. A Gateway has at most one policy. |  | MaxItems: 64 <br />Optional: \{\} <br /> |
| `targetProfile` _[TargetCryptoProfileSpec](#targetcryptoprofilespec)_ | The cryptography that the workload must reach.<br />Required, because the default certificateStrategy needs targetSignatureAlgorithm. |  |  |
| `credentialBindings` _[CredentialBindingsSpec](#credentialbindingsspec)_ | How the workload gets certificates and session ticket keys, and which issuers sign them. | \{  \} | Optional: \{\} <br /> |
| `rolloutStrategy` _[CanaryRolloutSpec](#canaryrolloutspec)_ | The execution mode, the canary steps and the circuit breaker settings. | \{  \} | Optional: \{\} <br /> |
| `downgradeProtection` _[DowngradeProtectionSpec](#downgradeprotectionspec)_ | What happens to callers that do not use post-quantum key exchange after enforcement. | \{  \} | Optional: \{\} <br /> |


#### CryptoMigrationPolicyStatus



CryptoMigrationPolicyStatus is the state of the rollout. All rollout state is here, so a new operator
leader continues from it.



_Appears in:_
- [CryptoMigrationPolicy](#cryptomigrationpolicy)

| Field | Description | Default | Validation |
| --- | --- | --- | --- |
| `observedGeneration` _integer_ | metadata.generation that the operator processed last. |  |  |
| `rolloutGeneration` _integer_ | Number of the configuration that the data plane must run. It grows with every change. 0 is never used. |  |  |
| `stageGeneration` _integer_ | First rollout generation of the current stage. A FuseTripped report of an older generation is stale. |  |  |
| `currentStage` _string_ | Stage of the rollout. |  | Enum: [Observe PreFlight HybridCanary HybridEnforced TrustSync PurePQCCanary PurePQCEnforced RolledBack] <br /> |
| `stepIndex` _integer_ | 1-based canary step. 0 outside the canary stages. |  |  |
| `stageEnteredAt` _[Time](https://kubernetes.io/docs/reference/generated/kubernetes-api/v1.37/#time-v1-meta)_ | Time at which the policy entered the current stage. |  |  |
| `cohortHash` _[CohortHashStatus](#cohorthashstatus)_ | Seed and weight of the split between canary and baseline callers. |  |  |
| `targetPodSelector` _[LabelSelector](https://kubernetes.io/docs/reference/generated/kubernetes-api/v1.37/#labelselector-v1-meta)_ | Selector of the pods of the policy. For DownstreamListenerWeighted it selects the Envoy pods. |  |  |
| `breaker` _[BreakerStatus](#breakerstatus)_ | State of the circuit breaker. |  |  |
| `observedPqcHandshakeRatio` _string_ | Share of server handshakes with a hybrid or pure ML-KEM group, from 0.000 to 1.000. |  |  |
| `minObservedPathMssBytes` _integer_ | Smallest maximum segment size that the workload saw from its callers. |  |  |
| `activeStekEpoch` _integer_ | Number of the active session ticket key. |  |  |
| `workloadSummaryRef` _string_ | namespace/name of the WorkloadCryptoSummary of the workload. |  |  |
| `latestCbomDigest` _string_ | Digest of the last published CBOM of the workload. |  |  |
| `latestCbomOciUri` _string_ | OCI reference of the last published CBOM of the workload. |  |  |
| `unsyncedTrustCallers` _string array_ | In-cluster callers that do not yet trust the post-quantum CA. TrustSync waits for them. At most 100. |  |  |
| `blockingLegacyPeers` _string array_ | Callers that do not use post-quantum key exchange. |  |  |
| `conditions` _[Condition](https://kubernetes.io/docs/reference/generated/kubernetes-api/v1.37/#condition-v1-meta) array_ | Checks and states of the rollout. |  |  |


#### CryptoSunsetRule



CryptoSunsetRule warns or denies algorithms from a date. Cluster scoped. Short name: sunset.





| Field | Description | Default | Validation |
| --- | --- | --- | --- |
| `apiVersion` _string_ | `epitaxy.isochore.github.io/v1alpha1` | | |
| `kind` _string_ | `CryptoSunsetRule` | | |
| `metadata` _[ObjectMeta](https://kubernetes.io/docs/reference/generated/kubernetes-api/v1.37/#objectmeta-v1-meta)_ | Refer to Kubernetes API documentation for fields of `metadata`. |  |  |
| `spec` _[CryptoSunsetRuleSpec](#cryptosunsetrulespec)_ | The algorithms, the date and the action. |  |  |
| `status` _[CryptoSunsetRuleStatus](#cryptosunsetrulestatus)_ | Confirmation and matches. The operator writes it. |  | Optional: \{\} <br /> |


#### CryptoSunsetRuleSpec







_Appears in:_
- [CryptoSunsetRule](#cryptosunsetrule)

| Field | Description | Default | Validation |
| --- | --- | --- | --- |
| `match` _[SunsetMatch](#sunsetmatch) array_ | Algorithms that the rule covers. A request matches when any entry matches. |  | MinItems: 1 <br /> |
| `notAfter` _[Time](https://kubernetes.io/docs/reference/generated/kubernetes-api/v1.37/#time-v1-meta)_ | The rule applies at and after this time. When it is unset, the rule applies as soon as it is confirmed. |  | Optional: \{\} <br /> |
| `action` _string_ | Warn returns an admission warning. Deny rejects the request. |  | Enum: [Warn Deny] <br /> |
| `namespaceSelector` _[LabelSelector](https://kubernetes.io/docs/reference/generated/kubernetes-api/v1.37/#labelselector-v1-meta)_ | Limits the rule to matching namespaces. Unset matches all namespaces. |  | Optional: \{\} <br /> |
| `source` _string_ | Framework and section that set the date. |  | MinLength: 1 <br /> |
| `confirmed` _boolean_ | The controller ignores the rule until a person confirms the date. The default is false. | false | Optional: \{\} <br /> |


#### CryptoSunsetRuleStatus



CryptoSunsetRuleStatus is the result of a rule.



_Appears in:_
- [CryptoSunsetRule](#cryptosunsetrule)

| Field | Description | Default | Validation |
| --- | --- | --- | --- |
| `matchedWorkloads` _integer_ | WorkloadCryptoSummaries outside the protected namespaces whose observed key exchange groups match a<br />confirmed rule, also before notAfter. 0 for an unconfirmed rule. A summary names no certificate or token<br />algorithms, so a rule for signature algorithms alone counts no workload; admission applies such a rule. |  |  |
| `conditions` _[Condition](https://kubernetes.io/docs/reference/generated/kubernetes-api/v1.37/#condition-v1-meta) array_ | Condition Confirmed. |  |  |


#### DowngradeExemption



DowngradeExemption names callers by source address or TLS server name.



_Appears in:_
- [DowngradeProtectionSpec](#downgradeprotectionspec)

| Field | Description | Default | Validation |
| --- | --- | --- | --- |
| `sourceCIDRs` _string array_ | Caller source address ranges in CIDR notation. | \{  \} | Optional: \{\} <br /> |
| `serverNames` _string array_ | TLS server names (SNI) that the caller asks for. | \{  \} | Optional: \{\} <br /> |


#### DowngradeProtectionSpec



DowngradeProtectionSpec sets what happens to classical callers after enforcement.



_Appears in:_
- [CryptoMigrationPolicySpec](#cryptomigrationpolicyspec)

| Field | Description | Default | Validation |
| --- | --- | --- | --- |
| `mode` _string_ | AuditAndAlert (default) keeps serving classical callers and records them. ProxyReject makes Envoy<br />refuse them. SocketReset makes the kernel reset their connections. | AuditAndAlert | Enum: [AuditAndAlert ProxyReject SocketReset] <br />Optional: \{\} <br /> |
| `classicalSunsetDeadline` _[Time](https://kubernetes.io/docs/reference/generated/kubernetes-api/v1.37/#time-v1-meta)_ | After this time the data plane offers no classical group, and exemptions end. |  | Optional: \{\} <br /> |
| `exemptions` _[DowngradeExemption](#downgradeexemption) array_ | Callers that keep classical groups under ProxyReject until the sunset deadline. |  | MaxItems: 32 <br />Optional: \{\} <br /> |


#### ExternalIssuerReference



ExternalIssuerReference names a cert-manager issuer. Any issuer that implements the CertificateRequest
contract works.



_Appears in:_
- [CredentialBindingsSpec](#credentialbindingsspec)

| Field | Description | Default | Validation |
| --- | --- | --- | --- |
| `name` _string_ | Name of the issuer. |  |  |
| `kind` _string_ | Kind of the issuer, for example Issuer or ClusterIssuer. Empty means the cert-manager default, Issuer. |  | Optional: \{\} <br /> |
| `group` _string_ | API group of the issuer. Empty means cert-manager.io. |  | Optional: \{\} <br /> |


#### GroupClassCounts



GroupClassCounts counts handshakes by class of the negotiated group.



_Appears in:_
- [WorkloadCryptoSummaryStatus](#workloadcryptosummarystatus)

| Field | Description | Default | Validation |
| --- | --- | --- | --- |
| `classical` _integer_ | Classical groups. |  | Minimum: 0 <br /> |
| `obsoleteDraft` _integer_ | Obsolete draft post-quantum groups. |  | Minimum: 0 <br /> |
| `hybridMLKEM` _integer_ | Hybrid ML-KEM groups. |  | Minimum: 0 <br /> |
| `pureMLKEM` _integer_ | Pure ML-KEM groups. |  | Minimum: 0 <br /> |


#### KernelGuardStatus



KernelGuardStatus lists the self-test results of the nodes.



_Appears in:_
- [WorkloadCryptoSummaryStatus](#workloadcryptosummarystatus)

| Field | Description | Default | Validation |
| --- | --- | --- | --- |
| `passedNodes` _integer_ | Nodes whose latest report passes the self-test. |  | Minimum: 0 <br /> |
| `failedNodes` _string array_ | Nodes that fail the self-test. |  | MaxItems: 64 <br /> |
| `unreportedNodes` _string array_ | Nodes without a report. |  | MaxItems: 64 <br /> |


#### LegacyCaller



LegacyCaller is a caller without post-quantum key exchange.



_Appears in:_
- [WorkloadCryptoSummaryStatus](#workloadcryptosummarystatus)

| Field | Description | Default | Validation |
| --- | --- | --- | --- |
| `identity` _string_ | SPIFFE ID, or the address prefix of a caller without one. |  |  |
| `namedGroup` _integer_ | Negotiated TLS group. |  |  |
| `tlsVersion` _integer_ | TLS version as a wire value. |  |  |
| `handshakes` _integer_ | Handshakes of this caller. |  |  |
| `withoutHybridOffer` _integer_ | Part of the handshakes in which the caller offered no hybrid and no pure ML-KEM group. |  |  |


#### PostureLastSeen



PostureLastSeen has the time of the last handshake of each posture in a compact form for the engine.



_Appears in:_
- [WorkloadCryptoSummaryStatus](#workloadcryptosummarystatus)

| Field | Description | Default | Validation |
| --- | --- | --- | --- |
| `postures` _string_ | Identifies the sorted list of postures. |  |  |
| `since` _[Time](https://kubernetes.io/docs/reference/generated/kubernetes-api/v1.37/#time-v1-meta)_ | Start of step A. |  |  |
| `stepSeconds` _integer_ | Length of a step. |  |  |
| `steps` _string_ | One character for each posture: the step of its last handshake, from A. |  | MaxLength: 2048 <br /> |


#### RatchetMark



RatchetMark is the highest level that one authenticated edge has reached.



_Appears in:_
- [WorkloadCryptoSummaryStatus](#workloadcryptosummarystatus)

| Field | Description | Default | Validation |
| --- | --- | --- | --- |
| `peer` _string_ | SPIFFE ID of the peer. |  | MaxLength: 512 <br /> |
| `role` _string_ | Role of the workload on the edge. |  | Enum: [server client] <br /> |
| `kemQuantumLevel` _integer_ | Highest key exchange level. |  |  |
| `signatureQuantumLevel` _integer_ | Highest certificate signature level. Unset when the engine has no certificate of the callee. |  |  |
| `tlsVersion` _integer_ | Highest TLS version as a wire value, for example 772 (TLS 1.3). |  |  |


#### SunsetMatch



SunsetMatch selects algorithms by class, key size or TLS group.



_Appears in:_
- [CryptoSunsetRuleSpec](#cryptosunsetrulespec)

| Field | Description | Default | Validation |
| --- | --- | --- | --- |
| `algorithmClasses` _string array_ | Classes of algorithms. | \{  \} | items:Enum: [RSA ECDSA EdDSA ECDH FFDH ObsoleteDraftKEM MLKEM MLDSA SLHDSA CompositeMLDSA] <br />Optional: \{\} <br /> |
| `maxKeySizeBits` _integer_ | Matches keys at or below this size. Unset matches all sizes. |  | Optional: \{\} <br /> |
| `groupCodepoints` _integer array_ | TLS NamedGroup values, for example 25497 (0x6399). | \{  \} | items:Maximum: 65535 <br />items:Minimum: 0 <br />Optional: \{\} <br /> |


#### TargetCryptoProfileSpec



TargetCryptoProfileSpec is the cryptography that a workload must reach.



_Appears in:_
- [CryptoMigrationPolicySpec](#cryptomigrationpolicyspec)

| Field | Description | Default | Validation |
| --- | --- | --- | --- |
| `minKeyExchangeQuantumLevel` _integer_ | NIST quantum security level of the key exchange: 0, 1, 3 or 5. The default is 3.<br />The kernel guard of mode SocketReset requires a hybrid or pure ML-KEM group when the value is above 0. | 3 | Optional: \{\} <br /> |
| `fips140ComplianceMode` _string_ | Standard (default) or StrictSp80056C. StrictSp80056C needs SecP256r1MLKEM768 or SecP384r1MLKEM1024. | Standard | Enum: [Standard StrictSp80056C] <br />Optional: \{\} <br /> |
| `preferredTlsGroups` _string array_ | Ordered preference of TLS named groups. The operator programs the subset that the data plane supports. | [X25519MLKEM768 SecP256r1MLKEM768] | MaxItems: 5 <br />MinItems: 1 <br />items:Enum: [X25519MLKEM768 SecP256r1MLKEM768 SecP384r1MLKEM1024 MLKEM768 MLKEM1024] <br />Optional: \{\} <br /> |
| `certificateStrategy` _string_ | Kind of certificates that the workload serves. The default is DualStackECDSAAndMLDSA.<br />ClassicalCertWithHybridKEM stops the rollout at HybridEnforced. | DualStackECDSAAndMLDSA | Enum: [ClassicalCertWithHybridKEM DualStackECDSAAndMLDSA CompositeMLDSA PureMLDSA CompactMerkleTreeCertExperimental] <br />Optional: \{\} <br /> |
| `targetSignatureAlgorithm` _string_ | Signature algorithm of the post-quantum certificate: ML-DSA-44, ML-DSA-65, ML-DSA-87 (RFC 9881) or an<br />RFC 10073 name such as id-MLDSA65-ECDSA-P256-SHA512. Required unless certificateStrategy is<br />ClassicalCertWithHybridKEM. |  | MaxLength: 64 <br />Optional: \{\} <br /> |
| `enableTrustAnchorIdElision` _boolean_ | Leaves the intermediate certificates out of the handshake for callers that name their trust anchor.<br />It needs the feature gate TrustAnchorIDs. The default is false. | false | Optional: \{\} <br /> |


#### TunnelCoverage



TunnelCoverage is the protection that a tunnel gives.



_Appears in:_
- [WorkloadCryptoSummaryStatus](#workloadcryptosummarystatus)

| Field | Description | Default | Validation |
| --- | --- | --- | --- |
| `type` _string_ | HBONE or WireGuard. |  | Enum: [HBONE WireGuard] <br /> |
| `kemQuantumLevel` _integer_ | NIST quantum level of the tunnel key exchange. |  |  |
| `edges` _integer_ | Number of connections that use the tunnel. |  |  |


#### WorkloadCryptoSummary



WorkloadCryptoSummary holds the observed cryptography of one workload. epitaxy-cbom-engine writes it.
Short name: wcs.





| Field | Description | Default | Validation |
| --- | --- | --- | --- |
| `apiVersion` _string_ | `epitaxy.isochore.github.io/v1alpha1` | | |
| `kind` _string_ | `WorkloadCryptoSummary` | | |
| `metadata` _[ObjectMeta](https://kubernetes.io/docs/reference/generated/kubernetes-api/v1.37/#objectmeta-v1-meta)_ | Refer to Kubernetes API documentation for fields of `metadata`. |  |  |
| `spec` _[WorkloadCryptoSummarySpec](#workloadcryptosummaryspec)_ | The workload. |  |  |
| `status` _[WorkloadCryptoSummaryStatus](#workloadcryptosummarystatus)_ | The observations. |  | Optional: \{\} <br /> |


#### WorkloadCryptoSummarySpec



WorkloadCryptoSummarySpec names the workload of a summary.



_Appears in:_
- [WorkloadCryptoSummary](#workloadcryptosummary)

| Field | Description | Default | Validation |
| --- | --- | --- | --- |
| `workloadRef` _[WorkloadReference](#workloadreference)_ | The workload that the summary describes. |  |  |


#### WorkloadCryptoSummaryStatus



WorkloadCryptoSummaryStatus is what the engine observed in its summary window.



_Appears in:_
- [WorkloadCryptoSummary](#workloadcryptosummary)

| Field | Description | Default | Validation |
| --- | --- | --- | --- |
| `minObservedKemQuantumLevel` _integer_ | Lowest NIST quantum level of the key exchanges inside the cluster and of the accepted ones. For a verified caller, only its newest connection counts. 0 means classical or unknown. |  |  |
| `minOutboundKemQuantumLevel` _integer_ | Lowest NIST quantum level of the key exchanges of connections that the workload opened to a<br />destination outside the cluster. Unset when the engine knows no such connection. |  | Minimum: 0 <br />Optional: \{\} <br /> |
| `minObservedSignatureQuantumLevel` _integer_ | Lowest NIST quantum level of the certificates, the SSH host keys and the tokens of the workload.<br />0 means classical or unknown. |  |  |
| `minObservedPathMssBytes` _integer_ | Smallest maximum segment size of the caller connections. |  |  |
| `pskResumptionRatioBps` _integer_ | Share of resumed handshakes, in basis points. |  |  |
| `pskKeResumptionRatioBps` _integer_ | Share of resumed handshakes without a new key exchange (psk_ke), in basis points. |  |  |
| `obsoleteDraftGroupsObserved` _boolean_ | True when a connection used an obsolete draft group. |  |  |
| `hasQuicListener` _boolean_ | True when the workload serves QUIC. |  |  |
| `pathMssP1Bytes` _integer_ | PreFlight evidence: 1st percentile of the caller maximum segment size, weighted by handshakes.<br />0 means no data. |  | Minimum: 0 <br /> |
| `handshakeRetransPerMille` _integer_ | PreFlight evidence: retransmitted segments per 1,000 handshakes. |  | Minimum: 0 <br /> |
| `quicServerHandshakes` _integer_ | QUIC handshakes that the workload served. |  | Minimum: 0 <br /> |
| `quicRetries` _integer_ | QUIC Retry packets that the workload sent. |  | Minimum: 0 <br /> |
| `handshakesByGroupClass` _[GroupClassCounts](#groupclasscounts)_ | Server handshakes by class of the negotiated group. |  | Optional: \{\} <br /> |
| `handshakesWithoutHybridOffer` _integer_ | Server handshakes of callers that offered no hybrid and no pure ML-KEM group in the summary<br />window. Unset when the window has no server handshake. See callerEvidence for a longer time. |  | Minimum: 0 <br />Optional: \{\} <br /> |
| `kernelGuard` _[KernelGuardStatus](#kernelguardstatus)_ | Kernel guard self-test results of the nodes that run pods of the workload. |  | Optional: \{\} <br /> |
| `tunnels` _[TunnelCoverage](#tunnelcoverage) array_ | Tunnels that protect connections of the workload. |  | MaxItems: 2 <br /> |
| `topBlockingLegacyCallers` _[LegacyCaller](#legacycaller) array_ | Callers that block enforcement, at most 10. |  | MaxItems: 10 <br /> |
| `callerEvidence` _[CallerEvidence](#callerevidence)_ | Callers that enforcement would cut off. Unset before the first server handshake. |  | Optional: \{\} <br /> |
| `topClassicalDestinations` _[ClassicalPeer](#classicalpeer) array_ | Destinations outside the cluster that got a classical key exchange, at most 10, the most used first. |  | MaxItems: 10 <br /> |
| `pendingRatchetMarks` _[RatchetMark](#ratchetmark) array_ | Highest levels of authenticated edges that latestCbomOciUri does not hold yet. A new engine leader<br />restores them, so a crash between two publications does not lose a mark. |  | MaxItems: 16 <br /> |
| `postureLastSeen` _[PostureLastSeen](#posturelastseen)_ | Age of the postures in the CBOM. A new engine leader restores it, so a posture ends 24 hours after<br />its last handshake. |  | Optional: \{\} <br /> |
| `latestCbomDigest` _string_ | Posture digest of the last published CBOM. |  | Pattern: `^sha256:[0-9a-f]\{64\}$` <br /> |
| `latestCbomOciUri` _string_ | OCI reference of the last published CBOM. |  |  |
| `observedAt` _[Time](https://kubernetes.io/docs/reference/generated/kubernetes-api/v1.37/#time-v1-meta)_ | Time of the observation. |  |  |
| `conditions` _[Condition](https://kubernetes.io/docs/reference/generated/kubernetes-api/v1.37/#condition-v1-meta) array_ | Conditions of the summary. |  |  |


#### WorkloadReference



WorkloadReference names a workload.



_Appears in:_
- [WorkloadCryptoSummarySpec](#workloadcryptosummaryspec)

| Field | Description | Default | Validation |
| --- | --- | --- | --- |
| `group` _string_ | API group of the workload. Empty for the core group. |  | Optional: \{\} <br /> |
| `kind` _string_ | Kind of the workload, for example Deployment. |  |  |
| `name` _string_ | Name of the workload. |  |  |


