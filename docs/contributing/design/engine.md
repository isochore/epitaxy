# Engine and API server design

This page explains how `epitaxy-cbom-engine` decides what is true about a workload, and how a document gets from the engine to a reader.
[Live CBOM](../../concepts/live-cbom.md) describes the result.

## Trust of the inputs

A posture is a security statement, and each input can come from a compromised node or workload. The engine gives each sender the smallest possible authority.

| Input | Identity | What it can state |
| :--- | :--- | :--- |
| Probe batch | A ServiceAccount token for the audience `epitaxy-cbom-engine`, bound to a pod and a node | Flows and certificates of that node, and only for workloads with a pod there now or in the last 60 seconds |
| Policy counters in a batch | The same token | Counts for a policy that selects a pod of the workload on that node |
| Envoy access log | A client certificate whose SPIFFE ID belongs to the pod with the source address | Handshakes that this proxy terminated |
| `CertificateRequest` | The namespace of the object | A certificate for a pod, only in the namespace of the pod or of its policy |

- The bound node counts, and not the node name in the message. A stolen token of one node cannot change the inventory of another node.
- A tenant can write each annotation in its own namespace. For this reason, `epitaxy.isochore.github.io/pod-uid` on a request in a foreign namespace has no effect.
- Each stream ends after 15 minutes, so the engine checks each token again.
- Size, rate and count limits are in `grpc.rs` and `model.rs`. A full table rejects new entries and keeps the old ones. `memory_of_a_hostile_node` measures the largest effect of one node.

All internal gRPC connections use TLS 1.3 with `X25519MLKEM768` only. These connections have no classical fallback, and the components of Epitaxy are part of the inventory.

## Resolution of a peer

The probe sends addresses. The engine resolves them, because only the engine knows the pods of all nodes.

1. The address of a pod gives the SPIFFE ID of its ServiceAccount. Pod names change with each rollout and would change each document.
2. An identity in a proxy access log counts only when mutual TLS verified it.
3. All other callers have no name. They share one entry for each posture.
4. A client flow to an address outside the cluster gives an entry without a name, one for each posture. The addresses behind a name change, and each change would give a new document. The summary holds the prefixes.

An address is outside when no pod, no `ServiceCIDR` and no node has it. Until the engine knows the Service ranges, it adds no outbound entry: each Service would count as an external destination.
A client flow to a Service or a node adds nothing. The server reports the same connection with the client as its peer.

The server accepts a posture, and a client only offers one. An offer of an unverified caller goes only to counters and metrics. The offers of a scanner on the internet therefore change no document.
A scanner that completes a handshake with a classical group does change it: the server accepts such connections, and the document says so for 24 hours after the last one. The document of a server that refuses them does not change.
An offer of a verified caller also stays out of the levels: a workload is as strong as the weakest connection that it accepted.

A certificate can come from several sources. The most specific source names it, in the order issued, CA bundle, wire, uprobe, mount.

## Posture digest

The digest answers one question: did the posture change? It covers the arrays `components` and `dependencies` of the document, sorted by reference, in the canonical form of RFC 8785.

Keep these properties when you change `cbom.rs`:

- No time, counter or pod name is inside the two arrays. Each of them would give a new document for the same posture.
- The arrays contain the ratchet marks. A higher mark must be published.
- A new leader rebuilds the model from the document. Each part of a posture must have a property or a field that the reader in the same file understands. The golden documents and the round-trip tests find a missing one.
- An additional component changes the digest of each workload that has it. An upgrade then publishes many documents one time.

Rules of the document that the CycloneDX schema does not explain:

- A protocol component with the role `client` and without `epitaxy:edge:peer` is an outbound posture. It has no effect on the two levels of the workload, because the external server decides.
- A hybrid group is a `combiner` that depends on its two parts. The property for the secret order records which shared secret comes first, because an SP 800-56C evaluation needs it.
- A certificate of a server that the workload called has the role `peer`. It has no effect on the levels, because the workload does not control it.
- Email addresses in the alternative names of a certificate stay out of the document. An email address in the subject or issuer name stays in it.
- Draft Kyber groups have the level 0, because no standard gives them a claim. A composite signature has the classical level of its weakest part and the quantum level of its ML-DSA part.

Levels come from `api/registry/registry.json` and never from code.

## Ratchet marks

For each authenticated caller, the engine keeps the highest KEM level, signature level and TLS version. Each value moves only up. A later handshake below a mark is a downgrade, and it gives an event when the policy of the workload is in `HybridEnforced`, `TrustSync` or `PurePQCEnforced`. In `PurePQCCanary`, a caller changes between two certificates, so a lower level is normal.

Only proxy access logs raise a mark, because only they contain an identity that mutual TLS verified. A probe sees an address.

A mark must survive a crash. It has two durable copies:

- The published document holds it.
- Until then, the status of the summary holds it as a pending mark. The engine writes this status at once.

The status has a small limit for pending marks. When more marks rise between two publications, the engine publishes without the debounce. A mark expires with its caller after 24 hours.

## Order of the summary writes

All summary writes share a limit of 10 in one second. A new leader with 10,000 workloads thus needs 17 minutes for the first round, and the order decides who waits:

1. A publication, a raised mark or a new caller without a hybrid offer goes into a queue. The writer reads the queue before each write.
2. The workloads of a policy and all others take turns, each group with its oldest summary first. A write that failed counts as a turn. A policy does not wait for the inventory, and many policies do not stop the inventory.

A status that did not change needs no write.

## Caller evidence

The gate before an enforced stage asks whether a caller would lose its connection. The absence of a caller proves something only when the engine watched for long enough. The status therefore holds these facts:

- The callers without a hybrid offer, each with the time of its last handshake. A caller leaves the list one period after it.
- The time since when the list is complete.
- The time until when the list is complete. The engine writes it every 10 minutes. The operator does not trust evidence that is older than 30 minutes, because a stopped engine cannot report its own gap.
- The last handshake of a caller that did not fit. An attacker can fill the list from many addresses, and the policy then waits. The other error would cut off a client.
- The nodes of the workload that do not report.
- The time of the last gap. The operator reads it from the summary of the canary Deployment too. That workload is new, so its start time proves nothing.

The engine follows the end of the last window of each node. Each batch names its window, so one comparison finds every way to lose a batch: a full buffer, a broken stream, a stopped probe, a rejected batch. The missing time of a node adds up over one evidence period. More than 2 minutes is a gap, so many short losses count too.
A new node reports a short time after its first pods start. The time before the first report counts only for pods that ran for more than 2 minutes by then.
The probe counts in `lost_handshakes` the events that can hide a handshake and name no workload. Any such event is a gap for all workloads with a pod on the node. The engine applies a gap when the batch arrives, and writes the affected summaries first. A lost capture chunk is not in this count, because the connection then has no offer and counts as a classical caller. A connection with an unknown outcome also counts as a caller, unless its offer has a hybrid group.
The probe joins equal handshakes of a window in one flow. The offer is a part of the key, so a caller with a hybrid offer cannot hide one without it behind the same address.
The evidence starts again when a gap begins and when it ends. Between the two, the status does not change, so an outage does not cause a write for each workload in each round.

A new caller is written at once, as a mark is. When the previous leader renewed the Lease less than 2 minutes ago, a new leader keeps the start time. It counts the missing time of each node from that renewal, so a node that is silent since then becomes a gap. After a longer time without a leader, the evidence starts again.
The probes keep the flows of 30 seconds while no leader listens. A longer handover below the limit can thus lose a caller that connected only in this time.

The counters in `handshakesWithoutHybridOffer` and `topBlockingLegacyCallers` cover 10 minutes. No gate reads them.

## Publication

The engine publishes a document when its digest did not change for 60 seconds, or 10 minutes after the first change. The first limit joins the changes of one rollout. The second one ensures progress in a cluster that always changes.

The order prevents a reference to an incomplete artifact:

1. Push the document and its manifest. The tag is the digest, so a repeated push has no effect.
2. Push the attestation, a Sigstore bundle, as a referrer of the manifest.
3. Write the digest and the reference into the status of the summary.

After a crash between two steps, the old reference stays valid and the next round repeats the work.

The API server is a second consumer of this format, and cosign is a third one. `internal/apiserver/publish_test.go` holds the reference implementation in Go. `make test-apiserver-kind` and `make test-cbom-registry` check both directions against cosign.
Registry annotations have no signature, so no verifier reads them for a decision.

The engine reads the signing key and the registry credential in each round. A rotation needs no restart.
After a key change, the engine attaches new attestations to the existing documents, at most 16 in each round of 5 seconds. A cluster with 10,000 workloads needs 52 minutes. The document and the summary do not change.
The engine signs only a document that this process published or restored. A reference in a status is not a proof, because the person who writes it can also write the correct workload and posture digest.
cosign 3.1.7 verifies only the ECDSA key. An ML-DSA key works in the API server and loses the check with cosign.

## Change of the leader

One replica holds the Lease. Followers do not listen on the gRPC port, so a client gets a refused connection and tries the next address.

A new leader restores the model before it listens: first the pending marks and the caller evidence, then the published documents. It renews the Lease during the restore.
A summary counts only for the workload of its own namespace and name, and the summary of a node only in the namespace of the engine. Write access in one namespace thus gives no authority over a node.
If it cannot read the summaries, it exits, because its next status write would remove the pending marks. For the documents it waits at most 30 seconds. Then it serves, and a task loads the rest.
The document has no times, so the summary holds the time of the last handshake of each posture in `postureLastSeen`. Without it, each change of the leader would extend an old posture by 24 hours.
The times have steps of 45 minutes, so the status of an idle workload does not change, and a posture can end up to 45 minutes early after a change of the leader. When a posture changed after the last publication, the times do not fit the document, and its postures count from now.
The engine loads a document only from the repository of the workload. It ignores another reference in a status and publishes a new document from the model.
The document must have an attestation by the current key or by a key in the ConfigMap `epitaxy-cbom-signing-pub`. The model decides what the engine signs next, so a document without a verified signature must not enter it.
If a document does not load, the engine publishes nothing for its workload. A new document would lack the marks of the old one, and the loss would be permanent. After 20 attempts at intervals of 30 seconds, it logs the loss, removes the reference and publishes a new document. A document that the registry lost must not stop the inventory.

A leader that stops normally publishes its pending changes and releases the Lease. A leader that loses the Lease exits at once and publishes nothing, because another leader can already write.
A leader also exits when one of its background tasks stops. Otherwise it would keep the Lease without the function of this task.

Cohort slices are not durable. A slice closes 2 seconds after its second ends, so late batches still count. After a leader change, the feed starts at the next second, and the missing slices are a gap. The breaker accepts a gap: it needs a recent slice and enough handshakes, and it does not need each slice.

## API server

A replica of `epitaxy-apiserver` holds no state except a cache of verified documents. It trusts neither the registry nor the engine.

1. It reads the summary from the kube-apiserver, without a cache. All replicas give the same answer, and a continue token works on each of them.
2. It fetches the manifest by digest and checks the digests, sizes and media types.
3. It accepts one attestation by a key from the ConfigMap `epitaxy-cbom-signing-pub`, with the manifest digest as the subject.
4. It compares the workload reference and the posture digest in the document with the summary. Without this check, a valid document of another workload would pass.

A failed check gives an object without a document and with the reason in the condition `Verified`. An error response would hide the other items of a list.
A registry that does not answer gives the status `Unknown` and not `False`, because nothing is known to be wrong.

The cache key is the manifest digest, so an entry is never stale. A key change empties the cache, because each entry depends on the key that verified it. Only verified documents enter the cache, so a repaired registry has an effect at the next request.

The limits in `oci.go` and `storage.go` bound the memory of a replica: the cache, plus the parallel fetches with their maximum size. Compare the sum with the memory limit in the chart before you raise one.
