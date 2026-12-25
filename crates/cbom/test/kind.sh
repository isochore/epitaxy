#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# End-to-end test of epitaxy-cbom-engine in kind cluster epitaxy-cbom-e2e with cert-manager,
# a registry with authentication, the real epitaxy-apiserver and test peers that speak the real
# protobuf: a probe with a bound token, an Envoy access logger with a client certificate and the
# operator's CohortFeed client. Runs in the VM. EPITAXY_KEEP_KIND=1 keeps the cluster.
set -euo pipefail
cd "$(dirname "$0")/../../.."
here=crates/cbom/test
cluster=epitaxy-cbom-e2e
export KUBECONFIG=$HOME/.kube/$cluster
CBOM_IMAGE=${CBOM_IMAGE:-epitaxy-cbom-engine:cbom-e2e}
APISERVER_IMAGE=epitaxy-apiserver:cbom-e2e
PEERS_IMAGE=epitaxy-cbom-peers:cbom-e2e
CERT_MANAGER_VERSION=${CERT_MANAGER_VERSION:-v1.22.0}
dir=$(mktemp -d)

cleanup() {
	status=$?
	if [ $status -ne 0 ]; then
		kubectl -n epitaxy-system get pods -o wide || true
		kubectl -n epitaxy-system logs -l app.kubernetes.io/name=epitaxy-cbom-engine --tail=60 --prefix || true
		kubectl -n envoy-gateway-system logs -l app=envoy-sim --tail=20 --prefix || true
		kubectl get wcs -A -o yaml | head -150 || true
	fi
	[ -n "${EPITAXY_KEEP_KIND:-}" ] || kind delete cluster --name $cluster --kubeconfig "$KUBECONFIG" >/dev/null 2>&1 || true
	rm -rf "$dir"
	exit $status
}
trap cleanup EXIT

. $here/lib.sh
build_images
docker image inspect "$CBOM_IMAGE" >/dev/null
create_cluster "$CBOM_IMAGE" $APISERVER_IMAGE $PEERS_IMAGE
kubectl apply -f https://github.com/cert-manager/cert-manager/releases/download/$CERT_MANAGER_VERSION/cert-manager.yaml >/dev/null
pki
# The engine starts the optional watches for the APIs that exist when it becomes the leader.
kubectl wait --for=condition=Established crd/certificaterequests.cert-manager.io crd/certificates.cert-manager.io --timeout=60s >/dev/null
deploy_engine

step "least-privilege RBAC"
as=system:serviceaccount:epitaxy-system:epitaxy-cbom-engine
for check in "get secrets/epitaxy-cbom-signing -n epitaxy-system:yes" "get secrets/epitaxy-cbom-registry -n epitaxy-system:yes" \
	"get secrets/other-secret -n epitaxy-system:no" "list secrets -A:no" "get secrets/payments-api-tls -n payments:no" \
	"patch workloadcryptosummaries/status -n payments:yes" "delete workloadcryptosummaries -n payments:no" \
	"update cryptomigrationpolicies -n payments:no" "update cryptosunsetrules:no" "create certificaterequests -n payments:no"; do
	got=$(kubectl auth can-i ${check%:*} --as=$as || true)
	[ "$got" = "${check##*:}" ] || { echo "can-i ${check%:*}: $got, want ${check##*:}" >&2; exit 1; }
done
echo "the engine has read-only privileges and no other Secret"

kubectl -n cert-manager rollout status deployment/cert-manager-webhook --timeout=180s >/dev/null
wait_for 120 "cert-manager webhook" kubectl apply --dry-run=server -f $here/workloads.yaml
sed "s|PEERS_IMAGE|$PEERS_IMAGE|" $here/workloads.yaml | kubectl apply -f - >/dev/null
kubectl -n payments patch cryptomigrationpolicy gw --subresource=status --type=merge \
	-p '{"status":{"currentStage":"HybridEnforced","rolloutGeneration":3,"stageGeneration":3,"targetPodSelector":{"matchExpressions":[{"key":"app","operator":"In","values":["payments-api","envoy-sim"]}]}}}' >/dev/null
for d in epitaxy-e2e/registry epitaxy-system/epitaxy-apiserver payments/payments-api payments/checkout envoy-gateway-system/envoy-sim; do
	kubectl -n "${d%/*}" rollout status "deployment/${d#*/}" --timeout=180s >/dev/null
done
kubectl -n epitaxy-system rollout status deployment/epitaxy-cbom-engine --timeout=120s >/dev/null
wait_for 60 "an engine leader" bash -c "kubectl -n epitaxy-system get lease epitaxy-cbom-engine -o jsonpath='{.spec.holderIdentity}' | grep -q ."
leader=$(kubectl -n epitaxy-system get lease epitaxy-cbom-engine -o jsonpath='{.spec.holderIdentity}')
echo "leader $leader; every replica is Ready and only the leader listens"

job() { # <name> <namespace> <serviceaccount> <audience> <args...>
	local name=$1 ns=$2 sa=$3 aud=$4
	shift 4
	local args
	args=$(printf '"%s",' "$@")
	kubectl apply -f - >/dev/null <<EOF
apiVersion: batch/v1
kind: Job
metadata: {name: $name, namespace: $ns}
spec:
  backoffLimit: 0
  template:
    spec:
      serviceAccountName: $sa
      restartPolicy: Never
      containers:
      - name: peers
        image: $PEERS_IMAGE
        args: [${args%,}]
        env:
        - name: NODE_NAME
          valueFrom: {fieldRef: {fieldPath: spec.nodeName}}
        volumeMounts:
        - {name: token, mountPath: /var/run/secrets/epitaxy/engine}
        - {name: ca, mountPath: /etc/epitaxy/ca}
      volumes:
      - name: token
        projected: {sources: [{serviceAccountToken: {audience: $aud, expirationSeconds: 3600, path: token}}]}
      - name: ca
        configMap: {name: epitaxy-internal-ca}
EOF
}
job_done() { # <name> <namespace>
	kubectl -n "$2" wait --for=condition=Complete "job/$1" --timeout=200s >/dev/null || {
		kubectl -n "$2" logs "job/$1" >&2
		return 1
	}
	kubectl -n "$2" logs "job/$1" | tail -3
}

step "CohortFeed: the operator's client and breaker window against the engine"
checkout=$(kubectl -n payments get pods -l app=checkout -o jsonpath='{.items[0].metadata.name}')
job feed epitaxy-system epitaxy-operator epitaxy-cbom-engine feed
job probe epitaxy-system epitaxy-probe epitaxy-cbom-engine probe -seconds=30 "-peer=payments/$checkout"
job_done probe epitaxy-system
job_done feed epitaxy-system

step "hostile senders"
job probe-other-node epitaxy-system epitaxy-probe epitaxy-cbom-engine probe-other-node
job_done probe-other-node epitaxy-system
job probe-wrong-audience epitaxy-system epitaxy-probe epitaxy-operator probe -seconds=2 "-peer=payments/$checkout"
kubectl -n epitaxy-system wait --for=condition=Failed job/probe-wrong-audience --timeout=120s >/dev/null
kubectl -n epitaxy-system logs job/probe-wrong-audience >"$dir/audience.log"
grep -q Unauthenticated "$dir/audience.log"
echo "a token with another audience is refused"
kubectl -n envoy-gateway-system apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata: {name: otlp-no-cert, namespace: envoy-gateway-system}
spec:
  serviceAccountName: envoy-sim
  restartPolicy: Never
  containers:
  - name: peers
    image: $PEERS_IMAGE
    args: [otlp, -no-cert, -expect-fail, -count=1]
    volumeMounts: [{name: ca, mountPath: /etc/epitaxy/ca}]
  volumes: [{name: ca, configMap: {name: epitaxy-internal-ca}}]
EOF
wait_for 120 "OTLP without client certificate" bash -c "kubectl -n envoy-gateway-system get pod otlp-no-cert -o jsonpath='{.status.phase}' | grep -q Succeeded"
echo "an OTLP sender without a client certificate is refused"

step "WorkloadCryptoSummary and LiveCBOM"
wait_for 120 "summary of payments-api with a published CBOM" bash -c "kubectl -n payments get wcs deployment-payments-api -o jsonpath='{.status.latestCbomOciUri}' | grep -q registry.epitaxy-e2e.svc:5000/epitaxy/kind/payments/deployment-payments-api@sha256:"
kubectl -n payments get wcs deployment-payments-api -o json >"$dir/wcs.json"
jq -e '.metadata.ownerReferences[0].kind == "Deployment" and .spec.workloadRef == {"group":"apps","kind":"Deployment","name":"payments-api"}' "$dir/wcs.json" >/dev/null
jq -e '.status | .pathMssP1Bytes == 1400 and .handshakesByGroupClass.hybridMLKEM > 0 and .kernelGuard.passedNodes == 1 and .handshakeRetransPerMille > 0 and (.topBlockingLegacyCallers[0].identity == "203.0.113.0/24")' "$dir/wcs.json" >/dev/null ||
	{ jq .status "$dir/wcs.json"; exit 1; }
# The external caller offers no hybrid group, and checkout offers and gets one.
jq -e '.status | (.handshakesByGroupClass.classical > 0) and .handshakesWithoutHybridOffer == .handshakesByGroupClass.classical and
	(.topBlockingLegacyCallers | length == 1) and .topBlockingLegacyCallers[0].withoutHybridOffer == .topBlockingLegacyCallers[0].handshakes' "$dir/wcs.json" >/dev/null ||
	{ jq .status "$dir/wcs.json"; exit 1; }
echo "summary: $(jq -c '.status | {minObservedKemQuantumLevel, pathMssP1Bytes, handshakeRetransPerMille, handshakesByGroupClass, handshakesWithoutHybridOffer, topBlockingLegacyCallers, kernelGuard, latestCbomDigest}' "$dir/wcs.json")"
jq -e '.status | .minOutboundKemQuantumLevel == 0 and (.topClassicalDestinations | length == 1) and (.topClassicalDestinations[0] | .identity == "198.51.100.0/24" and .namedGroup == 29 and .handshakes > 0)' "$dir/wcs.json" >/dev/null ||
	{ jq .status "$dir/wcs.json"; exit 1; }
jq -e '.status.callerEvidence | .periodSeconds == 86400 and ([.callers[].identity] == ["203.0.113.0/24"]) and (has("omittedLastSeen") | not)' "$dir/wcs.json" >/dev/null ||
	{ jq .status "$dir/wcs.json"; exit 1; }
echo "outbound: $(jq -c '.status.topClassicalDestinations' "$dir/wcs.json")"
[ "$(stat -c %s "$dir/wcs.json")" -lt 8192 ] || { echo "the summary is larger than 8 KiB" >&2; exit 1; }
wait_for 120 "LiveCBOM Verified=True" bash -c "kubectl -n payments get livecbom deployment-payments-api -o jsonpath='{.status.conditions[?(@.type==\"Verified\")].status}' | grep -q True"
kubectl get livecboms -A
kubectl -n payments get livecbom deployment-payments-api -o json >"$dir/lc.json"
jq -e '[.bom.components[] | select(.cryptoProperties.assetType == "certificate")] | length >= 1' "$dir/lc.json" >/dev/null ||
	{ echo "no cert-manager certificate in the CBOM" >&2; jq .bom "$dir/lc.json"; exit 1; }
jq -e '[.bom.components[].properties[]? | select(.name == "epitaxy:edge:peer" and .value == "spiffe://cluster.local/ns/payments/sa/checkout")] | length == 1' "$dir/lc.json" >/dev/null
echo "LiveCBOM Verified=True with the cert-manager certificate and the verified checkout edge"

metrics() { kubectl get --raw "/api/v1/namespaces/epitaxy-system/pods/$1:9090/proxy/metrics"; }
export -f metrics
# Stops the access log sender, so a new leader can know a mark only from restored state.
stop_envoy() {
	kubectl -n envoy-gateway-system scale deployment/envoy-sim --replicas=0 >/dev/null
	kubectl -n envoy-gateway-system wait --for=delete pod -l app=envoy-sim --timeout=60s >/dev/null
}
start_envoy() { # <group> [<peer>]
	kubectl -n envoy-gateway-system set env deployment/envoy-sim GROUP="$1" ${2:+PEER=$2} >/dev/null
	kubectl -n envoy-gateway-system scale deployment/envoy-sim --replicas=1 >/dev/null
	kubectl -n envoy-gateway-system rollout status deployment/envoy-sim --timeout=120s >/dev/null
}
leader() { kubectl -n epitaxy-system get lease epitaxy-cbom-engine -o jsonpath='{.spec.holderIdentity}'; }

step "sunset rules select namespaces by label"
kubectl label namespace payments team=payments >/dev/null
for team in payments other; do
	kubectl apply -f - >/dev/null <<EOF
apiVersion: epitaxy.isochore.github.io/v1alpha1
kind: CryptoSunsetRule
metadata: {name: ecdh-team-$team}
spec:
  match: [{algorithmClasses: [ECDH]}]
  action: Warn
  source: test
  confirmed: true
  namespaceSelector: {matchLabels: {team: $team}}
EOF
done
wait_for 60 "a sunset violation of the payments team" bash -c "metrics $(leader) | grep '^epitaxy_cbom_sunset_violations{' | grep 'namespace=\"payments\"' | grep 'rule=\"ecdh-team-payments\"' | grep -q ' 1\$'"
metrics "$(leader)" >"$dir/metrics"
if grep '^epitaxy_cbom_sunset_violations{' "$dir/metrics" | grep 'rule="ecdh-team-other"' | grep -qv ' 0$'; then
	echo "a rule of another team counts the payments workloads" >&2
	exit 1
fi
grep '^epitaxy_cbom_sunset_violations{' "$dir/metrics"
echo "a rule scoped by a team label counts only that team"

step "an optional API installed after the engine leads is watched"
kubectl apply -f - >/dev/null <<EOF
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: ciliumnodes.cilium.io}
spec:
  group: cilium.io
  scope: Cluster
  names: {kind: CiliumNode, plural: ciliumnodes, singular: ciliumnode, listKind: CiliumNodeList}
  versions:
  - name: v2
    served: true
    storage: true
    schema: {openAPIV3Schema: {type: object, x-kubernetes-preserve-unknown-fields: true}}
EOF
kubectl wait --for=condition=Established crd/ciliumnodes.cilium.io --timeout=60s >/dev/null
kubectl apply -f - >/dev/null <<EOF
apiVersion: cilium.io/v2
kind: CiliumNode
metadata:
  name: $cluster-control-plane
  annotations: {network.cilium.io/wg-pub-key: "dGVzdA=="}
EOF
wait_for 60 "the CiliumNode watch" bash -c "kubectl -n epitaxy-system logs $(leader) | grep 'watch synced' | grep -q ciliumnodes"
echo "the engine started the CiliumNode watch after the CRD appeared"

step "ratchet marks survive a leader failover"
wait_for 120 "envoy-sim CBOM with ratchet marks" bash -c "kubectl -n envoy-gateway-system get livecbom deployment-envoy-sim -o json | jq -e '[.bom.components[].properties[]? | select(.name == \"epitaxy:ratchet:kemLevel\" and .value == \"3\")] | length == 1'"
stop_envoy
evidence=$(kubectl -n payments get wcs deployment-payments-api -o json | jq -c .status.callerEvidence)
old=$(leader)
kubectl -n epitaxy-system delete pod "$old" --wait=false >/dev/null
wait_for 120 "a new leader" bash -c "h=\$(kubectl -n epitaxy-system get lease epitaxy-cbom-engine -o jsonpath='{.spec.holderIdentity}'); [ -n \"\$h\" ] && [ \"\$h\" != $old ]"
new=$(kubectl -n epitaxy-system get lease epitaxy-cbom-engine -o jsonpath='{.spec.holderIdentity}')
wait_for 120 "the new leader serves" bash -c "kubectl -n epitaxy-system logs $new >$dir/new.log && grep -q 'hydrated the posture model' $dir/new.log"
# grep reads whole files here: with pipefail, grep -q on a pipe can fail the writer with SIGPIPE.
kubectl -n epitaxy-system logs "$new" >"$dir/new.log"
grep -q '"documents":[1-9]' "$dir/new.log" || { tail -20 "$dir/new.log"; echo "the new leader hydrated no document" >&2; exit 1; }
echo "leader $old -> $new, hydrated from the published documents"
start_envoy X25519
wait_for 90 "downgrade anomaly on the new leader" bash -c "metrics $new | grep 'epitaxy_security_downgrade_anomalies_total{' | grep 'sa/checkout\"' | grep -q 'layer=\"proxy\"'"
metrics "$new" >"$dir/metrics"
grep -E '^epitaxy_security_downgrade_anomalies_total|^epitaxy_cbom_publications_total|^epitaxy_cbom_ingest_rejected_total' "$dir/metrics"
kubectl -n epitaxy-system logs "$new" >"$dir/new.log"
grep -q 'epitaxy.security.quantum_downgrade' "$dir/new.log"
echo "the new leader flags the X25519MLKEM768 to X25519 downgrade against the restored mark"
# No probe reports payments-api now, so a new leader knows its callers only from the status.
metrics "$new" | grep '^epitaxy_cbom_summary_writes_total{.*result="ok"'
restored=$(kubectl -n payments get wcs deployment-payments-api -o json | jq -c .status.callerEvidence)
# Only `until` moves, because the new leader continues to observe the nodes.
jq -en --argjson old "$evidence" --argjson new "$restored" '($new | del(.until)) == ($old | del(.until)) and $new.until >= $old.until' >/dev/null || { echo "caller evidence $evidence became $restored" >&2; exit 1; }
echo "the new leader keeps the caller evidence $restored"

step "a raised mark survives a crash of the leader"
checkout2=spiffe://cluster.local/ns/payments/sa/checkout2
stop_envoy
start_envoy X25519MLKEM768 $checkout2
wait_for 20 "the raised mark of checkout2 in the summary status" bash -c "kubectl -n envoy-gateway-system get wcs deployment-envoy-sim -o json | jq -e '.status.pendingRatchetMarks[] | select(.peer == \"$checkout2\" and .kemQuantumLevel == 3)'"
stop_envoy
# The debounce is 30 s, so no document holds the mark yet: the crash hits the gap.
kubectl -n envoy-gateway-system get livecbom deployment-envoy-sim -o json >"$dir/lc.json.crash"
if grep -q "$checkout2" "$dir/lc.json.crash"; then
	echo "the published CBOM already holds the mark, so this run does not test the gap" >&2
	exit 1
fi
old=$(leader)
restarts=$(kubectl -n epitaxy-system get pod "$old" -o jsonpath='{.status.containerStatuses[0].restartCount}')
node=$cluster-control-plane
cid=$(docker exec "$node" crictl ps -q --name epitaxy-cbom-engine --label "io.kubernetes.pod.name=$old")
pid=$(docker exec "$node" crictl inspect "$cid" | jq .info.pid)
docker exec "$node" kill -9 "$pid"
echo "killed the leader $old (pid $pid) without a handover"
# The killed process restarts in its pod under the same identity, or the other replica takes the Lease.
new_leader() {
	local h r
	h=$(leader)
	r=$(kubectl -n epitaxy-system get pod "$1" -o jsonpath='{.status.containerStatuses[0].restartCount}')
	[ -n "$h" ] && { [ "$h" != "$1" ] || [ "$r" != "$2" ]; } && kubectl -n epitaxy-system logs "$h" >"$dir/leader.log" && grep -q 'hydrated the posture model' "$dir/leader.log"
}
export -f new_leader
wait_for 120 "a new leader process" bash -c "dir=$dir; leader() { kubectl -n epitaxy-system get lease epitaxy-cbom-engine -o jsonpath='{.spec.holderIdentity}'; }; $(declare -f new_leader); new_leader $old $restarts"
new=$(leader)
[ -n "$(kubectl -n envoy-gateway-system get wcs deployment-envoy-sim -o jsonpath='{.metadata.ownerReferences[0].name}')" ] || { echo "the summary lost its owner reference" >&2; exit 1; }
start_envoy X25519
wait_for 90 "downgrade of checkout2 on the new leader" bash -c "metrics $new | grep 'epitaxy_security_downgrade_anomalies_total{' | grep -q 'sa/checkout2\"'"
echo "leader process $old -> $new after a crash flags the downgrade of the mark raised just before it"

step "a signing key rotation from ECDSA to ML-DSA-65 ends with every CBOM verified"
openssl genpkey -algorithm ML-DSA-65 -out "$dir/mldsa.pem"
openssl pkey -in "$dir/mldsa.pem" -pubout -out "$dir/mldsa.pub"
# Sets the public keys and waits until every replica of epitaxy-apiserver loaded them.
trust() { # <number of keys> <file...>
	local n=$1 since
	shift
	since=$(date -u +%Y-%m-%dT%H:%M:%SZ)
	cat "$@" >"$dir/trust.pub"
	kubectl -n epitaxy-system create configmap epitaxy-cbom-signing-pub --from-file=cosign.pub="$dir/trust.pub" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
	wait_for 240 "epitaxy-apiserver loads $n keys" bash -c "for p in \$(kubectl -n epitaxy-system get pods -l app.kubernetes.io/name=epitaxy-apiserver -o name); do
		kubectl -n epitaxy-system logs \$p --since-time=$since | grep 'Loaded CBOM verification keys' | tail -1 | grep -q '\"keys\":$n}' || exit 1; done"
}
verified() { # <status>: every LiveCBOM has it, and there are at least two
	kubectl get livecboms -A -o json | jq -e --arg want "$1" '[.items[].status.conditions[] | select(.type == "Verified") | .status] | length >= 2 and all(. == $want)'
}
export -f verified
references() { kubectl get wcs -A -o json | jq -S '[.items[] | select(.status.latestCbomOciUri) | {(.metadata.name): .status.latestCbomOciUri}] | add'; }
stop_envoy
trust 1 "$dir/mldsa.pub"
wait_for 60 "no CBOM verifies with a key that signed none" verified False
kubectl -n payments get livecbom deployment-payments-api -o jsonpath='{.status.conditions[?(@.type=="Verified")].reason}' | grep -q SignatureNotVerified
trust 2 "$dir/cosign.pub" "$dir/mldsa.pub"
wait_for 60 "every CBOM verifies with the old key" verified True
references >"$dir/before.json"
kubectl -n epitaxy-system create secret generic epitaxy-cbom-signing --from-file=key.pem="$dir/mldsa.pem" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
wait_for 180 "the engine attests every document with the new key" bash -c "metrics $(leader) | grep '^epitaxy_cbom_attestations{signing_key=\"other\"} 0\$' && metrics $(leader) | grep '^epitaxy_cbom_publications_total{result=\"attested_again\"}'"
metrics "$(leader)" | grep -E '^epitaxy_cbom_(attestations|publications)'
trust 1 "$dir/mldsa.pub"
wait_for 60 "every CBOM verifies after the old key is gone" verified True
references >"$dir/after.json"
diff "$dir/before.json" "$dir/after.json" || { echo "the rotation changed a reference" >&2; exit 1; }
kubectl get livecboms -A
echo "every document has an ML-DSA-65 attestation, and no reference changed"

step "a new leader knows the attestations and publishes with the new key"
old=$(leader)
kubectl -n epitaxy-system delete pod "$old" --wait=false >/dev/null
wait_for 120 "a new leader" bash -c "h=\$(kubectl -n epitaxy-system get lease epitaxy-cbom-engine -o jsonpath='{.spec.holderIdentity}'); [ -n \"\$h\" ] && [ \"\$h\" != $old ]"
wait_for 120 "the new leader serves" bash -c "kubectl -n epitaxy-system logs $(leader) >$dir/new.log && grep -q 'hydrated the posture model' $dir/new.log"
wait_for 120 "the new leader finds every attestation" bash -c "metrics $(leader) | grep '^epitaxy_cbom_attestations{signing_key=\"other\"} 0\$'"
metrics "$(leader)" >"$dir/metrics"
if grep -q attested_again "$dir/metrics"; then
	echo "the new leader attested documents that have an attestation of the current key" >&2
	exit 1
fi
start_envoy X25519MLKEM768 spiffe://cluster.local/ns/payments/sa/checkout3
wait_for 180 "an envoy-sim CBOM with the new edge and Verified=True" bash -c "kubectl -n envoy-gateway-system get livecbom deployment-envoy-sim -o json | \
	jq -e '(.status.conditions[] | select(.type == \"Verified\") | .status == \"True\") and ([.bom.components[].properties[]? | select(.value == \"spiffe://cluster.local/ns/payments/sa/checkout3\")] | length == 1)'"
echo "the new leader attests nothing twice and signs a new document with ML-DSA-65"

step "cert-manager CertificateRequest discovery"
jq -r '.bom.components[] | select(.cryptoProperties.assetType == "certificate") | .cryptoProperties.certificateProperties.subjectName' "$dir/lc.json"
echo "PASS"
