#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Both probe DaemonSets in a kind cluster with valence-cbom-engine and valence-apiserver:
# TLS 1.3 servers whose certificates no other tier sees get them into their LiveCBOM only with deep
# discovery, and no connection counts twice. VALENCE_KEEP_KIND=1 keeps the cluster.
# `make test-probe-deep-kind` builds the images and sets the variables.
set -euo pipefail
cd "$(dirname "$0")/../../.."
: "${cluster:?}" "${PROBE_IMAGE:?}" "${PROBE_PEER_IMAGE:?}" "${CBOM_IMAGE:?}"
here=crates/probe/test
export KUBECONFIG=$HOME/.kube/$cluster
APISERVER_IMAGE=valence-apiserver:$cluster
PEERS_IMAGE=valence-cbom-peers:$cluster
nginx=docker.io/library/nginx:1.29-trixie
envoy=docker.io/envoyproxy/envoy:distroless-v1.40.2
node=$cluster-control-plane
dir=$(mktemp -d)
cleanup() {
	status=$?
	if [ $status -ne 0 ]; then
		kubectl get pods -A -o wide || true
		for n in valence-probe valence-probe-deep valence-cbom-engine; do
			kubectl -n valence-system logs -l app.kubernetes.io/name=$n --tail=25 --prefix || true
		done
	fi
	[ -n "${VALENCE_KEEP_KIND:-}" ] || kind delete cluster --name "$cluster" --kubeconfig "$KUBECONFIG" >/dev/null 2>&1 || true
	rm -rf "$dir"
	exit $status
}
trap cleanup EXIT
. crates/cbom/test/lib.sh

build_images
tar -c go.mod go.sum test/probe/peer | docker build -q -t "$PROBE_PEER_IMAGE" -f test/probe/peer/Dockerfile - >/dev/null
docker pull -q $nginx@sha256:1881968aff6f7cdcc4b888c00a11f4ce241ad7ec957e0cb4a9e19e93a3ff87ea >/dev/null
docker pull -q $envoy@sha256:09ca6f2140a61ad8df11779a4a30d52b48433d444466328494f9188c9c35eded >/dev/null
docker tag $nginx@sha256:1881968aff6f7cdcc4b888c00a11f4ce241ad7ec957e0cb4a9e19e93a3ff87ea $nginx
docker tag $envoy@sha256:09ca6f2140a61ad8df11779a4a30d52b48433d444466328494f9188c9c35eded $envoy
create_cluster "$CBOM_IMAGE" "$APISERVER_IMAGE" "$PROBE_IMAGE" "$PROBE_PEER_IMAGE" $nginx $envoy
pki
deploy_engine
docker exec "$node" sh -c 'mountpoint -q /sys/fs/bpf || mount -t bpf bpf /sys/fs/bpf; mkdir -p /var/lib/kubelet/seccomp'
docker cp -q crates/probe/seccomp/. "$node:/var/lib/kubelet/seccomp/"

step "the default probe and TLS 1.3 servers with self-made certificates"
sed "s|image: IMAGE|image: $PROBE_IMAGE|; s|ENGINE|valence-cbom-engine.valence-system.svc:8443|" $here/probe.yaml | kubectl apply -f - >/dev/null
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=edge.example.com \
	-addext basicConstraints=critical,CA:FALSE -keyout "$dir/edge.key" -out "$dir/edge.crt" 2>/dev/null
sed "s|PEER_IMAGE|$PROBE_PEER_IMAGE|" $here/deep-workloads.yaml >"$dir/workloads.yaml"
kubectl create namespace shop >/dev/null
kubectl -n shop create secret tls edge-tls --cert "$dir/edge.crt" --key "$dir/edge.key" >/dev/null
kubectl apply -f "$dir/workloads.yaml" >/dev/null 2>&1
kubectl -n valence-system rollout status daemonset/valence-probe --timeout=180s >/dev/null
for d in valence-e2e/registry valence-system/valence-apiserver shop/web shop/edge shop/counted shop/caller; do
	kubectl -n "${d%/*}" rollout status "deployment/${d#*/}" --timeout=180s >/dev/null
done

bom() { kubectl -n shop get livecbom "deployment-$1" -o json; }
# The certificates of a workload: <source> <role> <name> <first 16 digits of the fingerprint>.
certificates() {
	bom "$1" | jq -r '.bom.components[] | select(.cryptoProperties.assetType == "certificate") |
		(.properties | map({(.name): .value}) | add) as $p |
		[$p["valence:certificate:source"], ($p["valence:certificate:role"] // "own"), .name,
		 .cryptoProperties.certificateProperties.fingerprint.content[0:16]] | join(" ")' | sort
}
tls13() { bom "$1" | jq -e '(.status.conditions[] | select(.type == "Verified") | .status == "True") and any(.bom.components[]; .name == "TLSv1.3")'; }
export -f bom certificates tls13

for w in web edge caller; do wait_for 240 "a verified LiveCBOM of $w with TLS 1.3" tls13 $w; done
for w in web edge caller; do
	c=$(certificates $w)
	[ -z "$c" ] || { echo "$w has a certificate without deep discovery: $c" >&2; exit 1; }
done
echo "the default probe alone shows the TLS 1.3 posture of web, edge and caller, and no certificate"

step "deep discovery beside it"
sed "s|image: IMAGE|image: $PROBE_IMAGE|" $here/deep.yaml | kubectl apply -f - >/dev/null
kubectl -n valence-system rollout status daemonset/valence-probe-deep --timeout=180s >/dev/null
pod=$(kubectl -n valence-system get pods -l app.kubernetes.io/name=valence-probe-deep -o jsonpath='{.items[0].metadata.name}')
cid=$(docker exec "$node" crictl ps -q --label "io.kubernetes.pod.name=$pod")
pid=$(docker exec "$node" crictl inspect "$cid" | jq .info.pid)
docker exec "$node" cat "/proc/$pid/status" >"$dir/status"
# CAP_SYS_PTRACE (19), CAP_PERFMON (38) and CAP_BPF (39).
caps=$(printf '%016x' $((1 << 19 | 1 << 38 | 1 << 39)))
grep -E '^(CapEff|CapPrm|Seccomp|NoNewPrivs):' "$dir/status"
grep -q "^CapEff:.*$caps" "$dir/status" && grep -q "^CapPrm:.*$caps" "$dir/status" && grep -q '^NoNewPrivs:.*1' "$dir/status" && grep -q '^Seccomp:.*2' "$dir/status"

edge=$(openssl x509 -in "$dir/edge.crt" -outform DER | sha256sum | cut -c1-16)
web=$(kubectl -n shop exec deployment/web -c nginx -- openssl x509 -in /tls/tls.crt -outform DER | sha256sum | cut -c1-16)
has() { certificates "$1" | grep -qx "$2"; }
export -f has
wait_for 180 "the certificate that nginx made, from its library" has web "uprobe own web.shop.svc $web"
wait_for 180 "the certificate of Envoy, from its volume" has edge "mount own edge.example.com $edge"
wait_for 180 "the server certificates that the client got" has caller "uprobe peer edge.example.com $edge"
has caller "uprobe peer web.shop.svc $web"
for w in web edge caller; do
	tls13 $w >/dev/null
	echo "$w:"
	certificates $w | sed 's/^/  /'
	[ -z "$(certificates $w | awk '{print $4}' | uniq -d)" ] || { echo "$w has a certificate twice" >&2; exit 1; }
done
for w in web edge; do
	bom $w | jq -e '[.bom.components[] | select(.name == "TLSv1.3") | .cryptoProperties.protocolProperties.relatedCryptographicAssets[] | select(.type == "certificate")] | length > 0' >/dev/null
done
echo "each server posture references the certificate that it serves"

step "no connection counts twice"
kubectl -n shop run burst --image="$PROBE_PEER_IMAGE" --image-pull-policy=Never --restart=Never -- \
	-mode tls-client -insecure -count 25 -addr counted.shop.svc:8443 >/dev/null
kubectl -n shop wait --for=jsonpath='{.status.phase}'=Succeeded pod/burst --timeout=60s >/dev/null
kubectl -n shop logs burst | grep -qx 'ok 25 fail 0'
count() { kubectl -n shop get wcs deployment-counted -o json | jq -e --argjson n "$1" '.status | .handshakesByGroupClass.hybridMLKEM == $n and .kernelGuard.passedNodes == 1'; }
export -f count
wait_for 60 "25 handshakes in the summary of counted" count 25
wait_for 60 "the certificate of counted" has counted "uprobe own edge.example.com $edge"
sleep 20 # one more report of deep discovery
count 25 >/dev/null
kubectl get --raw "/api/v1/namespaces/valence-system/pods/$pod:9090/proxy/metrics" >"$dir/metrics"
if grep -q '^valence_tls_handshakes_total' "$dir/metrics"; then
	echo "deep discovery counts handshakes" >&2
	exit 1
fi
grep -E '^valence_probe_(tls_libraries|discovered_certificates|certificate_files|dropped)' "$dir/metrics"
# The exporter gives the labels in any order.
grep '^valence_probe_tls_libraries{' "$dir/metrics" | grep 'library="boringssl"' | grep 'state="not_instrumentable"' | grep -q ' [1-9]'
if grep '^valence_probe_tls_libraries{' "$dir/metrics" | grep 'state="failed"' | grep ' [1-9]'; then
	echo "a uprobe did not attach" >&2
	exit 1
fi
echo "25 handshakes stay 25 with both DaemonSets, and the kernel guard result stays"

kubectl -n valence-system logs "$pod" >"$dir/deep.log"
if grep -qE 'PRIVATE KEY|eyJ' "$dir/deep.log"; then
	echo "a key or a token is in the log" >&2
	exit 1
fi
grep -c '"level":"ERROR"' "$dir/deep.log" || true
echo "PASS"
