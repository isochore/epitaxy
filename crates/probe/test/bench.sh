#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Measures RSS and CPU of the probe DaemonSet in the kind cluster of the kind test
# (VALENCE_KEEP_KIND=1): idle, at a fixed TLS 1.3 handshake rate, and with handshakes held open.
# Both ends of each connection are on the node, so the probe sees every connection twice.
#   bench.sh [handshakes per second] [seconds] [held connections]
set -euo pipefail
rate=${1:-500} secs=${2:-60} held=${3:-5000}
: "${PROBE_KIND_CLUSTER:=wt-probe-userspace-kind}" "${PROBE_PEER_IMAGE:=valence-probe-peer:wt-probe-userspace}"
export KUBECONFIG="$HOME/.kube/$PROBE_KIND_CLUSTER"
node=$PROBE_KIND_CLUSTER-control-plane ns=probe-bench

kubectl delete namespace "$ns" --ignore-not-found >/dev/null
kubectl create namespace "$ns" >/dev/null
trap 'kubectl delete namespace "$ns" --wait=false >/dev/null' EXIT
work=$(mktemp -d)
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$work/k" -out "$work/c" \
	-subj /CN=bench -addext subjectAltName=DNS:server.test -days 1 2>/dev/null
kubectl -n "$ns" create secret generic tls --from-file=c="$work/c" --from-file=k="$work/k" >/dev/null
rm -rf "$work"

peer() { # name args...
	local name=$1 args
	shift
	args=$(printf '"%s",' "$@")
	kubectl -n "$ns" run "$name" --image "$PROBE_PEER_IMAGE" --image-pull-policy=Never --restart=Never --overrides "$(cat <<JSON
{"spec":{"containers":[{"name":"$name","image":"$PROBE_PEER_IMAGE","imagePullPolicy":"Never","args":[${args%,}],
 "volumeMounts":[{"name":"tls","mountPath":"/tls"}]}],"volumes":[{"name":"tls","secret":{"secretName":"tls"}}]}}
JSON
	)" >/dev/null
}
ip() { kubectl -n "$ns" get pod "$1" -o 'jsonpath={.status.podIP}'; }
pid=$(docker exec "$node" sh -c 'grep -lx valence-probe /proc/[0-9]*/comm' | head -1 | cut -d/ -f3)
probe_ip=$(kubectl -n valence-system get pod -l app.kubernetes.io/name=valence-probe -o 'jsonpath={.items[0].status.podIP}')
ticks() { docker exec "$node" cut -d' ' -f14,15 "/proc/$pid/stat" | tr ' ' + | xargs -I{} sh -c 'echo $(({}))'; }
rss() { docker exec "$node" awk '/VmRSS|VmHWM/ {printf "%s %.1f MiB  ", $1, $2 / 1024}' "/proc/$pid/status"; }
count() { docker exec "$node" curl -s "http://$probe_ip:9090/metrics" | awk '/^valence_tls_handshakes_total/ {n += $NF} END {print n + 0}'; }
measure() { # label seconds
	local t0 c0 h0
	c0=$(ticks) h0=$(count) t0=$(date +%s%N)
	sleep "$2"
	awk -v l="$1" -v c=$(($(ticks) - c0)) -v h=$(($(count) - h0)) -v ns=$(($(date +%s%N) - t0)) -v r="$(rss)" -v hz="$(getconf CLK_TCK)" \
		'BEGIN {s = ns / 1e9; printf "%-22s CPU %5.1f%% of one core  %6.0f handshakes/s seen  %s\n", l, 100 * c / hz / s, h / s, r}'
}

peer server -mode tls-server -addr :8443 -cert /tls/c -key /tls/k
kubectl -n "$ns" wait pod/server --for=condition=Ready --timeout=60s >/dev/null
measure idle 15
peer load -mode tls-client -addr "$(ip server):8443" -ca /tls/c -rate "$rate" -duration "$((secs + 10))s"
sleep 5
measure "rate $rate/s" "$secs"
kubectl -n "$ns" wait pod/load --for=jsonpath='{.status.phase}'=Succeeded --timeout=60s >/dev/null
kubectl -n "$ns" logs load
peer hold -mode hold -addr "$(ip server):8443" -count "$held" -duration 45s
until kubectl -n "$ns" logs hold 2>/dev/null | grep holding; do sleep 1; done
measure "$held connections held" 10
docker exec "$node" curl -s "http://$probe_ip:9090/metrics" | grep -E '^valence_probe_(dropped|ringbuf|parser)' || true
