#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Creates the kind cluster of the probe test, prepares the node, loads the images, runs
# the kind test and deletes the cluster. VALENCE_KEEP_KIND=1 keeps the cluster.
# `make test-probe-kind` sets the variables.
set -eu
cd "$(dirname "$0")/../../.."
: "${PROBE_KIND_CLUSTER:?}" "${PROBE_IMAGE:?}" "${PROBE_PEER_IMAGE:?}" "${AGENT_IMAGE:?}"
export KUBECONFIG="$HOME/.kube/$PROBE_KIND_CLUSTER" KIND_NODE="$PROBE_KIND_CLUSTER-control-plane"
export PROBE_IMAGE PROBE_PEER_IMAGE AGENT_IMAGE
cleanup() {
	rm -f "$archive"
	if [ -z "${VALENCE_KEEP_KIND:-}" ]; then
		kind delete cluster --name "$PROBE_KIND_CLUSTER"
		rm -f "$KUBECONFIG"
	fi
}
archive=$(mktemp)
trap cleanup EXIT
if ! kind get clusters | grep -qx "$PROBE_KIND_CLUSTER"; then
	kind create cluster --name "$PROBE_KIND_CLUSTER" --config crates/probe/test/kind.yaml --kubeconfig "$KUBECONFIG" --wait 120s
fi
tar -c go.mod go.sum test/probe/peer | docker build -q -t "$PROBE_PEER_IMAGE" -f test/probe/peer/Dockerfile - >/dev/null
# Archives of one platform: kind load docker-image fails on multi-platform images of the
# containerd image store.
arch=$(docker version --format '{{.Server.Arch}}')
for image in "$PROBE_IMAGE" "$PROBE_PEER_IMAGE" "$AGENT_IMAGE"; do
	docker save --platform "linux/$arch" -o "$archive" "$image"
	kind load image-archive --name "$PROBE_KIND_CLUSTER" "$archive"
done
# A kind node has no bpffs; a host with systemd mounts it at boot.
docker exec "$KIND_NODE" sh -c 'mountpoint -q /sys/fs/bpf || mount -t bpf bpf /sys/fs/bpf'
docker exec "$KIND_NODE" mkdir -p /var/lib/kubelet/seccomp
docker cp crates/probe/seccomp/valence-probe.json "$KIND_NODE:/var/lib/kubelet/seccomp/valence-probe.json"
kubectl apply -f config/crd/valence.isochore.github.io_cryptomigrationpolicies.yaml
kubectl wait --for=condition=Established crd/cryptomigrationpolicies.valence.isochore.github.io --timeout=60s
cargo test --locked -p probe --test probe-kind -- --ignored --nocapture
