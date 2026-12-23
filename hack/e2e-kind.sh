#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Creates or deletes the kind cluster of `make e2e` and its image registry. `up` does nothing for a
# part that exists. The registry is localhost:$PORT for docker and for the nodes.
#
#   hack/e2e-kind.sh up|down <cluster> <kubeconfig>
set -euo pipefail
cd "$(dirname "$0")/.."
cmd=$1 cluster=$2 kubeconfig=$3
registry=$cluster-registry
port=${E2E_REGISTRY_PORT:-5001}
image=registry:3@sha256:5899cc96578f6bebce9d7cf8a910ced5f15b42ca5914544d2552ba8e89cfb92a

if [ "$cmd" = down ]; then
	kind delete cluster --name "$cluster" --kubeconfig "$kubeconfig"
	docker rm -f "$registry" >/dev/null 2>&1 || true
	exit
fi
[ -n "$(docker ps -q -f "name=^$registry$")" ] || docker run -d --restart=always -p "127.0.0.1:$port:5000" --name "$registry" "$image" >/dev/null
if ! kind get clusters 2>/dev/null | grep -qx "$cluster"; then
	kind create cluster --name "$cluster" --config hack/e2e-kind.yaml --image "${KIND_NODE_IMAGE:?}" --kubeconfig "$kubeconfig" --wait 180s
fi
docker network connect kind "$registry" 2>/dev/null || true
for node in $(kind get nodes --name "$cluster"); do
	# A kind node has no bpffs; systemd mounts it at boot on a real node.
	docker exec -i "$node" sh -c "mountpoint -q /sys/fs/bpf || mount -t bpf bpf /sys/fs/bpf
		mkdir -p /etc/containerd/certs.d/localhost:$port && cat >/etc/containerd/certs.d/localhost:$port/hosts.toml" <<EOF
[host."http://$registry:5000"]
EOF
done
