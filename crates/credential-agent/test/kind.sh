#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Creates the kind cluster of the agent tests when it does not exist, loads the images and runs
# the kind tests. `make test-agent-kind` sets the variables.
set -eu
cd "$(dirname "$0")/../../.."
: "${AGENT_KIND_CLUSTER:?}" "${AGENT_IMAGE:?}" "${BUSYBOX_IMAGE:?}" "${CERT_MANAGER_VERSION:?}"
export KUBECONFIG="$HOME/.kube/$AGENT_KIND_CLUSTER" KIND_NODE="$AGENT_KIND_CLUSTER-control-plane"
if ! kind get clusters | grep -qx "$AGENT_KIND_CLUSTER"; then
	kind create cluster --name "$AGENT_KIND_CLUSTER" --config crates/credential-agent/test/kind.yaml --kubeconfig "$KUBECONFIG"
fi
# Archives of one platform: kind load docker-image fails on multi-platform images of the
# containerd image store.
arch=$(docker version --format '{{.Server.Arch}}')
archive=$(mktemp)
trap 'rm -f "$archive"' EXIT
for image in "$AGENT_IMAGE" "$BUSYBOX_IMAGE"; do
	case "$image" in "$AGENT_IMAGE") ;; *) docker pull -q "$image" >/dev/null ;; esac
	docker save --platform "linux/$arch" -o "$archive" "$image"
	kind load image-archive --name "$AGENT_KIND_CLUSTER" "$archive"
done
cargo test --locked -p proto --test channel -- --ignored
crates/credential-agent/test/root-test.sh --test kind --test certmanager -- --ignored --nocapture --test-threads=1
