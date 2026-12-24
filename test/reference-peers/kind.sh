#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Creates a kind cluster (Kubernetes 1.37) with cert-manager and the reference CA, runs the
# e2e tests of test/reference-peers and deletes the cluster. make test-reference-peers sets
# the variables.
set -eu
cd "$(dirname "$0")/../.."
: "${REFERENCE_KIND_CLUSTER:?}" "${REFERENCE_CA_IMAGE:?}" "${REFERENCE_PEER_IMAGE:?}" "${CERT_MANAGER_VERSION:?}" "${KIND_NODE_IMAGE:?}" "${EPITAXY_AGENT_CSR:?}"
export KUBECONFIG="$HOME/.kube/$REFERENCE_KIND_CLUSTER" EPITAXY_AGENT_CSR
archive=$(mktemp)
trap 'rm -f "$archive"; kind delete cluster --name "$REFERENCE_KIND_CLUSTER" --kubeconfig "$KUBECONFIG"' EXIT
kind create cluster --name "$REFERENCE_KIND_CLUSTER" --image "$KIND_NODE_IMAGE" --kubeconfig "$KUBECONFIG" --wait 120s
# Archives of one platform: kind load docker-image fails on multi-platform images of the
# containerd image store.
arch=$(docker version --format '{{.Server.Arch}}')
for image in "$REFERENCE_CA_IMAGE" "$REFERENCE_PEER_IMAGE"; do
	docker save --platform "linux/$arch" -o "$archive" "$image"
	kind load image-archive --name "$REFERENCE_KIND_CLUSTER" "$archive"
done
kubectl apply -f "https://github.com/cert-manager/cert-manager/releases/download/$CERT_MANAGER_VERSION/cert-manager.yaml"
# ML-DSA CSRs need the alpha gate in the webhook too, also for an external issuer.
for d in cert-manager cert-manager-webhook; do
	kubectl -n cert-manager patch deployment "$d" --type=json \
		-p '[{"op":"add","path":"/spec/template/spec/containers/0/args/-","value":"--feature-gates=MLDSAPrivateKeys=true"}]'
	kubectl -n cert-manager rollout status deployment/"$d" --timeout=180s
done
# The API server rejects the webhook certificate until cainjector writes the CA.
kubectl wait --for=jsonpath='{.webhooks[0].clientConfig.caBundle}' --timeout=180s \
	mutatingwebhookconfiguration/cert-manager-webhook validatingwebhookconfiguration/cert-manager-webhook
# The Service can still send a call to the webhook pod that the patch replaced.
n=0
until kubectl create --dry-run=server -f - >/dev/null <<'EOF'; do
apiVersion: cert-manager.io/v1
kind: Issuer
metadata: {name: probe, namespace: default}
spec: {selfSigned: {}}
EOF
	n=$((n + 1))
	[ "$n" -lt 30 ] || { echo "the cert-manager webhook does not answer" >&2; exit 1; }
	sleep 2
done
kubectl apply -f test/reference-peers/deploy/reference-ca.yaml
kubectl -n reference-ca rollout status deployment/reference-ca --timeout=120s
cd test/reference-peers && go test -tags kind -count=1 -timeout 20m -v ./e2e
