#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Publishes a CBOM with valence-cbom-engine code to zot (referrers API) and to distribution
# (referrers tag schema), then verifies the attestation with cosign. Runs in the VM.
# Usage: test/registry.sh <cosign binary>
set -euo pipefail
cosign=$1
here=$(cd "$(dirname "$0")" && pwd)
dir=$(mktemp -d)
net=valence-cbom-registry-$$
ctrs=()
cleanup() {
	for c in "${ctrs[@]}"; do docker rm -f "$c" >/dev/null 2>&1 || true; done
	docker network rm "$net" >/dev/null 2>&1 || true
	rm -rf "$dir"
}
trap cleanup EXIT

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=cbom-test-ca \
	-keyout "$dir/ca.key" -out "$dir/ca.crt" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=cbom-registry.test \
	-keyout "$dir/tls.key" -out "$dir/tls.csr" 2>/dev/null
printf 'subjectAltName=DNS:cbom-registry.test,IP:127.0.0.1\n' >"$dir/ext"
openssl x509 -req -in "$dir/tls.csr" -CA "$dir/ca.crt" -CAkey "$dir/ca.key" -CAcreateserial -days 1 \
	-extfile "$dir/ext" -out "$dir/tls.crt" 2>/dev/null
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$dir/key.pem"
openssl pkey -in "$dir/key.pem" -pubout -out "$dir/cosign.pub"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$dir/next.pem"
openssl pkey -in "$dir/next.pem" -pubout -out "$dir/next.pub"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 | openssl pkey -pubout -out "$dir/other.pub"
chmod 0644 "$dir"/*
printf '{"mediaType":"application/vnd.dev.sigstore.trustedroot+json;version=0.1"}' >"$dir/trusted-root.json"
printf '{"distSpecVersion":"1.1.1","storage":{"rootDirectory":"/tmp/zot"},"http":{"address":"0.0.0.0","port":"5000","tls":{"cert":"/tls/tls.crt","key":"/tls/tls.key"}},"log":{"level":"warn"}}' >"$dir/zot.json"
docker network create "$net" >/dev/null

run_registry() {
	local c
	c=$(docker run -d --network "$net" --network-alias cbom-registry.test -p 127.0.0.1::5000 -v "$dir:/tls:ro" "$@")
	ctrs+=("$c")
	current=$c
	port=$(docker port "$c" 5000/tcp | head -1 | sed 's/.*://')
	for _ in $(seq 60); do
		curl -fsS --cacert "$dir/ca.crt" "https://127.0.0.1:$port/v2/" >/dev/null 2>&1 && return
		sleep 0.5
	done
	echo "registry did not start" >&2
	docker logs "$c" >&2
	exit 1
}

verify() {
	docker run --rm --network "$net" --user "$(id -u):$(id -g)" -v "$cosign:/cosign:ro" -v "$dir:/w:ro" -e HOME=/tmp \
		gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5 \
		/cosign verify-attestation "--key=/w/$1" --registry-cacert=/w/ca.crt --trusted-root=/w/trusted-root.json \
		--rekor-threshold=0 --timestamp-threshold=0 --type=cyclonedx "$2"
}

for reg in zot distribution; do
	if [ "$reg" = zot ]; then
		run_registry ghcr.io/project-zot/zot:v2.1.24@sha256:d8e106547699efc16c0267d7ff29efd7b17d93ecfc8c3b4d76437c2a690d9030 serve /tls/zot.json
		api=true
	else
		run_registry -e REGISTRY_HTTP_TLS_CERTIFICATE=/tls/tls.crt -e REGISTRY_HTTP_TLS_KEY=/tls/tls.key \
			registry:3@sha256:5899cc96578f6bebce9d7cf8a910ced5f15b42ca5914544d2552ba8e89cfb92a
		api=false
	fi
	REGISTRY=127.0.0.1:$port REGISTRY_CA=$dir/ca.crt SIGNING_KEY=$dir/key.pem NEXT_KEY=$dir/next.pem OUT=$dir/out-$reg REFERRERS_API=$api \
		cargo test --locked -p cbom --test registry -- --ignored --nocapture
	uri=$(head -1 "$dir/out-$reg" | sed "s|^127.0.0.1:$port/|cbom-registry.test:5000/|")
	if [ "$reg" = distribution ]; then
		digest=${uri#*@}
		curl -fsS --cacert "$dir/ca.crt" -H 'Accept: application/vnd.oci.image.index.v1+json' \
			"https://127.0.0.1:$port/v2/valence/vm/payments/deployment-api/manifests/${digest/:/-}" >"$dir/index.json"
		grep -q application/vnd.dev.sigstore.bundle.v0.3+json "$dir/index.json" || { cat "$dir/index.json"; exit 1; }
		echo "== distribution: the referrers tag lists the bundle"
	fi
	echo "== $reg: cosign verify-attestation $uri"
	verify cosign.pub "$uri" >"$dir/verify.out" 2>&1 || { cat "$dir/verify.out"; exit 1; }
	grep -m1 '^{' "$dir/verify.out" | jq -r .payload | base64 -d | jq -e '.predicateType == "https://cyclonedx.org/bom"' >/dev/null ||
		{ cat "$dir/verify.out"; exit 1; }
	verify next.pub "$uri" >"$dir/verify.out" 2>&1 || { cat "$dir/verify.out"; exit 1; }
	echo "== $reg: cosign accepts the engine attestation, and the one of the next key"
	if verify other.pub "$uri" >/dev/null 2>&1; then
		echo "cosign accepts another key on $reg" >&2
		exit 1
	fi
	echo "== $reg: cosign rejects another key"
	# Both registries answer to the alias cbom-registry.test, so only one may run at a time.
	docker rm -f "$current" >/dev/null
done
echo "registry publication: PASS"
