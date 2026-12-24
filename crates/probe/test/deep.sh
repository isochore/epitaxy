#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Builds the peers and the certificates of the deep discovery tests as the user and runs the
# tests as root. Arguments go to the test binary.
set -euo pipefail
cd "$(dirname "$0")/../../.."
work=$(mktemp -d)
trap 'sudo rm -rf "$work"' EXIT
export CGO_ENABLED=0
go build -o "$work/go-peer" ./test/probe/peer
go build -ldflags='-s -w' -trimpath -o "$work/go-peer-stripped" ./test/probe/peer
go build -buildmode=pie -ldflags='-s -w' -o "$work/go-peer-pie" ./test/probe/peer
# With external linking, the C startup code comes before the Go text.
CGO_ENABLED=1 go build -buildmode=pie -ldflags='-s -w -linkmode=external' -o "$work/go-peer-external" ./test/probe/peer
# The function table finds the same offsets as the symbol table on both architectures.
for arch in amd64 arm64; do
	GOARCH=$arch go build -o "$work/go-peer-$arch" ./test/probe/peer
	GOARCH=$arch go build -ldflags='-s -w' -o "$work/go-peer-$arch-stripped" ./test/probe/peer
done
cargo build --release --locked -p probe --example rustls-peer
cp "${CARGO_TARGET_DIR:-target}/release/examples/rustls-peer" "$work/rustls-peer"
strip -o "$work/rustls-peer-stripped" "$work/rustls-peer"

# <prefix> <algorithm...>: a root, two intermediates and a leaf for server.test.
chain() {
	local p=$1 issuer=
	shift
	for n in root inter1 inter2 leaf; do
		openssl genpkey "$@" -out "$work/$p-$n.key" 2>/dev/null
		openssl req -new -key "$work/$p-$n.key" -subj "/CN=$p-$n" -out "$work/csr" 2>/dev/null
		if [ $n = leaf ]; then
			printf 'subjectAltName=DNS:server.test\nbasicConstraints=critical,CA:FALSE\n' >"$work/ext"
		else
			printf 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n' >"$work/ext"
		fi
		if [ -z "$issuer" ]; then
			openssl x509 -req -in "$work/csr" -key "$work/$p-$n.key" -extfile "$work/ext" -days 2 -out "$work/$p-$n.crt" 2>/dev/null
		else
			openssl x509 -req -in "$work/csr" -CA "$work/$p-$issuer.crt" -CAkey "$work/$p-$issuer.key" \
				-extfile "$work/ext" -days 2 -out "$work/$p-$n.crt" 2>/dev/null
		fi
		issuer=$n
	done
	cat "$work/$p-inter2.crt" "$work/$p-inter1.crt" >"$work/$p-issuers.crt"
	cat "$work/$p-leaf.crt" "$work/$p-issuers.crt" >"$work/$p-chain.crt"
}
chain ec -algorithm EC -pkeyopt ec_paramgen_curve:P-256
chain mldsa -algorithm ML-DSA-87

# nginx reads the certificates as root of its container.
chmod 0755 "$work"

# The Envoy image that Envoy Gateway v1.10.1 pins, nginx with OpenSSL 3.5 on glibc and on musl,
# and Node.js 24 with its static OpenSSL 3.5.
export EPITAXY_WORK=$work
export EPITAXY_ENVOY_IMAGE=docker.io/envoyproxy/envoy:distroless-v1.40.2@sha256:09ca6f2140a61ad8df11779a4a30d52b48433d444466328494f9188c9c35eded
glibc=docker.io/library/nginx:1.29-trixie@sha256:1881968aff6f7cdcc4b888c00a11f4ce241ad7ec957e0cb4a9e19e93a3ff87ea
musl=docker.io/library/nginx:stable-alpine@sha256:83cc137be6094da4a311e2882a048eb15d463ff06250f4c05dd611d27468bdce
export EPITAXY_NGINX_IMAGES="$glibc $musl"
export EPITAXY_NODE_IMAGE=docker.io/library/node:24-trixie-slim@sha256:fc3d17e5f2086c620cceb5410af6a7b1e44e6e3079865fbd991101784c896fe6
for image in "$EPITAXY_ENVOY_IMAGE" $EPITAXY_NGINX_IMAGES "$EPITAXY_NODE_IMAGE"; do docker pull -q "$image" >/dev/null; done
bin=$(cargo test -p probe --test probe-deep --no-run --locked --message-format=json |
	jq -r 'select(.target.name == "probe-deep" and .executable != null) | .executable')
[ $# -gt 0 ] || set -- --skip overhead
sudo --preserve-env=EPITAXY_WORK,EPITAXY_ENVOY_IMAGE,EPITAXY_NGINX_IMAGES,EPITAXY_NODE_IMAGE,EPITAXY_RATE,RUST_LOG "$bin" --ignored --test-threads=1 --nocapture "$@"
