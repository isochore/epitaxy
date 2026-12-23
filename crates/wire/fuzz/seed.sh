#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copies the fixtures into the seed corpus of one fuzz target.
set -eu
cd "$(dirname "$0")"
data=../testdata
out=corpus/$1
mkdir -p "$out"
case $1 in
tls_chunks) cp "$data"/tls1*.bin "$data"/openssl-*.bin "$out" ;;
ssh_stream) cp "$data"/ssh-*.bin "$out" ;;
quic_datagrams) cp "$data"/quic-*.bin "$out" ;;
x509)
	cp "$data"/certs/*.pem "$out"
	for f in "$data"/certs/*.pem; do
		awk -v out="$out/$(basename "$f" .pem)" \
			'/-----BEGIN/ { n++; next } /-----END/ { next } { print > (out "-" n ".b64") }' "$f"
	done
	for b in "$out"/*.b64; do
		base64 -d <"$b" >"${b%.b64}.der"
		rm "$b"
	done
	;;
*) echo "unknown target $1" >&2; exit 1 ;;
esac
