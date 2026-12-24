#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Records OpenSSL and OpenSSH flights through the recording proxy of gen.
# Run it on Linux (the Lima VM) with OpenSSL 3.5 or later and OpenSSH 9.9 or later.
set -euo pipefail
cd "$(dirname "$0")"
tmp=$(mktemp -d)
trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$tmp"' EXIT
go build -o "$tmp/gen" .
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=server.epitaxy.test \
	-days 3650 -keyout "$tmp/key.pem" -out "$tmp/cert.pem" 2>/dev/null
for p in mldsa65 slh-dsa-sha2-128s; do
	openssl req -x509 -newkey "$p" -nodes -subj "/CN=$p.epitaxy.test/O=Epitaxy test" -days 3650 \
		-keyout "$tmp/$p.key" -out "../certs/$p-openssl.pem" 2>/dev/null
done

# A test connection would use up an s_server accept, so look at the listen table.
wait_port() { until ss -Hltn "sport = :$1" | grep -q .; do sleep 0.1; done; }

# tls NAME SERVER_OPTS CLIENT_OPTS: one recorded s_client connection.
tls() {
	openssl s_server -accept 127.0.0.1:44330 -cert "$tmp/cert.pem" -key "$tmp/key.pem" -naccept 1 -quiet $2 \
		</dev/null >/dev/null 2>&1 &
	wait_port 44330
	"$tmp/gen" proxy 127.0.0.1:44331 127.0.0.1:44330 "$1" &
	local proxy=$!
	wait_port 44331
	sleep 1 | openssl s_client -connect 127.0.0.1:44331 -servername server.epitaxy.test $3 >/dev/null 2>&1 || true
	wait "$proxy"
}

tls openssl-hrr-no-ccs.bin "-groups SecP256r1MLKEM768" "-groups X25519:SecP256r1MLKEM768 -no_middlebox"
tls openssl-mlkem768.bin "-groups MLKEM768" "-groups MLKEM768"

# psk_ke resumption: the first connection gets a ticket, the second one is recorded.
openssl s_server -accept 127.0.0.1:44330 -cert "$tmp/cert.pem" -key "$tmp/key.pem" -naccept 2 -quiet \
	-allow_no_dhe_kex -prefer_no_dhe_kex </dev/null >/dev/null 2>&1 &
wait_port 44330
sleep 1 | openssl s_client -connect 127.0.0.1:44330 -allow_no_dhe_kex -sess_out "$tmp/sess.pem" >/dev/null 2>&1
"$tmp/gen" proxy 127.0.0.1:44331 127.0.0.1:44330 openssl-resume-psk-ke.bin &
proxy=$!
wait_port 44331
sleep 1 | openssl s_client -connect 127.0.0.1:44331 -allow_no_dhe_kex -sess_in "$tmp/sess.pem" >/dev/null 2>&1 || true
wait "$proxy"

# ssh NAME KEX: one recorded connection. Authentication fails after NEWKEYS, which is enough.
ssh-keygen -q -t ed25519 -N '' -f "$tmp/host"
ssh_flight() {
	/usr/sbin/sshd -D -e -p 44332 -o ListenAddress=127.0.0.1 -o HostKey="$tmp/host" -o PidFile=none \
		-o UsePAM=no -o KexAlgorithms="$2" -f /dev/null 2>/dev/null &
	local sshd=$!
	wait_port 44332
	"$tmp/gen" proxy 127.0.0.1:44333 127.0.0.1:44332 "$1" &
	local proxy=$!
	wait_port 44333
	ssh -p 44333 -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
		-o KexAlgorithms="$2" nobody@127.0.0.1 true >/dev/null 2>&1 || true
	wait "$proxy"
	kill "$sshd"
	wait "$sshd" || true
}
ssh_flight ssh-mlkem768x25519.bin mlkem768x25519-sha256
ssh_flight ssh-curve25519.bin curve25519-sha256
