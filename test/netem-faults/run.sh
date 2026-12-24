#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Runs the fault suite. Its three parts run at the same time:
#
#   net      network faults between real peers, with the whole probe (as root)
#   attacks  attacks on the prefix quota and the breaker
#   drain    session ticket keys that drain over a fleet of Envoy proxies (as root, with Docker)
#
#   run.sh [part[:case]]      for example: run.sh net:pmtu, run.sh attacks:TestScannerNoise
set -euo pipefail
cd "$(dirname "$0")/../.."
part=${1:-all}
case=
if [[ $part == *:* ]]; then case=${part#*:} part=${part%%:*}; fi
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

net() {
	sudo EPITAXY_GOPEER="$work/gopeer" RUST_LOG="${RUST_LOG:-warn}" "$net" ${case:+"$case"}
}
attacks() {
	EPITAXY_ATTACK_TRAFFIC=$traffic go test -tags faults -count=1 -timeout 20m ${case:+-run "$case"} ./test/netem-faults
}
drain() {
	crates/credential-agent/test/root-test.sh --test envoy -- --ignored --nocapture resumption_falls
}

case $part in all) parts="net attacks drain" ;; net | attacks | drain) parts=$part ;; *) echo "unknown part $part" >&2; exit 2 ;; esac
# Build one after the other: cargo has one lock.
if [[ $parts == *net* ]]; then
	go build -o "$work/gopeer" ./test/probe/peer
	net=$(cargo test -p probe --test faults-net --no-run --locked --message-format=json-render-diagnostics |
		jq -r 'select(.target.name == "faults-net" and .executable != null) | .executable')
fi
if [[ $parts == *attacks* ]]; then
	traffic=$(cargo build --release --locked -p probe --example attack-traffic --message-format=json-render-diagnostics |
		jq -r 'select(.target.name == "attack-traffic" and .executable != null) | .executable')
fi
if [[ $parts == *drain* ]]; then cargo test --locked -p credential-agent --test envoy --no-run; fi

declare -A pid
for p in $parts; do $p >"$work/$p.log" 2>&1 & pid[$p]=$!; done
rc=0
for p in $parts; do
	if wait "${pid[$p]}"; then r=PASS; else r=FAIL rc=1; fi
	echo "== $p: $r"
	cat "$work/$p.log"
done
exit $rc
