#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Measures the performance targets and writes test/bench/results.json. Arguments select parts:
# parse, datapath, application, fuse, rollback, memory, uprobes. The default is all of them.
#
# datapath and application run in a KVM guest with Linux 6.6 (hack/test-kernels.sh), because a
# virtual machine that traps reads of the counter, such as Lima on macOS, adds about 2 us to each
# run of a BPF program. The other parts run on this host. Use an idle machine: the result holds
# the load average at the start, and the script refuses to start above BENCH_MAX_LOAD (default 1).
set -euo pipefail
cd "$(dirname "$0")/../.."
out=test/bench/results.json
[ $# -gt 0 ] || set -- parse datapath application fuse rollback memory uprobes
kernel=${BENCH_KERNEL:-6.6}

# Compile before the load check.
bin=$(cargo bench -p probe --bench measure --no-run --locked --message-format=json-render-diagnostics |
	jq -r 'select(.target.name == "measure" and .executable != null) | .executable')
mkdir -p bin
go build -o bin/bench-peer ./test/probe/peer
load=$(cut -d' ' -f1 /proc/loadavg)
awk -v l="$load" -v m="${BENCH_MAX_LOAD:-1}" 'BEGIN {exit l > m}' ||
	{ echo "the load average is $load: wait for a quiet machine or set BENCH_MAX_LOAD" >&2; exit 1; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
[ -f "$out" ] || echo '{"results":{}}' >"$out"
# record <part> <environment>: stores the lines "RESULT <name> <JSON>" of stdin.
record() {
	sed -n 's/^\(\[[^]]*\] \)\{0,1\}RESULT //p' >"$work/lines"
	[ -s "$work/lines" ] || { echo "$1: no result" >&2; return 1; }
	cat "$work/lines"
	jq -Rn --arg part "$1" --arg env "$2" --arg load "$load" --arg date "$(date -u +%FT%TZ)" --slurpfile old "$out" '
		reduce (inputs | capture("^(?<name>[^ ]+) (?<value>.*)$")) as $r (
			$old[0] | .results[$part] = {environment: $env, date: $date, load_average: ($load | tonumber)};
			.results[$part][$r.name] = ($r.value | fromjson))' <"$work/lines" >"$work/new"
	mv "$work/new" "$out"
}
host="Linux $(uname -r), $(uname -m), $(nproc) CPUs, $(systemd-detect-virt || true)"
guest="Linux $kernel, $(uname -m), 2 CPUs, KVM guest on $host"
in_guest() {
	hack/test-kernels.sh -k "$kernel" -- env VALENCE_GOPEER="$PWD/bin/bench-peer" "$bin" "$1" | tee "$work/log"
	grep -q ': PASS$' "$work/log"
}

for part in "$@"; do
	echo "== $part"
	case $part in
	parse) "$bin" parse | record parse "$host" ;;
	datapath | application)
		in_guest "$part" >"$work/guest" || { cat "$work/guest"; exit 1; }
		record "$part" "$guest" <"$work/guest" ;;
	fuse) # Five trips of a real agent in front of a real Envoy.
		crates/credential-agent/test/root-test.sh --test envoy -- --ignored --nocapture envoy_serves >"$work/fuse" ||
			{ cat "$work/fuse"; exit 1; }
		sed -n 's/^trip to fallback handshake: min \(.*\) median \(.*\) max \(.*\)$/RESULT trip_to_first_fallback_handshake {"samples":5,"min":"\1","p50":"\2","max":"\3"}/p' \
			"$work/fuse" | record fuse "$host" ;;
	rollback) VALENCE_ROLLBACK_ROUNDS=50 KUBEBUILDER_ASSETS=$(go tool -modfile=hack/tools/go.mod setup-envtest use "$ENVTEST_K8S_VERSION" --bin-dir "$PWD/bin" -p path) \
		go test -count=1 -run TestRollbackLatency -v ./internal/rollout | sed -n 's/^.*RESULT/RESULT/p' | record rollback "$host" ;;
	memory) # The DaemonSet in kind, with 10,000 TLS handshakes that wait for the client.
		VALENCE_KEEP_KIND=1 make test-probe-kind >"$work/kind" 2>&1 || { tail -50 "$work/kind"; exit 1; }
		crates/probe/test/bench.sh 500 30 10000 | tee "$work/memory"
		kind delete cluster --name wt-probe-userspace-kind
		sed -nE 's/^(idle|rate|[0-9]+ connections held)[^C]*CPU +([0-9.]+)% of one core +([0-9]+) handshakes.*Vm(HWM|RSS):? +([0-9.]+) MiB.*Vm(HWM|RSS):? +([0-9.]+) MiB.*$/\1|\2|\3|\5|\7/p' "$work/memory" |
			awk -F'|' '{gsub(/ /, "_", $1); m = $4 > $5 ? $4 : $5; printf "RESULT %s {\"cpu_percent_of_one_core\":%s,\"handshakes_per_second\":%s,\"peak_rss_mib\":%s}\n", $1, $2, $3, m}' |
			record memory "$host" ;;
	uprobes) crates/probe/test/deep.sh overhead | tee "$work/uprobes" | grep -v '^$' >/dev/null
		sed -n 's/^.*RESULT/RESULT/p' "$work/uprobes" | record uprobes "$host" ;;
	*) echo "unknown part $part" >&2; exit 2 ;;
	esac
done
