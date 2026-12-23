#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Measures the cost of the cgroup_skb programs on bulk TCP traffic of sockets
# that are not TLS (TCP skb of a socket without storage).
# Two network namespaces joined by veth run iperf3 in a test cgroup with the
# probe attached. The kernel program statistics give the mean ns per run.
#
#   hack/bench-skb.sh [seconds]
#
# VALENCE_PROBE names a built probe binary; without it the script builds one.#
# Needs root (through sudo), iperf3, jq and bpftool. Run it on an idle host;
# kernel.bpf_stats_enabled is a global switch and is set back afterwards.
set -euo pipefail
cd "$(dirname "$0")/.."

secs=${1:-10}
name=wt-probe-kernel-bench
cg=/sys/fs/cgroup/valence-$name
pins=/sys/fs/bpf/valence-$name
sudo=sudo
[ "$(id -u)" != 0 ] || sudo=

probe=${VALENCE_PROBE:-$(cargo build -p probe --bin valence-probe --locked --message-format=json |
	jq -r 'select(.executable != null) | .executable')}
stats=$(sysctl -n kernel.bpf_stats_enabled)
cleanup() {
	set +e
	$sudo sysctl -qw kernel.bpf_stats_enabled="$stats"
	[ -z "${pid:-}" ] || $sudo kill -INT "$pid"
	wait 2>/dev/null
	$sudo ip netns del $name-a 2>/dev/null
	$sudo ip netns del $name-b 2>/dev/null
	$sudo rmdir "$cg" 2>/dev/null
}
trap cleanup EXIT

$sudo ip netns add $name-a
$sudo ip netns add $name-b
$sudo ip link add vpkb0 netns $name-a type veth peer name vpkb1 netns $name-b
$sudo ip -n $name-a addr add 10.232.0.1/24 dev vpkb0
$sudo ip -n $name-b addr add 10.232.0.2/24 dev vpkb1
$sudo ip -n $name-a -6 addr add fd00:232::1/64 dev vpkb0 nodad
$sudo ip -n $name-b -6 addr add fd00:232::2/64 dev vpkb1 nodad
for ns in a b; do
	$sudo ip -n $name-$ns link set lo up
done
$sudo ip -n $name-a link set vpkb0 up
$sudo ip -n $name-b link set vpkb1 up
$sudo mkdir -p "$cg"

$sudo "$probe" --cgroup "$cg" --bpffs "$pins" --detach >/dev/null 2>&1 &
pid=$!
until $sudo test -e "$pins/links/valence_sockops"; do sleep 0.1; done
$sudo sysctl -qw kernel.bpf_stats_enabled=1

# bpftool 7.8 can exit 255 after it prints valid JSON, so jq judges the output.
prog_id() { { $sudo bpftool link show pinned "$pins/links/$1" -j || true; } | jq -e .prog_id; }
counts() { { $sudo bpftool prog show id "$1" -j || true; } | jq -er '"\(.run_time_ns // 0) \(.run_cnt // 0)"'; }
# Join the cgroup before ip netns exec, which mounts a sysfs without the cgroup tree.
in_cg() { $sudo sh -c "echo \$\$ > $cg/cgroup.procs && exec ip netns exec $1 ${*:2}"; }

serve() {
	in_cg $name-a iperf3 -s -D -1 -p 5201 >/dev/null
	until $sudo ip netns exec $name-a ss -Hltn 'sport = :5201' | grep -q .; do sleep 0.1; done
}

ing=$(prog_id valence_skb_ingress)
eg=$(prog_id valence_skb_egress)
for fam in 4 6; do
	addr=10.232.0.1
	[ $fam = 4 ] || addr=fd00:232::1
	serve
	read -r it ic <<<"$(counts "$ing")"
	read -r et ec <<<"$(counts "$eg")"
	in_cg $name-b iperf3 -c $addr -p 5201 -t "$secs" -J >/tmp/valence-bench-$$.json
	read -r it2 ic2 <<<"$(counts "$ing")"
	read -r et2 ec2 <<<"$(counts "$eg")"
	gbps=$(jq '.end.sum_received.bits_per_second / 1e9 * 100 | floor / 100' /tmp/valence-bench-$$.json)
	rm -f /tmp/valence-bench-$$.json
	echo "ipv$fam: $gbps Gbit/s; ingress $(( (it2 - it) / (ic2 - ic) )) ns/run over $((ic2 - ic)) runs;" \
		"egress $(( (et2 - et) / (ec2 - ec) )) ns/run over $((ec2 - ec)) runs"
done
