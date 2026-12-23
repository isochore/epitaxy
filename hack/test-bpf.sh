#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Runs the eBPF suites on this Linux host:
# the BPF_PROG_TEST_RUN unit tests, the real-socket integration tests and the
# replay of the recorded flights through the user-space build of the cursor.
# The tests need root; the script uses sudo unless it runs as root. An
# argument filters test names.
set -euo pipefail
cd "$(dirname "$0")/.."
sudo=sudo
[ "$(id -u)" != 0 ] || sudo=

bins=$(cargo test -p probe --test bpf-unit --test bpf-net --no-run --locked --message-format=json)
unit=$(jq -r 'select(.target.name == "bpf-unit" and .executable != null) | .executable' <<<"$bins")
net=$(jq -r 'select(.target.name == "bpf-net" and .executable != null) | .executable' <<<"$bins")
work=$(mktemp -d)
trap '$sudo rm -rf "$work"' EXIT

$sudo "$unit" "$@"
$sudo env VALENCE_FLIGHTS="$work/flights" "$net" "$@"

cc=${CC_FUZZ:-clang}
"$cc" -std=gnu11 -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined -fno-sanitize-recover=all \
	-Ibpf test/bpf/fuzz_tls.c -o "$work/fuzz_replay"
if [ -z "${1:-}" ]; then
	"$work/fuzz_replay" "$work"/flights/*
fi
