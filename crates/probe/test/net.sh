#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Builds the Go peer and the probe-net test as the user and runs the test as root,
# because it creates network namespaces, cgroups and BPF pins. Arguments filter cases.
set -euo pipefail
cd "$(dirname "$0")/../../.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
go build -o "$work/gopeer" ./test/probe/peer
bin=$(cargo test -p probe --test probe-net --no-run --locked --message-format=json |
	jq -r 'select(.target.name == "probe-net" and .executable != null) | .executable')
sudo VALENCE_GOPEER="$work/gopeer" RUST_LOG="${RUST_LOG:-warn}" "$bin" "$@"
