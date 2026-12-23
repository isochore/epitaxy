#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Runs the interop matrix: unpacks the pinned images, builds the peers as the user and runs the
# cells as root. Arguments: a filter on the cell name, -v for the output of the peers, -update to
# write the measured results to support.json.
set -euo pipefail
cd "$(dirname "$0")/../.."
cache=${VALENCE_INTEROP_CACHE:-$HOME/.cache/valence/interop}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# One directory per digest, and a link per peer.
unpack() {
	local image=$1 dir=$cache/${1##*:} id
	if [ ! -f "$dir/ok" ]; then
		sudo rm -rf "$dir" && mkdir -p "$dir/root"
		docker pull -q "$image" >&2
		id=$(docker create "$image" none)
		docker export "$id" | sudo tar -x -C "$dir/root"
		docker rm "$id" >/dev/null
		sudo mkdir -p "$dir/root/"{mnt,dev,proc,tmp}
		touch "$dir/ok"
	fi
}
images=$(jq -r '.peers[] | select(.image) | "\(.id) \(.image)"' test/interop-matrix/support.json)
for image in $(cut -d' ' -f2 <<<"$images" | sort -u); do unpack "$image" & done
wait
while read -r id image; do ln -s "$cache/${image##*:}/root" "$work/$id"; done <<<"$images"

go build -o "$work/gopeer" ./test/interop-matrix/peers/gopeer &
sudo cp test/interop-matrix/peers/Peer.java "$work/jdk11/tmp/"
sudo chroot "$work/jdk11" /opt/java/openjdk/bin/javac -d /tmp /tmp/Peer.java
cp "$work/jdk11/tmp/Peer.class" "$work/"
bin=$(cargo test -p probe --test interop --no-run --locked --message-format=json-render-diagnostics |
	jq -r 'select(.target.name == "interop" and .executable != null) | .executable')
wait
sudo VALENCE_GOPEER="$work/gopeer" VALENCE_IMAGES="$work" RUST_LOG="${RUST_LOG:-warn}" \
	PATH="/opt/java/openjdk/bin:$PATH" "$bin" "$@"
