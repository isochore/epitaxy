#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Pushes the images that `make e2e-images` built, and records the Helm values with their digests and
# the peer image in bin/, so the tests always run the images of this build.
#
#   hack/e2e-images.sh <registry> <tag>
set -euo pipefail
cd "$(dirname "$0")/.."
registry=$1 tag=$2
mkdir -p bin
digest() {
	docker push -q "$registry/$1:$tag" >/dev/null
	docker image inspect "$registry/$1:$tag" --format '{{range .RepoDigests}}{{println .}}{{end}}' | sed -n "s|^$registry/$1@||p" | head -1
}
{
	echo "image: {registry: $registry}"
	for c in operator:valence-operator apiserver:valence-apiserver engine:valence-cbom-engine agent:valence-credential-agent probe:valence-probe; do
		echo "${c%%:*}: {digest: $(digest "${c#*:}")}"
	done
} >bin/e2e-images.yaml
echo "$registry/valence-e2e-peer@$(digest valence-e2e-peer)" >bin/e2e-peer-image
