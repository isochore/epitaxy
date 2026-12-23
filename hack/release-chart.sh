#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Packages the Helm chart of a release: the images come from <repository> and are pinned by the
# digests in <digest-dir>, one file index-<image> for each image.
#
#   hack/release-chart.sh <repository> <version> <digest-dir> <out-dir>
set -euo pipefail
cd "$(dirname "$0")/.."
repository=$1 version=$2 digests=$3 out=$4
chart=$(mktemp -d)
trap 'rm -rf "$chart"' EXIT
cp -R charts/valence/. "$chart"
REGISTRY=$repository yq -i '.image.registry = strenv(REGISTRY)' "$chart/values.yaml"
for c in operator:operator apiserver:apiserver engine:cbom-engine agent:credential-agent probe:probe; do
	digest=$(cat "$digests/index-${c#*:}")
	[[ $digest =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "no digest for ${c#*:}" >&2; exit 1; }
	DIGEST=$digest yq -i ".${c%%:*}.digest = strenv(DIGEST)" "$chart/values.yaml"
done
helm package "$chart" --version "$version" --app-version "$version" --destination "$out"
