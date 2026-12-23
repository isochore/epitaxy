#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Installs kind and helm on an amd64 or arm64 CI runner, at the versions and checksums of the
# Lima template, so CI and the development VM run the same tools.
set -euo pipefail
cd "$(dirname "$0")/.."
arch=$(dpkg --print-architecture)
pin() { sed -n "s/^  $1: //p" hack/lima/dev.yaml; }
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fetch() { # url sha256 file
	curl -fsSLo "$3" "$1"
	echo "$2  $3" | sha256sum -c -
}
fetch "https://github.com/kubernetes-sigs/kind/releases/download/$(pin KIND_VERSION)/kind-linux-$arch" \
	"$(pin "KIND_SHA256_${arch^^}")" "$tmp/kind"
fetch "https://get.helm.sh/helm-$(pin HELM_VERSION)-linux-$arch.tar.gz" "$(pin "HELM_SHA256_${arch^^}")" "$tmp/helm.tgz"
tar -C "$tmp" -xzf "$tmp/helm.tgz"
sudo install -m 0755 "$tmp/kind" "$tmp/linux-$arch/helm" /usr/local/bin/
