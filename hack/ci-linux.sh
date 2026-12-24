#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Runs a command in a privileged Ubuntu 26.04 container on a Linux CI runner.
# The eBPF suites need OpenSSL 3.5, which Ubuntu 24.04 runners lack. The
# container uses the runner kernel, its cgroup namespace, /dev/kvm and the
# Docker socket for the kernel images of hack/test-kernels.sh.
#
#   hack/ci-linux.sh make test-bpf
set -euo pipefail

IMAGE=ubuntu@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
PKGS="build-essential pkg-config git jq curl ca-certificates sudo clang llvm libelf-dev zlib1g-dev libzstd-dev
	iproute2 nftables ethtool openssl kmod qemu-system-arm qemu-system-x86 libclang-rt-dev docker.io
	openssh-client openssh-server golang-go"

if [ "${1:-}" != --inside ]; then
	# A git worktree keeps its repository outside the work tree.
	git=$(realpath "$(git rev-parse --git-common-dir)")
	exec docker run --rm --privileged --cgroupns=host -v /var/run/docker.sock:/var/run/docker.sock \
		-v "$git:$git" -v "$PWD:$PWD" -w "$PWD" "$IMAGE" "$PWD/hack/ci-linux.sh" --inside "$@"
fi
shift
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
# shellcheck disable=SC2086
apt-get install -y -q --no-install-recommends $PKGS >/dev/null
rust=$(sed -n 's/^channel = "\(.*\)"/\1/p' rust-toolchain.toml)
case $(uname -m) in
x86_64) sum=dd881cd289f588cae10e098b675fe77e2dc66cba7246a2ef2381f33a0f363c13 ;;
aarch64) sum=62688ed6e38d7331725d3d7d6029811188350be85d74f07f6edf22929a8a9125 ;;
esac
curl --proto '=https' --tlsv1.2 -fsSLo /tmp/rustup-init \
	"https://static.rust-lang.org/rustup/archive/1.29.4/$(uname -m)-unknown-linux-gnu/rustup-init"
echo "$sum  /tmp/rustup-init" | sha256sum -c -
chmod +x /tmp/rustup-init
/tmp/rustup-init -y -q --profile minimal --default-toolchain "$rust"
export PATH="$HOME/.cargo/bin:$PATH"
# The packaged Go is older than go.mod asks for; this lets it fetch the right toolchain.
export GOTOOLCHAIN=auto
mountpoint -q /sys/fs/bpf || mount -t bpf bpf /sys/fs/bpf
# The workspace belongs to the runner user; git refuses it to root otherwise.
git config --global --add safe.directory "$PWD"
"$@"
