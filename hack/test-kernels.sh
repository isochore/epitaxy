#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Runs a command as root on each kernel of the test matrix.
#
#   hack/test-kernels.sh [-k "5.15 6.1"] -- <command...>
#
# Each kernel boots in QEMU with the host root file system as a read-only 9p
# root, so the command sees the repository and the cargo target directory at
# their host paths. The guest mounts proc, sysfs, devtmpfs, tmpfs on /tmp and
# /run, bpffs and cgroup v2, and sets lo up. KVM is used when /dev/kvm is
# writable; otherwise QEMU emulates the CPU (TCG), which is slow.
#
# The kernels are little-vm-helper images (quay.io/lvh-images/kernel-images),
# pinned by the digest of their multi-arch index. Docker pulls the image for
# the host architecture. Kernel files are cached in $VALENCE_KERNEL_CACHE.
set -euo pipefail

# Guest side: the kernel starts bash with this script as init and VALENCE_GUEST=1.
# The script is not the init itself, because the uutils coreutils of Ubuntu
# 26.04 (env in the shebang) do not run before /proc is mounted.
if [ "${VALENCE_GUEST:-}" = 1 ]; then
	export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin HOME=/root
	mount -t proc proc /proc
	mount -t sysfs sysfs /sys
	mountpoint -q /dev || mount -t devtmpfs devtmpfs /dev
	mount -t tmpfs tmpfs /tmp
	mount -t tmpfs tmpfs /run
	mount -t bpf bpf /sys/fs/bpf
	mount -t cgroup2 cgroup2 /sys/fs/cgroup
	mount -t 9p -o trans=virtio,version=9p2000.L,msize=1048576 out /mnt
	ip link set lo up
	rc=0
	(cd "$(cat /mnt/pwd)" && bash /mnt/cmd) >/mnt/log 2>&1 || rc=$?
	echo "$rc" >/mnt/rc
	sync
	echo o >/proc/sysrq-trigger
	exit 0 # init exits: the kernel panics, panic=-1 reboots and QEMU exits.
fi

# version, then the index digest of quay.io/lvh-images/kernel-images:<version>-20261215.093431.
IMAGES="
5.15 sha256:79e0b5e950e1aac9a302e505868a47c4cccb89590b394647b4112f546ca4e336
6.1 sha256:5b667a7ebc12c66c0a7f5d71f06c62bb2f788cb18fc101d1c067cfb922a5fe2d
6.6 sha256:b4b5b2beb9ac9786683aa1d103d914de95fe803f55d190f4fd91cb3495dcb7cc
6.12 sha256:c9cc7dd41b71b2c9428341a9e4981c1b43ff5c4a68b5ca9de70066dad888bacf
6.18 sha256:5d2cd7088bc40ae2e589a21d8704879bdad3cd1f7fa95feddc25cd4e7c2b7d0c
7.2 sha256:2a2ef3217a9e7f889dfc5c02af9a60eecbbc01f50e8ab9553dc2002fbc239782
"
REPO=quay.io/lvh-images/kernel-images
CACHE=${VALENCE_KERNEL_CACHE:-$HOME/.cache/valence/kernels}

usage() { echo "usage: $0 [-k \"<versions>\"] -- <command...>" >&2; exit 2; }
kernels=$(awk 'NF {print $1}' <<<"$IMAGES")
while [ $# -gt 0 ]; do
	case $1 in
	-k) kernels=$2; shift 2 ;;
	--) shift; break ;;
	*) usage ;;
	esac
done
[ $# -gt 0 ] || usage

case $(uname -m) in
# Nested KVM in the Lima VM delivers no PCI MSI interrupts, so arm64 uses virtio-mmio.
aarch64) qemu=(qemu-system-aarch64 -M virt) console=ttyAMA0 p9=virtio-9p-device ;;
x86_64) qemu=(qemu-system-x86_64 -M pc) console=ttyS0 p9=virtio-9p-pci ;;
*) echo "unsupported host architecture $(uname -m)" >&2; exit 1 ;;
esac
if [ -w /dev/kvm ]; then
	qemu+=(-accel kvm -cpu host) accel=kvm timeout=900
else
	qemu+=(-accel tcg -cpu max) accel=tcg timeout=5400
fi

# fetch <version> <digest>: prints the path of the cached kernel image.
fetch() {
	local dir=$CACHE/$1-${2#sha256:} id
	if [ ! -f "$dir/ok" ]; then
		rm -rf "$dir" && mkdir -p "$dir"
		docker pull -q "$REPO@$2" >&2
		id=$(docker create "$REPO@$2" /none)
		docker export "$id" | tar -x -C "$dir" --wildcards "data/kernels/$1/boot/vmlinuz-*"
		docker rm "$id" >/dev/null
		touch "$dir/ok"
	fi
	ls "$dir"/data/kernels/"$1"/boot/vmlinuz-*
}

fail=0
for v in $kernels; do
	digest=$(awk -v v="$v" '$1 == v {print $2}' <<<"$IMAGES")
	if [ -z "$digest" ]; then
		echo "kernel $v: SKIP(no pinned image)"
		continue
	fi
	if ! image=$(fetch "$v" "$digest"); then
		echo "kernel $v: SKIP(image fetch failed)"
		continue
	fi
	run=$(mktemp -d "${TMPDIR:-/tmp}/valence-kernel-$v.XXXXXX")
	printf '%q ' "$@" >"$run/cmd"
	pwd >"$run/pwd"
	timeout "$timeout" "${qemu[@]}" -m 2G -smp 2 -nographic -no-reboot -nic none \
		-kernel "$image" \
		-append "console=$console root=/dev/root rootfstype=9p rootflags=trans=virtio,version=9p2000.L,msize=1048576,cache=loose ro oops=panic panic=-1 VALENCE_GUEST=1 init=/bin/bash -- $(realpath "$0")" \
		-fsdev local,id=root,path=/,security_model=none,readonly=on,multidevs=remap \
		-device "$p9,fsdev=root",mount_tag=/dev/root \
		-fsdev local,id=out,path="$run",security_model=none,multidevs=remap \
		-device "$p9,fsdev=out",mount_tag=out \
		</dev/null >"$run/console" 2>&1 || true
	sed "s/^/[$v] /" "$run/log" 2>/dev/null || true
	if [ "$(cat "$run/rc" 2>/dev/null)" = 0 ]; then
		echo "kernel $v ($accel): PASS"
	else
		echo "kernel $v ($accel): FAIL (exit $(cat "$run/rc" 2>/dev/null || echo none); console: $run/console)"
		fail=1
	fi
done
exit $fail
