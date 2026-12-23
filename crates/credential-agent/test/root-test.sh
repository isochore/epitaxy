#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Builds the agent tests as the user and runs the test binaries as root, because they mount
# tmpfs, use fanotify and read kind node volumes. Arguments go to cargo test.
set -eu
triple=$(rustc -vV | sed -n 's/^host: //p' | tr 'a-z-' 'A-Z_')
export "CARGO_TARGET_${triple}_RUNNER=sudo --preserve-env=KUBECONFIG,KIND_NODE,AGENT_IMAGE,BUSYBOX_IMAGE,CERT_MANAGER_VERSION,RUST_LOG"
exec cargo test --locked -p credential-agent "$@"
