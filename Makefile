# SPDX-License-Identifier: Apache-2.0

GO_TOOL := go tool -modfile=hack/tools/go.mod
ENVTEST_K8S_VERSION := 1.37.0
# The first version with ML-DSA pod keys and an ML-DSA TLS client in the kube-apiserver.
ENVTEST_K8S_MLDSA_VERSION := 1.38.0
# cargo-audit is a Rust binary, so it is pinned here and not in hack/tools/go.mod.
CARGO_AUDIT_VERSION := 0.23.0
CARGO_AUDIT := bin/cargo-audit-$(CARGO_AUDIT_VERSION)/bin/cargo-audit
CARGO_FUZZ_VERSION := 0.13.2
# The host and the VM share bin/, so the binary path names the OS.
CARGO_FUZZ_ROOT := $(CURDIR)/bin/cargo-fuzz-$(CARGO_FUZZ_VERSION)-$(shell uname -s)
FUZZ_TARGETS := tls_chunks ssh_stream quic_datagrams x509
FUZZ_SECONDS ?= 60
LIMA_INSTANCE := epitaxy-dev
APISERVER_IMAGE ?= epitaxy-apiserver:dev
APISERVER_KIND_CLUSTER ?= epitaxy-apiserver-e2e
# cosign is a test-only download for the publication contract test. It runs in the VM, so the path names Linux.
COSIGN_VERSION := v3.1.7
COSIGN_SHA256_arm64 := c84ae4e7cf6e53144927a255cc74f160d737d916332d2e78eec681ec33b90977
COSIGN_SHA256_amd64 := 51c91de4d1a42872db0067b48518175e8cb08f6c1d53c21bdc8cb1c552f53afe
# COSIGN_FETCH sets $$cosign to the verified cosign binary in the VM and downloads it once.
COSIGN_FETCH = arch=$$(go env GOARCH); cosign=$$PWD/bin/cosign-$(COSIGN_VERSION)-linux-$$arch; \
	if [ ! -x $$cosign ]; then mkdir -p bin; tmp=$$cosign.$$$$; \
		curl -fsSLo $$tmp https://github.com/sigstore/cosign/releases/download/$(COSIGN_VERSION)/cosign-linux-$$arch; \
		sum=$(COSIGN_SHA256_arm64); [ $$arch = amd64 ] && sum=$(COSIGN_SHA256_amd64); \
		echo "$$sum  $$tmp" | sha256sum -c; chmod +x $$tmp; mv $$tmp $$cosign; \
	fi
GO_VERSION := $(shell sed -n 's/^toolchain go//p' go.mod)
RUST_VERSION := $(shell sed -n 's/^channel = "\(.*\)"/\1/p' rust-toolchain.toml)
GENERATED := api/v1alpha1/zz_generated.deepcopy.go api/agility/v1alpha1/zz_generated.deepcopy.go config/crd config/rbac proto/epitaxy/agility/v1 charts/epitaxy/files \
	$(addprefix docs/reference/,api.md algorithms.md command-line.md helm-values.md)

# IN_VM runs a shell command inside the Lima VM on macOS and directly on Linux.
# Use it in targets as: $(IN_VM) 'cargo test --workspace'
ifeq ($(shell uname -s),Darwin)
IN_VM = limactl shell --workdir '$(CURDIR)' $(LIMA_INSTANCE) bash -lc
else
IN_VM = bash -lc
endif

# The ABI header takes the kernel integer types from the file that includes it.
ABI_TU = printf '%s\n' 'typedef unsigned char __u8;' 'typedef unsigned short __u16;' \
	'typedef unsigned int __u32;' 'typedef unsigned long long __u64;' '\#include "abi.h"'

# epitaxy-credential-agent: pinned CSI spec, image and test inputs.
CSI_SPEC_VERSION := v1.14.0
AGENT_IMAGE := epitaxy-credential-agent:dev
AGENT_KIND_CLUSTER := credential-agent
BUSYBOX_IMAGE := docker.io/library/busybox:1.38.0
CERT_MANAGER_VERSION := v1.22.0
AGENT_SOURCES := Cargo.toml Cargo.lock rust-toolchain.toml api/registry/registry.json proto crates


.PHONY: generate
generate:
	$(GO_TOOL) controller-gen object:headerFile=hack/boilerplate.go.txt paths=./api/...
	$(GO_TOOL) controller-gen crd:headerFile=hack/boilerplate.yaml.txt paths=./api/v1alpha1/... output:crd:dir=config/crd
	$(GO_TOOL) buf generate
	$(GO_TOOL) controller-gen rbac:roleName=epitaxy-operator,headerFile=hack/boilerplate.yaml.txt paths=./cmd/operator/... paths=./internal/... output:rbac:dir=config/rbac
	cp config/crd/*.yaml config/samples/csidriver.yaml config/samples/emergency-bypass.yaml config/samples/operator-limits.yaml charts/epitaxy/files/
	cp config/rbac/role.yaml charts/epitaxy/files/operator-role.yaml
	$(GO_TOOL) crd-ref-docs --source-path=api --config=hack/docs/crd-ref-docs.yaml --renderer=markdown --log-level=ERROR --output-path=docs/reference/api.md
	go run ./hack/docs

.PHONY: verify-generate
verify-generate: generate
	@git diff --exit-code -- $(GENERATED) || { echo 'Generated files are stale. Run make generate.'; exit 1; }
	@untracked="$$(git ls-files --others --exclude-standard -- $(GENERATED))"; \
	test -z "$$untracked" || { echo "Generated files are not in git:"; echo "$$untracked"; exit 1; }

.PHONY: lint
lint:
	$(GO_TOOL) golangci-lint run
	$(GO_TOOL) golangci-lint run --build-tags chart,e2e,faults,kind
	$(GO_TOOL) buf lint
	cargo fmt --all --check
	cargo clippy --workspace --all-targets --locked -- -D warnings
	@# --all-targets skips the suites with test = false, which build only on Linux.
	$(if $(filter Linux,$(shell uname -s)),cargo clippy -p probe --test '*' --bench '*' --locked -- -D warnings)
	$(GO_TOOL) actionlint -shellcheck= -pyflakes=

.PHONY: verify-tidy
verify-tidy:
	@set -e; for m in $$(git ls-files '*go.mod'); do echo "go mod tidy -diff: $$m"; (cd $$(dirname $$m) && go mod tidy -diff); done

.PHONY: test
test:
	KUBEBUILDER_ASSETS="$$($(GO_TOOL) setup-envtest use $(ENVTEST_K8S_VERSION) --bin-dir "$(CURDIR)/bin" -p path)" go test ./...
	KUBEBUILDER_ASSETS="$$($(GO_TOOL) setup-envtest use $(ENVTEST_K8S_MLDSA_VERSION) --bin-dir "$(CURDIR)/bin" -p path)" go test -count=1 ./internal/admission
	cargo test --workspace --locked
	$(ABI_TU) | $(CC) -std=c11 -Wall -Wextra -Werror -fsyntax-only -Ibpf -x c -
	@if clang --print-targets 2>/dev/null | grep -qw bpf; then \
		echo 'clang -target bpf: abi.h'; \
		$(ABI_TU) | clang -target bpf -std=c11 -Wall -Wextra -Werror -c -o /dev/null -Ibpf -x c -; \
	else \
		echo 'clang has no BPF target on this host. The VM and CI run the BPF check.'; \
	fi

# eBPF unit, integration and fuzz replay tests. They need root.
.PHONY: test-bpf
test-bpf:
	$(IN_VM) 'hack/test-bpf.sh'

# The eBPF unit tests, with the verifier load and the guard self-test, on each kernel of the matrix.
.PHONY: test-kernels
test-kernels:
	$(IN_VM) 'unit=$$(cargo test -p probe --test bpf-unit --no-run --locked --message-format=json | jq -r "select(.target.name == \"bpf-unit\" and .executable != null) | .executable") && hack/test-kernels.sh -- "$$unit"'

.PHONY: image-apiserver
image-apiserver:
	$(IN_VM) 'tar -c go.mod go.sum api internal/apiserver cmd/apiserver | \
		docker build -f cmd/apiserver/Dockerfile -t $(APISERVER_IMAGE) -'

# Creates a kind cluster, runs the aggregation tests of epitaxy-apiserver and deletes the cluster.
# TestCosign checks the publication contract against cosign with registry containers.
.PHONY: test-apiserver-kind
test-apiserver-kind: image-apiserver
	$(IN_VM) 'set -e; $(COSIGN_FETCH); \
		kc=$$HOME/.kube/$(APISERVER_KIND_CLUSTER); \
		trap "kind delete cluster --name $(APISERVER_KIND_CLUSTER) --kubeconfig $$kc" EXIT; \
		kind create cluster --name $(APISERVER_KIND_CLUSTER) --kubeconfig $$kc --wait 120s; \
		kind load docker-image $(APISERVER_IMAGE) --name $(APISERVER_KIND_CLUSTER); \
		KUBECONFIG=$$kc COSIGN=$$cosign go test -tags kind -count=1 -timeout 20m -run "TestKind|TestCosign" -v ./internal/apiserver'

.PHONY: vuln
vuln: $(CARGO_AUDIT)
	$(GO_TOOL) govulncheck ./...
	$(CARGO_AUDIT) audit

$(CARGO_AUDIT):
	cargo install --locked --root bin/cargo-audit-$(CARGO_AUDIT_VERSION) cargo-audit@$(CARGO_AUDIT_VERSION)

# Runs each wire fuzz target for FUZZ_SECONDS, seeded from the fixtures.
# make -j4 fuzz runs the targets in parallel.
.PHONY: fuzz
fuzz: $(addprefix fuzz-,$(FUZZ_TARGETS))

.PHONY: $(addprefix fuzz-,$(FUZZ_TARGETS))
$(addprefix fuzz-,$(FUZZ_TARGETS)): fuzz-%: $(CARGO_FUZZ_ROOT)/bin/cargo-fuzz
	crates/wire/fuzz/seed.sh $*
	cd crates/wire/fuzz && PATH="$(CARGO_FUZZ_ROOT)/bin:$$PATH" \
		cargo fuzz run --sanitizer none $* corpus/$* -- -max_total_time=$(FUZZ_SECONDS)

$(CARGO_FUZZ_ROOT)/bin/cargo-fuzz:
	cargo install --locked --root $(CARGO_FUZZ_ROOT) cargo-fuzz@$(CARGO_FUZZ_VERSION)

.PHONY: lima-up
lima-up:
	@case "$$(limactl list --format '{{.Status}}' $(LIMA_INSTANCE) 2>/dev/null)" in \
	Running) echo '$(LIMA_INSTANCE) is running.' ;; \
	Stopped) limactl start --tty=false $(LIMA_INSTANCE) ;; \
	*) limactl start --tty=false --name=$(LIMA_INSTANCE) --mount-only '$(CURDIR):w' \
		--param GO_VERSION=$(GO_VERSION) --param RUST_VERSION=$(RUST_VERSION) hack/lima/dev.yaml ;; \
	esac

.PHONY: lima-shell
lima-shell:
	limactl shell --workdir '$(CURDIR)' $(LIMA_INSTANCE)

.PHONY: lima-down
lima-down:
	limactl stop $(LIMA_INSTANCE)

.PHONY: vm-run
vm-run:
	$(IN_VM) '$(CMD)'

# Refreshes the pinned upstream CSI proto of the agent.
.PHONY: agent-protos
agent-protos:
	{ printf '// SPDX-License-Identifier: Apache-2.0\n// Source: %s\n' $(CSI_PROTO_URL); curl -fsSL $(CSI_PROTO_URL); } \
		> crates/credential-agent/proto/csi.proto
CSI_PROTO_URL = https://raw.githubusercontent.com/container-storage-interface/spec/$(CSI_SPEC_VERSION)/csi.proto

# The build context holds only the sources, so the host target directory stays out of it.
.PHONY: agent-image
agent-image:
	$(IN_VM) 'git ls-files -z --cached --others --exclude-standard $(AGENT_SOURCES) | tar --null -T - -c \
		| docker build -t $(AGENT_IMAGE) -f crates/credential-agent/Dockerfile -'

# Agent tests with tmpfs mounts, SDS sockets and fanotify; they run as root.
.PHONY: test-agent-root
test-agent-root:
	$(IN_VM) 'crates/credential-agent/test/root-test.sh --test agent -- --ignored --test-threads=1'

# The Envoy image that Envoy Gateway v1.10.1 pins, against the SDS socket of a volume.
.PHONY: test-agent-envoy
test-agent-envoy:
	$(IN_VM) 'crates/credential-agent/test/root-test.sh --test envoy -- --ignored --nocapture'

# kind: TokenReview, the DaemonSet with real kubelet mounts, and cert-manager ML-DSA issuance.
.PHONY: test-agent-kind
test-agent-kind: agent-image
	$(IN_VM) 'AGENT_KIND_CLUSTER=$(AGENT_KIND_CLUSTER) AGENT_IMAGE=$(AGENT_IMAGE) BUSYBOX_IMAGE=$(BUSYBOX_IMAGE) \
		CERT_MANAGER_VERSION=$(CERT_MANAGER_VERSION) crates/credential-agent/test/kind.sh'

.PHONY: agent-kind-down
agent-kind-down:
	$(IN_VM) 'kind delete cluster --name $(AGENT_KIND_CLUSTER)'

# Lints the Helm chart, validates the rendered objects against the Kubernetes schemas, and compares
# the rendered privileges with charts/epitaxy/testdata/privileges.txt. It needs helm.
# The CustomResourceDefinitions and the cert-manager objects have no schema there; make e2e applies them.
.PHONY: test-chart
test-chart:
	@mkdir -p bin/schemas
	@set -e; for v in --set=cbom.ociRepository=registry.example.com/epitaxy --values=charts/epitaxy/testdata/every-option.yaml --set=inventoryOnly=true; do \
		helm lint --strict --namespace epitaxy-system charts/epitaxy $$v; \
		helm template epitaxy charts/epitaxy --namespace epitaxy-system $$v \
			| $(GO_TOOL) kubeconform -strict -summary -cache bin/schemas -kubernetes-version $(ENVTEST_K8S_VERSION) -skip CustomResourceDefinition,Certificate,Issuer; \
	done
	go test -tags chart -count=1 ./charts/epitaxy

OPERATOR_IMAGE ?= epitaxy-operator:dev

.PHONY: operator-image
operator-image:
	$(IN_VM) 'git ls-files -z --cached --others --exclude-standard go.mod go.sum api cmd internal proto | tar --null -T - -c \
		| docker build -t $(OPERATOR_IMAGE) -f cmd/operator/Dockerfile -'

# Creates kind cluster epitaxy-operator-smoke with Envoy Gateway v1.10.1, cert-manager v1.22.0
# and the credential agent, and deletes it at the end unless EPITAXY_KEEP_KIND is set.
.PHONY: kind-smoke
kind-smoke: AGENT_IMAGE = epitaxy-credential-agent:operator-smoke
kind-smoke: agent-image
	$(IN_VM) 'AGENT_IMAGE=$(AGENT_IMAGE) go test -tags kind -run TestKindSmoke -count=1 -v -timeout 40m ./internal/operator/'

CBOM_IMAGE ?= epitaxy-cbom-engine:dev

# The CycloneDX documents of epitaxy-cbom-engine against the pinned CycloneDX 1.7.2 schema.
.PHONY: cbom-schema
cbom-schema:
	cargo test --locked -p cbom --lib cbom::tests::golden_documents
	go test -count=1 ./crates/cbom/schema/

# Publication to zot and distribution, verified with cosign.
.PHONY: test-cbom-registry
test-cbom-registry:
	$(IN_VM) 'set -e; $(COSIGN_FETCH); crates/cbom/test/registry.sh $$cosign'

# Resident memory of the engine model at its default caps, and of one hostile node.
.PHONY: test-cbom-memory
test-cbom-memory:
	$(IN_VM) 'set -e; for t in memory_at_the_default_caps memory_of_a_hostile_node; do \
		cargo test --locked --release -p cbom --test memory -- --ignored --nocapture $$t; done'

.PHONY: cbom-image
cbom-image:
	$(IN_VM) 'git ls-files -z --cached --others --exclude-standard $(AGENT_SOURCES) | tar --null -T - -c \
		| docker build -t $(CBOM_IMAGE) -f crates/cbom/Dockerfile -'

# kind cluster epitaxy-cbom-e2e with the engine, epitaxy-apiserver, cert-manager and a registry.
.PHONY: test-cbom-kind
test-cbom-kind: cbom-image
	$(IN_VM) 'set -e; $(COSIGN_FETCH); CBOM_IMAGE=$(CBOM_IMAGE) CERT_MANAGER_VERSION=$(CERT_MANAGER_VERSION) crates/cbom/test/kind.sh'

ADMISSION_KIND_CLUSTER ?= epitaxy-admission-e2e
ADMISSION_TAG ?= admission-e2e
# The kind node pulls it: kind load fails for a multi-platform image pulled by digest.
JDK_IMAGE := docker.io/library/eclipse-temurin@sha256:aa7488aba88894cbf34bd8f278353741e7382aaa8e53599a21b74dde45bf5351

# kind with Kubernetes 1.37: pod certificates from the signer through the kubelet, a serving
# certificate rotation under load, the operator scaled to zero, and runtime group injection into
# OpenSSL 3.5, JDK 27 and Go 1.27 servers. Deletes the cluster at the end unless EPITAXY_KEEP_KIND is set.
.PHONY: test-admission-kind
test-admission-kind: OPERATOR_IMAGE = epitaxy-operator:$(ADMISSION_TAG)
test-admission-kind: APISERVER_IMAGE = epitaxy-apiserver:$(ADMISSION_TAG)
test-admission-kind: operator-image image-apiserver
	$(IN_VM) 'set -e; d=$$(mktemp -d); trap "rm -rf $$d" EXIT; \
		CGO_ENABLED=0 go build -o $$d/tlspeer ./internal/admission/testdata/kind/tlspeer; \
		cp internal/admission/testdata/kind/tlspeer/Dockerfile $$d/; \
		docker build -q -t epitaxy-tlspeer:$(ADMISSION_TAG) $$d; \
		docker build -q -t epitaxy-openssl-peer:$(ADMISSION_TAG) internal/admission/testdata/kind/openssl; \
		ADMISSION_KIND_CLUSTER=$(ADMISSION_KIND_CLUSTER) OPERATOR_IMAGE=$(OPERATOR_IMAGE) APISERVER_IMAGE=$(APISERVER_IMAGE) \
		OPENSSL_IMAGE=epitaxy-openssl-peer:$(ADMISSION_TAG) TLSPEER_IMAGE=epitaxy-tlspeer:$(ADMISSION_TAG) TLSPEER_BIN=$$d/tlspeer \
		JDK_IMAGE=$(JDK_IMAGE) go test -tags kind -run TestKind -count=1 -v -timeout 100m ./internal/admission/'

# Reference CA and peers for the alpha certificate features (test/reference-peers/README.md).
REFERENCE_CA_IMAGE ?= reference-ca:dev
REFERENCE_PEER_IMAGE ?= reference-peer:dev
REFERENCE_KIND_CLUSTER ?= epitaxy-reference-peers-e2e
KIND_NODE_IMAGE := kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5
REFERENCE_PEER_SOURCES := Cargo.toml rust-toolchain.toml rustfmt.toml api/registry/registry.json crates/registry \
	crates/credential-agent/src/composite.rs test/reference-peers/peer test/reference-peers/Dockerfile.peer
REFERENCE_TARGET := $$HOME/.cache/epitaxy/target-reference-peers

# The peer image runs the peer unit tests while it builds.
.PHONY: reference-peers-images
reference-peers-images:
	$(IN_VM) 'set -e; { echo go.mod; git ls-files -co --exclude-standard api/registry internal/composite internal/tai test/reference-peers | grep -v "^test/reference-peers/peer/"; } \
		| sort -u | tar -c -T - | docker build -t $(REFERENCE_CA_IMAGE) -f test/reference-peers/Dockerfile.ca -; \
		git ls-files -z -co --exclude-standard $(REFERENCE_PEER_SOURCES) | tar --null -T - -c \
		| docker build -t $(REFERENCE_PEER_IMAGE) -f test/reference-peers/Dockerfile.peer -'

# Unit tests, the agent CSR check, real handshakes with the peer binary and the kind suite.
.PHONY: test-reference-peers
test-reference-peers: reference-peers-images
	$(IN_VM) 'set -e; mkdir -p bin; c=$$(docker create $(REFERENCE_PEER_IMAGE)); \
		docker cp $$c:/usr/bin/reference-peer bin/reference-peer-linux; docker rm $$c >/dev/null; \
		CARGO_TARGET_DIR=$(REFERENCE_TARGET) cargo build --locked -p credential-agent --example composite-csr; \
		export REFERENCE_PEER=$$PWD/bin/reference-peer-linux EPITAXY_AGENT_CSR=$(REFERENCE_TARGET)/debug/examples/composite-csr; \
		(cd test/reference-peers && go vet ./... && go vet -tags kind ./e2e && go test -count=1 ./...); \
		REFERENCE_KIND_CLUSTER=$(REFERENCE_KIND_CLUSTER) REFERENCE_CA_IMAGE=$(REFERENCE_CA_IMAGE) REFERENCE_PEER_IMAGE=$(REFERENCE_PEER_IMAGE) \
		CERT_MANAGER_VERSION=$(CERT_MANAGER_VERSION) KIND_NODE_IMAGE=$(KIND_NODE_IMAGE) test/reference-peers/kind.sh'

# kind with Kubernetes 1.37: one policy per alpha certificate feature, from Observe to the terminal
# stage, with the operator, the credential agent, cert-manager, the reference CA and the reference peers.
# Deletes the cluster at the end unless EPITAXY_KEEP_KIND is set.
ALPHA_TAG ?= alpha-e2e
.PHONY: test-alpha-kind
test-alpha-kind: OPERATOR_IMAGE = epitaxy-operator:$(ALPHA_TAG)
test-alpha-kind: AGENT_IMAGE = epitaxy-credential-agent:$(ALPHA_TAG)
test-alpha-kind: REFERENCE_CA_IMAGE = reference-ca:$(ALPHA_TAG)
test-alpha-kind: REFERENCE_PEER_IMAGE = reference-peer:$(ALPHA_TAG)
test-alpha-kind: operator-image agent-image reference-peers-images
	$(IN_VM) 'OPERATOR_IMAGE=$(OPERATOR_IMAGE) AGENT_IMAGE=$(AGENT_IMAGE) REFERENCE_CA_IMAGE=$(REFERENCE_CA_IMAGE) \
		REFERENCE_PEER_IMAGE=$(REFERENCE_PEER_IMAGE) go test -tags kind -run TestKindAlpha -count=1 -v -timeout 60m ./internal/operator/'

# epitaxy-probe: image, the end-to-end test in network namespaces, and the kind test.
PROBE_IMAGE := epitaxy-probe:probe-e2e
PROBE_PEER_IMAGE := epitaxy-probe-peer:probe-e2e
PROBE_KIND_CLUSTER := epitaxy-probe-e2e
PROBE_SOURCES := Cargo.toml Cargo.lock rust-toolchain.toml api/registry/registry.json proto crates bpf test/bench test/bpf test/probe

.PHONY: probe-image
probe-image:
	$(IN_VM) 'git ls-files -z --cached --others --exclude-standard $(PROBE_SOURCES) | tar --null -T - -c \
		| docker build -t $(PROBE_IMAGE) -f crates/probe/Dockerfile -'

# Real peers in network namespaces against the whole probe, as root.
.PHONY: test-probe
test-probe:
	$(IN_VM) 'crates/probe/test/net.sh'

# The probe DaemonSet with the agent in kind; the cluster is deleted at the end.
.PHONY: test-probe-kind
test-probe-kind: AGENT_IMAGE = epitaxy-credential-agent:probe-e2e
test-probe-kind: probe-image agent-image
	$(IN_VM) 'PROBE_KIND_CLUSTER=$(PROBE_KIND_CLUSTER) PROBE_IMAGE=$(PROBE_IMAGE) PROBE_PEER_IMAGE=$(PROBE_PEER_IMAGE) \
		AGENT_IMAGE=$(AGENT_IMAGE) crates/probe/test/kind.sh'

# Deep discovery against OpenSSL, Go, rustls and Envoy as shipped and stripped, and against
# hostile volumes, as root.
.PHONY: test-probe-deep
test-probe-deep:
	$(IN_VM) 'crates/probe/test/deep.sh'

PROBE_DEEP_KIND_CLUSTER ?= epitaxy-probe-deep-e2e

# Both probe DaemonSets with the engine and epitaxy-apiserver in kind; the cluster is deleted at the end.
.PHONY: test-probe-deep-kind
test-probe-deep-kind: probe-image cbom-image
	$(IN_VM) 'cluster=$(PROBE_DEEP_KIND_CLUSTER) PROBE_IMAGE=$(PROBE_IMAGE) PROBE_PEER_IMAGE=$(PROBE_PEER_IMAGE) \
		CBOM_IMAGE=$(CBOM_IMAGE) crates/probe/test/deep-kind.sh'

# TLS implementations against each other, each handshake checked with the probe, as root.
#   make interop CELL='ML-DSA-65/server nginx'    runs the cells whose name contains the text
#   make interop UPDATE=1                         writes the measured results to support.json
.PHONY: interop
interop:
	$(IN_VM) 'test/interop-matrix/run.sh $(if $(UPDATE),-update) $(if $(V),-v) "$(CELL)"'
	$(if $(UPDATE),go test ./test/interop-matrix -update)

# Network faults, attacks on the breaker and the drain of session ticket keys.
#   make faults FAULT=net:pmtu      runs one part, or the cases of a part that match
.PHONY: faults
faults:
	$(IN_VM) 'test/netem-faults/run.sh $(FAULT)'

# Measures the performance targets and writes test/bench/results.json. It needs an idle machine.
#   make bench BENCH="parse datapath"
.PHONY: bench
bench:
	$(IN_VM) 'ENVTEST_K8S_VERSION=$(ENVTEST_K8S_VERSION) test/bench/run.sh $(BENCH)'

# End-to-end tests of the installed product (test/e2e). By default they run in the kind cluster
# E2E_CLUSTER, which stays for the next run; make e2e-down deletes it. For another cluster, set
# E2E_KUBECONFIG and an E2E_REGISTRY that docker can push to and the nodes can pull from.
# E2E_RUN=<scenario> runs one scenario. The kind nodes share the CPUs of this machine, so half of the
# CPUs is the number of scenarios at the same time.
E2E_CLUSTER ?= epitaxy-e2e
E2E_REGISTRY_PORT ?= 5001
E2E_REGISTRY ?= localhost:$(E2E_REGISTRY_PORT)
E2E_TAG ?= e2e
E2E_KUBECONFIG ?=
E2E_RUN ?=

.PHONY: e2e-images
e2e-images: OPERATOR_IMAGE = $(E2E_REGISTRY)/epitaxy-operator:$(E2E_TAG)
e2e-images: APISERVER_IMAGE = $(E2E_REGISTRY)/epitaxy-apiserver:$(E2E_TAG)
e2e-images: CBOM_IMAGE = $(E2E_REGISTRY)/epitaxy-cbom-engine:$(E2E_TAG)
e2e-images: AGENT_IMAGE = $(E2E_REGISTRY)/epitaxy-credential-agent:$(E2E_TAG)
e2e-images: PROBE_IMAGE = $(E2E_REGISTRY)/epitaxy-probe:$(E2E_TAG)
e2e-images: operator-image image-apiserver cbom-image agent-image probe-image
	$(IN_VM) 'set -e; git ls-files -z --cached --others --exclude-standard go.mod go.sum test/e2e/peer | tar --null -T - -c \
		| docker build -t $(E2E_REGISTRY)/epitaxy-e2e-peer:$(E2E_TAG) -f test/e2e/peer/Dockerfile -'

.PHONY: e2e
e2e: e2e-images
	$(IN_VM) 'set -e; export KUBECONFIG=$(or $(E2E_KUBECONFIG),$$HOME/.kube/$(E2E_CLUSTER)); \
		if [ -z "$(E2E_KUBECONFIG)" ]; then \
			KIND_NODE_IMAGE=$(KIND_NODE_IMAGE) E2E_REGISTRY_PORT=$(E2E_REGISTRY_PORT) hack/e2e-kind.sh up $(E2E_CLUSTER) $$KUBECONFIG; \
			parallel=-parallel=$$((($$(nproc) + 1) / 2)); \
		fi; \
		hack/e2e-images.sh $(E2E_REGISTRY) $(E2E_TAG); \
		E2E_RUN=$(E2E_RUN) E2E_PREVIOUS_CHART=$(E2E_PREVIOUS_CHART) E2E_ARTIFACTS=$(E2E_ARTIFACTS) CERT_MANAGER_VERSION=$(CERT_MANAGER_VERSION) COSIGN_VERSION=$(COSIGN_VERSION) \
		go test -tags e2e -run TestE2E -count=1 -timeout 90m $$parallel -v ./test/e2e'

.PHONY: e2e-down
e2e-down:
	$(IN_VM) 'hack/e2e-kind.sh down $(E2E_CLUSTER) $$HOME/.kube/$(E2E_CLUSTER)'

# inventoryOnly=true without cert-manager and without a registry of documents, on the oldest Kubernetes
# of the chart, and then on the current one with the change to the full installation.
INVENTORY_KIND_CLUSTER ?= epitaxy-inventory-e2e
OLDEST_KIND_NODE_IMAGE := kindest/node:v1.33.12@sha256:3f5c8443c620245e4d355cfe09e96a91ead32ceaa569d3f1ca9edf0cb2fe2ff4
.PHONY: test-inventory-kind
test-inventory-kind: E2E_TAG = inventory-e2e
test-inventory-kind: e2e-images
	$(IN_VM) 'set -e; export KUBECONFIG=$$HOME/.kube/$(INVENTORY_KIND_CLUSTER) E2E_REGISTRY_PORT=$(E2E_REGISTRY_PORT); \
		export CERT_MANAGER_VERSION=$(CERT_MANAGER_VERSION) COSIGN_VERSION=$(COSIGN_VERSION) E2E_ARTIFACTS=$(E2E_ARTIFACTS); \
		down() { hack/e2e-kind.sh down $(INVENTORY_KIND_CLUSTER) $$KUBECONFIG; }; trap down EXIT; \
		for node in $(OLDEST_KIND_NODE_IMAGE) $(KIND_NODE_IMAGE); do \
			down; \
			KIND_NODE_IMAGE=$$node hack/e2e-kind.sh up $(INVENTORY_KIND_CLUSTER) $$KUBECONFIG; \
			hack/e2e-images.sh $(E2E_REGISTRY) $(E2E_TAG); \
			go test -tags e2e -run TestInventoryOnly -count=1 -timeout 40m -v ./test/e2e; \
		done'

# The website of docs/ in website/dist. The build fails for a broken link or anchor.
WEBSITE_MODULES := website/node_modules/.package-lock.json
website website-dev: export ASTRO_TELEMETRY_DISABLED = 1

.PHONY: website
website: $(WEBSITE_MODULES)
	npm --prefix website test
	npm --prefix website run build

.PHONY: website-dev
website-dev: $(WEBSITE_MODULES)
	npm --prefix website run dev

$(WEBSITE_MODULES): website/package.json website/package-lock.json
	npm --prefix website ci --ignore-scripts
