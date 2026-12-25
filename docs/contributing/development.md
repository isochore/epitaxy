# Development guide

This guide tells you how to set up a host and the development VM, and how the shared contracts are built.
The [design pages](design/README.md) give the reasons and the invariants of each component. Read the page of a component before you change it.

## Host requirements

You can build and run the unit tests on macOS or Linux.

| Tool | Version | Note |
| :--- | :--- | :--- |
| Go | 1.21 or later | The `toolchain go1.27.5` line in `go.mod` makes the go command download Go 1.27.5. Do not set `GOTOOLCHAIN=local`. |
| rustup | Any | `rust-toolchain.toml` pins Rust 1.100.1 with rustfmt and clippy. rustup installs it at the first cargo command. The `RUSTUP_TOOLCHAIN` variable overrides the file. |
| C compiler | C11 | `make test` compiles `bpf/abi.h` for the host. |
| Helm | 3 or 4 | `make test` and `make test-chart` render the chart. |
| GNU make and git | Any | The make 3.81 of macOS works. |
| Node.js | 24 or later | Only for the website. |
| Lima | 2.0 or later | macOS only. The VM needs Apple M3 or later and macOS 15 or later for nested virtualization. |

The Go development tools are pinned in `hack/tools/go.mod` and run with `go tool -modfile=hack/tools/go.mod <tool>`.
The Makefile uses them, so you do not install them.

| Tool | Version |
| :--- | :--- |
| controller-gen | v0.23.0 |
| crd-ref-docs | v0.3.0 |
| setup-envtest | v0.25.3 |
| golangci-lint | v2.16.0 |
| buf | v1.76.0 |
| protoc-gen-go | v1.37.0-rc.1 |
| protoc-gen-go-grpc | v1.6.2 |
| govulncheck | v1.11.0 |
| kubeconform | v0.8.0 |
| actionlint | v1.7.12 |

cargo-audit 0.23.0 is a Rust binary. The Makefile pins it in `CARGO_AUDIT_VERSION` and installs it into `bin/` at the first `make vuln`.
cargo-fuzz 0.13.2 is pinned in `CARGO_FUZZ_VERSION` and installs into `bin/` at the first `make fuzz`, in a directory per OS because the VM shares `bin/`.

To change a version, run `go get -tool <package>@<version>` in `hack/tools`.
buf selects the version of protoc-gen-go, because both are in one module. It is now newer than `google.golang.org/protobuf` in the root `go.mod`. The compiler reports an error when the generated code needs a newer runtime; then update the runtime too.

## Make targets

| Target | Action |
| :--- | :--- |
| `make generate` | Generate the deepcopy code, the CRDs, the Go protobuf code and four pages of `docs/reference`. |
| `make verify-generate` | Run `generate` and fail when a generated file differs from git or is not in git. |
| `make verify-tidy` | Fail when `go mod tidy` would change a Go module of the repository. |
| `make lint` | Run golangci-lint, `buf lint`, `cargo fmt --check`, `cargo clippy -D warnings` and actionlint. |
| `make test` | Run the Go tests with envtest, the Rust tests, and the ABI header check. |
| `make test-bpf` | Run the eBPF unit tests, the real-socket integration tests and the fuzz replay, as root, in the VM or on Linux. |
| `make test-kernels` | Run the eBPF unit tests on Linux 5.15, 6.1, 6.6, 6.12, 6.18 and 7.2 in QEMU guests. |
| `make vuln` | Run govulncheck on the Go module and cargo-audit on `Cargo.lock`. |
| `make image-apiserver` | Build the image `epitaxy-apiserver:dev` in the VM. `APISERVER_IMAGE` sets another tag. |
| `make test-apiserver-kind` | Build the image, create the kind cluster `APISERVER_KIND_CLUSTER` (default `epitaxy-apiserver-e2e`), run the aggregation tests of `epitaxy-apiserver` and delete the cluster. It also checks the CBOM publication contract against cosign `COSIGN_VERSION`, which it downloads into `bin/` and checks against a pinned SHA-256. |
| `make reference-peers-images` | Build `reference-ca:dev` and `reference-peer:dev` in the VM. The peer image runs the peer unit tests. |
| `make test-reference-peers` | Build the images, run the `test/reference-peers` Go tests with real handshakes, run the kind suite in the cluster `epitaxy-reference-peers-e2e` and delete it. See `test/reference-peers/README.md`. |
| `make fuzz FUZZ_SECONDS=600` | Run each `crates/wire` fuzz target for that time (default 60 s), seeded from the fixtures. Add `-j4` to run the four targets in parallel. Findings go to `crates/wire/fuzz/artifacts/`. |
| `make test-chart` | Lint the Helm chart, validate the rendered objects with kubeconform, and compare the rendered privileges with `charts/epitaxy/testdata/privileges*.txt`. |
| `make e2e` | Build all images, create the kind cluster `E2E_CLUSTER` (default `epitaxy-e2e`) with a registry, install the prerequisites and the chart, and run the scenarios of `test/e2e`. The cluster stays for the next run. See "End-to-end tests". |
| `make e2e-images` | Build the images of `make e2e` with the registry `E2E_REGISTRY` and the tag `E2E_TAG` in their names. |
| `make e2e-down` | Delete the cluster and the registry of `make e2e`. |
| `make test-inventory-kind` | Build all images, install the chart with `inventoryOnly=true` in the kind cluster `INVENTORY_KIND_CLUSTER` (default `epitaxy-inventory-e2e`), first on Kubernetes 1.33 and then on 1.37, where the test changes to the full installation. It deletes the cluster. Do not run it at the same time as `make e2e`, because both registries use the port `E2E_REGISTRY_PORT`. |
| `make website` | Build the website of `docs/` in `website/dist`, and fail for a broken link or anchor. |
| `make website-dev` | Serve the website on a local port, and load a page again when its file in `docs/` changes. |
| `make lima-up` | Create or start the VM `epitaxy-dev`. |
| `make lima-shell` | Open a shell in the VM, in the repository directory. |
| `make lima-down` | Stop the VM. |
| `make vm-run CMD='...'` | Run a command in the VM on macOS, or directly on Linux. |
| `make operator-image` | Build the `epitaxy-operator` image in the VM (`OPERATOR_IMAGE`, default `epitaxy-operator:dev`). |
| `make kind-smoke` | Run the operator kind smoke test in the VM: Envoy Gateway v1.10.1 and cert-manager v1.22.0 in cluster `epitaxy-operator-smoke`. Set `EPITAXY_KEEP_KIND=1` to keep the cluster. |
| `make agent-protos` | Download the pinned CSI proto of `epitaxy-credential-agent` again. |
| `make agent-image` | Build the `epitaxy-credential-agent` image in the VM. |
| `make cbom-schema` | Check the golden CycloneDX documents of `epitaxy-cbom-engine` and validate them against the CycloneDX 1.7.2 JSON schema in `crates/cbom/schema/`, which the test pins by SHA-256. `UPDATE_GOLDEN=1 cargo test -p cbom golden` rewrites the documents. |
| `make test-cbom-registry` | In the VM: publish a signed CBOM to zot (referrers API) and to distribution (referrers tag schema) and verify both with cosign. |
| `make test-cbom-memory` | In the VM: fill the engine model to its default caps in a release build and print the resident memory. It also measures the largest effect of one hostile node. |
| `make cbom-image` | Build the `epitaxy-cbom-engine` image `CBOM_IMAGE` in the VM. |
| `make test-cbom-kind` | In the VM: create kind cluster `epitaxy-cbom-e2e` with cert-manager, a registry, `epitaxy-apiserver` and two engine replicas, run the probe, Envoy access log and CohortFeed peers, check the summaries, `kubectl get livecboms`, a graceful failover, a crash of the leader, a late CRD, a signing key rotation from ECDSA to ML-DSA and the hostile senders, and delete the cluster. `EPITAXY_KEEP_KIND=1` keeps the cluster. |
| `make test-agent-root` | Run the agent tests that mount tmpfs volumes and use fanotify, as root in the VM. |
| `make test-agent-envoy` | Run a real Envoy against the SDS socket of an agent volume, as root in the VM. |
| `make probe-image` | Build the `epitaxy-probe` image in the VM. |
| `make test-probe` | Run the whole probe against rustls, OpenSSL, quic-go and OpenSSH peers in network namespaces, as root in the VM. |
| `make test-probe-kind` | Create the kind cluster `epitaxy-probe-e2e`, run the probe DaemonSet with the credential agent and delete the cluster. Set `EPITAXY_KEEP_KIND=1` to keep it. |
| `make test-probe-deep` | Run deep discovery against OpenSSL, Go, rustls and Envoy binaries, as shipped and stripped, and against hostile volumes of a container, as root in the VM. |
| `make test-probe-deep-kind` | Create the kind cluster `PROBE_DEEP_KIND_CLUSTER` (default `epitaxy-probe-deep-e2e`) with both probe DaemonSets, `epitaxy-cbom-engine` and `epitaxy-apiserver`, check the certificates in the `LiveCBOM` objects, and delete the cluster. `EPITAXY_KEEP_KIND=1` keeps it. |
| `make test-agent-kind` | Create the kind cluster `credential-agent` if it does not exist, and run the TokenReview, kubelet volume and cert-manager ML-DSA tests. |
| `make agent-kind-down` | Delete the kind cluster `credential-agent`. |
| `make test-alpha-kind` | Build the operator, agent, reference CA and reference peer images, create the Kubernetes 1.37 kind cluster `epitaxy-alpha-e2e`, and move one policy per alpha certificate feature to its terminal stage with real handshakes. `ALPHA_TAG` names the images. |
| `make test-admission-kind` | Build the operator, `epitaxy-apiserver` and test peer images, create the Kubernetes 1.37 kind cluster `ADMISSION_KIND_CLUSTER` (default `epitaxy-admission-e2e`) with cert-manager v1.22.0, and run the pod certificate, serving rotation, scale-to-zero and runtime injection tests. It takes about 50 minutes, because the kubelet refreshes a 1-hour pod certificate after 40 minutes. Set `EPITAXY_KEEP_KIND=1` to keep the cluster. |
| `make interop` | Run every cell of the TLS interop matrix with real peers in the VM, and compare the results with `test/interop-matrix/support.json` and with the probe. `CELL='nginx'` selects cells by name, `V=1` prints the output of the peers. `UPDATE=1` accepts the measured results and writes `docs/reference/interoperability.md`. |
| `make faults` | Run the network faults, the attacks on the prefix quota and the breaker, and the session ticket drain over six Envoy proxies. `FAULT=net:pmtu` selects a part or a case. |
| `make bench` | Measure the performance targets and write `test/bench/results.json`. It needs an idle machine. `BENCH="parse datapath"` selects parts. |

`test/README.md` lists the behaviours that the suites prove, with the test and the command of each.

`website/` makes the site <https://isochore.github.io/epitaxy/> from `docs/` with Astro Starlight. The sidebar comes from `docs/README.md`, so add each new page to a table there.

`make test` downloads kube-apiserver and etcd 1.37.0 into `bin/` for envtest. It also downloads 1.38.0 for the admission tests with ML-DSA.
The operator suites need 1.37, because `certificates.k8s.io/v1` ClusterTrustBundle is GA there.
They also download the released Gateway API, Envoy Gateway and cert-manager CRDs, pinned by SHA-256 in `internal/testenv`, into the user cache directory.
The ABI header check compiles for `-target bpf` only when clang has a BPF backend. Apple clang does not, so on macOS the VM and CI run that check.

## Development VM

On macOS, the eBPF, kind, interop and fault suites run in the Lima VM `epitaxy-dev`.
On Linux, run them directly on the host.

`make lima-up` creates the VM from `hack/lima/dev.yaml`:

- Ubuntu 26.04, the `vz` driver, 8 CPUs, 12 GiB memory, 100 GiB disk and nested virtualization.
- The repository is mounted writable at the same path as on the host.
- Go and Rust come from the versions in `go.mod` and `rust-toolchain.toml` when the VM is created.
- The provisioning installs clang and LLVM with the BPF target, the libelf and zlib development files, and bpftool.
- It also installs Docker, kind, kubectl, helm, iproute2 with `sch_netem`, and ethtool.
- The template pins the bpftool, kind and helm versions and their SHA-256 sums as `param` values.

`make lima-up` is safe to run again. It does nothing when the VM runs, and it starts a stopped VM.
It does not apply template changes to an existing VM. To apply them, run `limactl delete epitaxy-dev` and then `make lima-up`.

In the VM, Cargo writes to `~/.cache/epitaxy/target`, so Linux and macOS build artifacts stay apart.
Your user owns the Docker socket and is in the `kvm` group.

### Run commands in the VM

The Makefile variable `IN_VM` runs a shell command in the VM on macOS and directly on Linux. Use it in new targets:

```make
test-bpf:
	$(IN_VM) 'cargo test -p probe'
```

From the command line, use `make vm-run`. Write `$$` for a `$` that the VM shell must expand:

```sh
make vm-run CMD='cargo build --workspace && echo $$CARGO_TARGET_DIR'
```

### Credential agent tests

The agent tests that need Linux and root are `#[ignore]` tests, so `make test` skips them on every host.
`crates/credential-agent/test/root-test.sh` builds them as your user and runs the test binaries with `sudo`.
The tests use an in-process `AgentSync` server in place of the operator.
The kind test reaches that server through the gateway of the Docker network `kind`.

### End-to-end tests

`test/e2e` tests the installed product: the chart with the real images, and real traffic.
All traffic starts inside the cluster, so the suite needs only a kubeconfig and an image registry.

- `make e2e E2E_RUN=inventory` runs one scenario against the existing cluster. A comma-separated list runs several.
- Scenarios with their own namespace run in parallel. The scenarios that change the installation run after them, one after the other.
- `make e2e E2E_KUBECONFIG=<file> E2E_REGISTRY=<registry>` uses another cluster. Docker must be able to push to the registry, and the nodes must be able to pull from it.
- `E2E_PREVIOUS_CHART=<chart>` starts the upgrade scenario from a released chart.
- A failed scenario keeps its namespace and writes logs and object states to `bin/e2e-artifacts/<namespace>` (`E2E_ARTIFACTS` sets another directory).
- The `self-cbom` scenario writes the LiveCBOM of the Epitaxy components, without the probe, to `bin/self-cbom` (`E2E_SELF_CBOM` sets another directory).

## Generated code

| Source | Generator | Output |
| :--- | :--- | :--- |
| Types and comments in `api/v1alpha1` and `api/agility/v1alpha1` | crd-ref-docs, with `hack/docs/crd-ref-docs.yaml` | `docs/reference/api.md` |
| `--help` of the five binaries | `go run ./hack/docs` | `docs/reference/command-line.md` |
| `charts/epitaxy/values.yaml` and its schema | `go run ./hack/docs` | `docs/reference/helm-values.md` |
| `api/registry/registry.json` | `go run ./hack/docs` | `docs/reference/algorithms.md` |
| `api/v1alpha1`, `api/agility/v1alpha1` | controller-gen `object` | `zz_generated.deepcopy.go` in each package |
| Markers in `api/v1alpha1` | controller-gen `crd` | `config/crd/epitaxy.isochore.github.io_*.yaml` |
| RBAC markers in `cmd/operator` and `internal` | controller-gen `rbac` | `config/rbac/role.yaml`. A write in the namespace of a workload needs `roleName=epitaxy-operator-workloads` |
| `config/crd`, `config/rbac`, the CSIDriver and the two admission policies in `config/samples` | `cp` in `make generate` | `charts/epitaxy/files`, which the chart renders |
| `proto/epitaxy/agility/v1/agility.proto` | buf with protoc-gen-go and protoc-gen-go-grpc | `agility.pb.go` and `agility_grpc.pb.go` next to the proto file |
| The same proto file | `crates/proto/build.rs` with protox and tonic-prost-build | The Rust module `proto::agility::v1`, at build time and not in git |
| `crates/credential-agent/proto/csi.proto`, a pinned copy of the CSI spec | `crates/credential-agent/build.rs` | The module `credential_agent::csi::pb`, at build time |

The Go protobuf code lives next to the proto file, because the `go_package` option is `github.com/isochore/epitaxy/proto/epitaxy/agility/v1`.
Import it as `agilityv1 "github.com/isochore/epitaxy/proto/epitaxy/agility/v1"`.
The Rust build compiles the proto file with protox, so it needs no `protoc` binary.

`buf lint` uses the STANDARD rules. `buf.yaml` disables the rules that conflict with the contract names.

The `agility.epitaxy.isochore.github.io` group has no CRD, because `epitaxy-apiserver` serves it. controller-gen generates only its deepcopy code.

The other pages of `docs/reference` are written by hand. The tests in `hack/docs` compare them with the code,
so `make test` fails when a metric, condition reason, `epitaxy.isochore.github.io` key or feature gate differs.

## Shared contracts

| Contract | Location | Users |
| :--- | :--- | :--- |
| CRD types | `api/v1alpha1`, `config/crd` | Operator, engine, webhooks, Helm chart |
| `LiveCBOM` | `api/agility/v1alpha1` | API server |
| gRPC services | `proto/epitaxy/agility/v1` | All five binaries |
| Kernel ABI | `bpf/abi.h` | BPF programs and the probe |
| Algorithm registry | `api/registry/registry.json` | Probe, engine, operator and sunset webhook |
| Samples | `config/samples` | CI and users |

The envtest suite in `api/v1alpha1` creates every sample and one invalid object for each validation rule.

### Kernel ABI header

The header does not define the types `__u8` to `__u64`. Include `<linux/types.h>` before it, in a BPF program and in user space.

### Algorithm registry

The Go package `api/registry` and the Rust crate `crates/registry` embed the same `registry.json`.
Both give typed lookups, for example `registry.GroupByCodepoint(0x11EC)` in Go and `registry::group(0x11EC)` in Rust.

| Section | Key | Content |
| :--- | :--- | :--- |
| `algorithms` | `id` | CycloneDX algorithm components: name, primitive, family, curve, parameter set, mode, OID, classical and quantum levels, sunset class |
| `tlsGroups` | `codepoint` | IANA name, group class, levels, constituents, shared-secret order and the Envoy name |
| `tlsCipherSuites` | `codepoint` | TLS 1.3 suites and their algorithms |
| `tlsSignatureSchemes` | `codepoint` | TLS SignatureScheme values |
| `x509Oids` | `oid` | Signature and key OIDs whose algorithm depends on the key |
| `sshKex` | `name` | SSH key exchange methods |
| `jose` | `alg` | JWS `alg` values |

Follow these rules when you change the file:

- Write codepoints as hex strings, for example `"0x11EC"`.
- `class` is `Classical`, `ObsoleteDraft`, `HybridMLKEM` or `PureMLKEM`. These are the kernel `group_class` values 0 to 3.
- `constituents` lists algorithm ids in shared-secret order. `secretOrder` must agree with it.
- `sunsetClass` is a `CryptoSunsetRule` `algorithmClasses` value.
- A reference names an `algorithm`, or a `keyFamily` when the key decides the algorithm.

The known-answer tests in both languages fail when a pinned value changes.
Algorithm entries come from the IANA registries, RFC 9909 and RFC 10073.
Their classical levels follow NIST SP 800-57 Part 1.

## eBPF tests

The loader and the sensor loop of `crates/probe` build only on Linux.
The pipeline, attribution, quota, aggregation and uplinks build and run their unit tests on every host.
On Linux, the build compiles `bpf/sensor.bpf.c` with clang and links libbpf, libelf, zlib and zstd statically.
`.cargo/config.toml` gives libbpf-sys the directories of the static archives.

`make test-bpf` runs `hack/test-bpf.sh`. The script runs three suites, all as root:

- `test/bpf/unit.rs` feeds crafted segments to the production code through `BPF_PROG_TEST_RUN` and the state wrapper `test/bpf/test.bpf.c`.
- `test/bpf/net.rs` runs rustls and OpenSSL peers in two network namespaces joined by veth. The probe attaches to the cgroup `epitaxy-test-bpf`.
- `test/bpf/fuzz_tls.c` replays the flights that the net tests record. It cuts every segment at every byte position.

The unit suite loads the production object with `CAP_BPF` and `CAP_NET_ADMIN` only, as the DaemonSet does.
Without `CAP_PERFMON` the verifier has stricter rules, so test a change on the oldest kernel with `hack/test-kernels.sh -k 5.15`.

An argument filters test names, for example `hack/test-bpf.sh quic`.
To fuzz the cursor and ServerHello parser, build `test/bpf/fuzz_tls.c` with `clang -DEP_FUZZ -fsanitize=fuzzer,address,undefined -Ibpf`.

`make test-kernels` runs `hack/test-kernels.sh`. It boots little-vm-helper kernel images, pinned by digest, in QEMU, with the host root file system as the guest root.
It uses KVM when `/dev/kvm` is writable, and TCG otherwise.
The guest mounts a tmpfs on `/tmp`, so the test binary must not be under `/tmp`.

CI runs both targets, `make test-probe`, `make interop` and two parts of `make faults` through `hack/ci-linux.sh`.
The script starts a privileged Ubuntu 26.04 container, because the tests need OpenSSL 3.5.
`make test-probe-deep` runs directly on an Ubuntu 26.04 runner, because it shares PIDs, ports and files with the containers that it starts.

