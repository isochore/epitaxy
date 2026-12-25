# Contributing to Epitaxy

## Before you start

The contracts are the API types in `api/`, the protobuf file in `proto/`, the kernel ABI in `bpf/abi.h` and the registry in `api/registry/registry.json`.
For a large change, open an issue first, so that the maintainers can agree on the design.

## Developer Certificate of Origin

Each commit must carry a `Signed-off-by` line.
The line certifies that you can submit the change under the project license, as the [Developer Certificate of Origin](https://developercertificate.org/) states.
Git adds the line when you commit with `-s`:

```sh
git commit -s
```

## Build and test

The [development guide](docs/contributing/development.md) tells you how to set up the host and the VM.
Run these commands before you open a pull request:

```sh
make generate         # regenerate code, CRDs, RBAC and reference pages
make verify-generate  # fail when generated files are stale
make lint             # golangci-lint, buf lint, rustfmt, clippy and actionlint
make test             # Go, envtest and Rust unit tests, and the ABI header check
make vuln             # govulncheck and cargo-audit
```

CI runs `verify-generate`, `lint`, `test` and `vuln` on each pull request and on each push to `main`.
It also runs `verify-tidy`, `test-chart`, and the eBPF, interoperability, fault and short container suites.
The slow suites in `.github/workflows/e2e.yaml` run every night.

## Commit messages

Use [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/):

```text
<type>(<scope>): <subject>

<body>

Signed-off-by: Your Name <address>
```

- Types: `feat`, `fix`, `docs`, `test`, `refactor`, `perf`, `build`, `ci` and `chore`.
- Scopes: `api`, `proto`, `registry`, `bpf`, `probe`, `agent`, `cbom`, `operator`, `apiserver`, `chart`, `docs`, `ci` and `hack`.
- Write the subject in the imperative mood, under 72 characters, with no trailing period.
- In the body, tell why you made the change. The diff shows what changed.
- Mark a breaking change to a contract with `!` after the scope, for example `feat(proto)!: ...`.

## Code rules

- Every source file starts with an SPDX license identifier: `Apache-2.0`, or `(GPL-2.0-only OR BSD-2-Clause)` in `bpf/`.
- Comments tell why, not what. Do not add a comment that repeats the code.
- The Rust workspace denies `unsafe_code`. Allow it only on the item that needs it, with a `// SAFETY:` comment.
- Do not edit generated files. Change the source and run `make generate`.

## Documentation

Write documentation in [ASD-STE100 Simplified Technical English](https://www.asd-ste100.org/).
Use short sentences in the active voice, and sentence case for headings.
