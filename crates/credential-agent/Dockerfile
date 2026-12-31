# SPDX-License-Identifier: Apache-2.0
# `make agent-image` sends only the sources that the build needs as the context.
FROM docker.io/library/rust:1.100.1-trixie@sha256:d8efef4176c256ac3b3a94cb964ce570e37906df5a818b4e8a0993a886b5932f AS build
# The image has the pinned toolchain; the variable keeps rustup from adding components.
ENV RUSTUP_TOOLCHAIN=1.100.1
# cargo-auditable records the crate versions in the binary, so the image SBOM lists them.
RUN cargo install --locked cargo-auditable@0.7.8
WORKDIR /src
COPY . .
RUN cargo auditable build --release --locked -p credential-agent

FROM gcr.io/distroless/cc-debian13@sha256:d3060f1f46d2e4b2e11b5dfc1244df4402ec9f3e3cc2ecca5eae6bd1ee76890a
COPY --from=build /src/target/release/epitaxy-credential-agent /usr/bin/epitaxy-credential-agent
ENTRYPOINT ["/usr/bin/epitaxy-credential-agent"]
