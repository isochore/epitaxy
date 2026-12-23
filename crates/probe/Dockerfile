# SPDX-License-Identifier: Apache-2.0
# `make probe-image` sends only the sources that the build needs as the context.

# The libelf.a of Debian 13 (elfutils 0.192) lacks the eu_search_tree objects that it
# calls, so the static libelf comes from Ubuntu 26.04 (elfutils 0.194).
FROM docker.io/library/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd AS libelf
RUN apt-get update && apt-get install -y --no-install-recommends libelf-dev && rm -rf /var/lib/apt/lists/* \
	&& mkdir /libelf && cp /usr/lib/*-linux-gnu/libelf.a /libelf/

FROM docker.io/library/rust:1.100.1-trixie@sha256:a3425cc9e3be1e8aca3742fa9d3e149779c8c53f444da067f6747d5d0d6af882 AS build
# The image has the pinned toolchain; the variable keeps rustup from adding components.
ENV RUSTUP_TOOLCHAIN=1.100.1
# clang compiles the BPF object, libbpf builds against the libelf headers, and libbpf-cargo
# formats the generated skeleton. The kernel matrix tests the object of clang 21, and clang 22
# is the nearest version that Debian packages.
RUN apt-get update && apt-get install -y --no-install-recommends clang-22 libelf-dev && rm -rf /var/lib/apt/lists/* \
	&& ln -s /usr/bin/clang-22 /usr/local/bin/clang && rustup component add rustfmt
COPY --from=libelf /libelf /libelf
# The build script of the probe links the shared libelf; the probe binary links the archives.
RUN lib="/usr/lib/$(gcc -dumpmachine)" && ln -s "$lib/libelf.so" "$lib/libz.a" /libelf/
ENV LIBBPF_SYS_LIBRARY_PATH=/libelf
# cargo-auditable records the crate versions in the binary, so the image SBOM lists them.
RUN cargo install --locked cargo-auditable@0.7.8
WORKDIR /src
COPY . .
RUN cargo auditable build --release --locked -p probe --bin valence-probe

# libbpf, libelf, zlib and zstd link statically; only the C library comes from the image.
FROM gcr.io/distroless/cc-debian13@sha256:d3060f1f46d2e4b2e11b5dfc1244df4402ec9f3e3cc2ecca5eae6bd1ee76890a
COPY --from=build /src/target/release/valence-probe /usr/bin/valence-probe
ENTRYPOINT ["/usr/bin/valence-probe"]
