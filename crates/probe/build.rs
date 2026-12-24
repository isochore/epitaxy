// SPDX-License-Identifier: Apache-2.0

// Builds the BPF object and its libbpf-cargo skeleton. The skeleton embeds the
// object, so the probe binary carries it. The probe is Linux only; on other
// hosts the crate is empty.
fn main() {
    #[cfg(target_os = "linux")]
    linux::build();
}

#[cfg(target_os = "linux")]
mod linux {
    use libbpf_cargo::SkeletonBuilder;
    use std::{env, path::PathBuf};

    pub fn build() {
        let out = PathBuf::from(env::var_os("OUT_DIR").expect("cargo sets OUT_DIR"));
        let arch = env::var("CARGO_CFG_TARGET_ARCH").expect("cargo sets the target arch");
        // `-target bpf` drops the multiarch include path that <asm/types.h> needs.
        let multiarch = format!("-I/usr/include/{arch}-linux-gnu");
        // v2 has no 32-bit registers, so clang spills only 8 bytes. Without CAP_PERFMON the
        // verifier rejects a 4-byte spill into a slot that holds a pointer or another value.
        let args = ["-I../../bpf", &multiarch, "-mcpu=v2", "-Wall", "-Werror"];
        for (src, name) in [
            ("../../bpf/sensor.bpf.c", "epitaxy"),
            ("../../bpf/uprobe.bpf.c", "epitaxy_uprobe"),
            ("../../test/bpf/test.bpf.c", "epitaxy_test"),
            ("../../test/bench/timing.bpf.c", "epitaxy_timing"),
        ] {
            SkeletonBuilder::new()
                .source(src)
                // The object file name sets the map names and the Rust skeleton types.
                .obj(out.join(format!("{name}.o")))
                .clang_args(args)
                .build_and_generate(out.join(format!("{name}.skel.rs")))
                .unwrap_or_else(|e| panic!("build {src}: {e:#}"));
        }
        // Distribution builds of the static libelf compress with zstd. The
        // archive must follow libelf on the link line, so it goes in as a link argument.
        let zstd = format!("/usr/lib/{arch}-linux-gnu/libzstd.a");
        if std::path::Path::new(&zstd).exists() {
            println!("cargo:rustc-link-arg={zstd}");
        }
        for path in [
            "../../bpf/sensor.bpf.c",
            "../../bpf/uprobe.bpf.c",
            "../../bpf/tls.h",
            "../../bpf/abi.h",
            "../../test/bpf/test.bpf.c",
            "../../test/bench/timing.bpf.c",
        ] {
            println!("cargo:rerun-if-changed={path}");
        }
    }
}
