// SPDX-License-Identifier: Apache-2.0

// proto/csi.proto is a pinned upstream copy; `make agent-protos` refreshes it. protox compiles it
// in Rust, so the build needs no protoc binary.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    const PROTO: &str = "proto/csi.proto";
    println!("cargo:rerun-if-changed={PROTO}");
    let fds = protox::compile([PROTO], ["proto"])?;
    tonic_prost_build::configure().compile_fds(fds)?;
    Ok(())
}
