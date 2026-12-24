// SPDX-License-Identifier: Apache-2.0

// protox compiles the proto in Rust, so the build needs no protoc binary.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    const PROTO: &str = "../../proto/epitaxy/agility/v1/agility.proto";
    println!("cargo:rerun-if-changed={PROTO}");
    let fds = protox::compile([PROTO], ["../../proto"])?;
    tonic_prost_build::configure().compile_fds(fds)?;
    Ok(())
}
