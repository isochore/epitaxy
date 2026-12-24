// SPDX-License-Identifier: Apache-2.0

//! `valence-credential-agent`: the `csi.valence.isochore.github.io` node plugin, the per-pod Envoy SDS servers,
//! agent-side key generation and issuance, the local fuse and the generation fence.

pub mod agent;
pub mod composite;
pub mod csi;
pub mod fence;
pub mod files;
pub mod fuse;
pub mod keys;
pub mod metrics;
pub mod mount;
pub mod nodelocal;
pub mod reload;
pub mod sds;
pub mod stek;
pub mod sync;
