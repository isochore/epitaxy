// SPDX-License-Identifier: Apache-2.0

//! epitaxy-probe, the node sensor of Epitaxy.
//!
//! The kernel half ([`Probe`], Linux only) loads the BPF object and reads its ring
//! buffers. The user-space half builds on every host:
//!
//! | Module | Role |
//! | :--- | :--- |
//! | [`flow`] | joins summaries, capture chunks and QUIC datagrams into one observation per connection |
//! | [`cgroup`] | cgroup id to pod and container |
//! | [`cluster`] | pods and policies of the node: attribution, cohort, kernel guard floor |
//! | [`quota`] | the per-prefix quota |
//! | [`window`] | the 1 s aggregation into `FlowCryptoSummary` |
//! | [`telemetry`] | observation to flow, canary outcome and downgrade event |
//! | [`uplink`] | `TelemetryIngest.Report` and `NodeLocal.Outcomes` clients |
//! | [`kube`] | the pod and policy watches |
//! | [`certfiles`] | certificate files in the volumes of pods |
//! | [`elf`] | functions of TLS libraries in the binaries of pods |
//! | [`inventory`] | the certificates that deep discovery found |
//! | [`metrics`] | OTLP and Prometheus metrics, the downgrade log event, health endpoints |

#[cfg(any(target_os = "linux", test))]
pub mod certfiles;
pub mod cgroup;
pub mod cluster;
pub mod elf;
pub mod flow;
pub mod inventory;
pub mod kube;
pub mod metrics;
pub mod quota;
pub mod telemetry;
pub mod uplink;
pub mod window;

#[cfg(target_os = "linux")]
#[allow(clippy::all, clippy::pedantic, unsafe_code, unused_imports)]
mod skel {
    include!(concat!(env!("OUT_DIR"), "/epitaxy.skel.rs"));
}

#[cfg(target_os = "linux")]
#[allow(clippy::all, clippy::pedantic, unsafe_code, unused_imports)]
mod skel_uprobe {
    include!(concat!(env!("OUT_DIR"), "/epitaxy_uprobe.skel.rs"));
}

#[cfg(target_os = "linux")]
pub mod discovery;
#[cfg(target_os = "linux")]
mod events;
#[cfg(target_os = "linux")]
mod kernel;
#[cfg(target_os = "linux")]
mod loader;
#[cfg(target_os = "linux")]
pub mod sensor;
#[cfg(target_os = "linux")]
pub mod uprobes;

#[cfg(target_os = "linux")]
pub use loader::*;
