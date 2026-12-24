// SPDX-License-Identifier: Apache-2.0

//! tonic and prost bindings of `proto/valence/agility/v1/agility.proto`,
//! the authenticated channel setup in [`channel`], API discovery in [`discovery`], and the names
//! of workloads in [`workload`].

pub mod channel;
pub mod discovery;
pub mod workload;

pub mod agility {
    pub mod v1 {
        tonic::include_proto!("valence.agility.v1");
    }
}
