// SPDX-License-Identifier: Apache-2.0

//! tonic and prost bindings of `proto/valence/agility/v1/agility.proto`,
//! and the authenticated channel setup in [`channel`].

pub mod channel;

pub mod agility {
    pub mod v1 {
        tonic::include_proto!("valence.agility.v1");
    }
}
