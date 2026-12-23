// SPDX-License-Identifier: Apache-2.0

//! Prints the CSR that the agent sends for a `CREDENTIAL_SLOT_PQC` key of the algorithm named in
//! the first argument. The reference CA tests in `test/reference-peers` verify it. The key stays
//! in this process.

use credential_agent::keys::{KeyAlg, SlotKey};

fn main() -> Result<(), String> {
    let name = std::env::args()
        .nth(1)
        .ok_or("usage: composite-csr <targetSignatureAlgorithm>")?;
    let alg = KeyAlg::pqc(&name).ok_or(format!("unsupported algorithm {name:?}"))?;
    let key = SlotKey::generate(alg)?;
    print!(
        "{}",
        key.csr_pem(
            "spiffe://cluster.local/ns/shop/sa/web",
            &["web.shop.svc".into()]
        )?
    );
    Ok(())
}
