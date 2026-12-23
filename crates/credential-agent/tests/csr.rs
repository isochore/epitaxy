// SPDX-License-Identifier: Apache-2.0

mod common;

use std::time::Duration;

use credential_agent::keys::{KeyAlg, SlotKey};

#[test]
fn csr_carries_exactly_the_expected_identities() {
    for alg in [
        KeyAlg::EcdsaP256,
        KeyAlg::MlDsa44,
        KeyAlg::MlDsa65,
        KeyAlg::MlDsa87,
    ] {
        let key = SlotKey::generate(alg).unwrap();
        let dns = vec![
            "web.shop.svc".to_owned(),
            "web.shop.svc.cluster.local".to_owned(),
        ];
        let csr = common::parse_csr(
            &key.csr_pem("spiffe://cluster.local/ns/shop/sa/web", &dns)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            csr.sans,
            [
                "URI:spiffe://cluster.local/ns/shop/sa/web",
                "DNS:web.shop.svc",
                "DNS:web.shop.svc.cluster.local"
            ],
            "{alg:?}"
        );
        assert!(csr.critical, "SAN is critical with an empty subject");
    }
}

#[test]
fn ml_dsa_65_csr_is_signed_by_an_ml_dsa_ca() {
    let ca = common::TestCa::new(&rcgen::PKCS_ML_DSA_65);
    let key = SlotKey::generate(KeyAlg::MlDsa65).unwrap();
    let (cert, _) = ca
        .sign(
            &key.csr_pem("spiffe://cluster.local/ns/shop/sa/web", &[])
                .unwrap(),
            Duration::from_secs(60),
        )
        .unwrap();
    assert!(key.certifies(&cert));
    assert_eq!(common::leaf_alg(&cert), common::ML_DSA_65);
}
