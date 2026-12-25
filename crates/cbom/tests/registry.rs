// SPDX-License-Identifier: Apache-2.0

//! Publication against a real registry. `test/registry.sh` runs it in the
//! VM against zot (referrers API) and distribution (referrers tag schema) and then verifies the
//! attestation with cosign.

use cbom::cbom::{Snapshot, document};
use cbom::model::{Posture, WorkloadKey};
use cbom::oci::{Registry, Repository, Signer};
use proto::agility::v1::{Role, Transport, Tunnel};

fn env(k: &str) -> String {
    std::env::var(k).unwrap_or_else(|_| panic!("set {k}"))
}

#[tokio::test]
#[ignore = "needs a registry: run test/registry.sh"]
async fn publish_to_registry() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let ca = std::fs::read(env("REGISTRY_CA")).unwrap();
    let creds = std::env::var("REGISTRY_USER")
        .ok()
        .map(|u| (u, env("REGISTRY_PASSWORD")));
    let registry = Registry::new(&env("REGISTRY"), Some(&ca), creds).unwrap();
    let signer = Signer::from_pem(&std::fs::read(env("SIGNING_KEY")).unwrap()).unwrap();
    let key = WorkloadKey::new("payments", "Deployment", "api");
    let snapshot = Snapshot {
        key: key.clone(),
        entries: vec![(
            Some("spiffe://cluster.local/ns/payments/sa/checkout".into()),
            Posture {
                transport: Transport::TcpTls,
                role: Role::Server,
                tls_version: 0x0304,
                cipher_suite: 0x1301,
                named_group: 0x11EC,
                tunnel: Tunnel::None,
                cert_sig_oid: String::new(),
                ssh_kex: String::new(),
                ssh_host_key_alg: String::new(),
                quic_version: 0,
            },
            None,
        )],
        fips_mode: Some("Standard".into()),
        ..Snapshot::default()
    };
    let doc = document(&snapshot, cbom::engine::now()).unwrap();
    let repo = Repository::for_workload(
        &format!("{}/epitaxy", env("REGISTRY")),
        "vm",
        &key.namespace,
        &key.kind,
        &key.name,
    )
    .unwrap();
    let (uri, referrers_api) = registry.publish(&repo, &signer, &doc).await.unwrap();
    assert_eq!(
        referrers_api,
        env("REFERRERS_API") == "true",
        "the registry path under test"
    );
    // A second publication of the same document reuses the blobs and the artifact manifest.
    let (again, _) = registry.publish(&repo, &signer, &doc).await.unwrap();
    assert_eq!(again, uri, "the artifact manifest is content addressed");
    assert_eq!(registry.fetch_document(&uri).await.unwrap(), doc.json);

    // After a key rotation, the same artifact gets a second attestation.
    let next = Signer::from_pem(&std::fs::read(env("NEXT_KEY")).unwrap()).unwrap();
    let attested = async |s: &Signer| {
        let keys = std::slice::from_ref(s.public());
        registry.attested_by(&uri, keys).await.unwrap().is_some()
    };
    assert!(attested(&signer).await && !attested(&next).await);
    registry
        .attest_again(&uri, &next, "2026-12-20T09:00:00Z")
        .await
        .unwrap();
    assert!(attested(&signer).await && attested(&next).await);
    std::fs::write(env("OUT"), format!("{uri}\n{}\n", doc.digest)).unwrap();
}
