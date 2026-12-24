// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;
use std::path::PathBuf;

use proto::agility::v1::FlowCryptoSummary;

use super::*;
use crate::model::{CertSource, DISCOVERED_TTL, Limits, PodInfo, Policy, SEEN_CERTS, Selector};

const NOW: Secs = 1_797_757_200; // 2026-12-20T09:00:00Z

fn pem(name: &str) -> Vec<CertSummary> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../wire/testdata/certs")
        .join(name);
    wire::x509::from_pem(&std::fs::read(path).unwrap())
        .into_iter()
        .map(Result::unwrap)
        .collect()
}

fn tls(role: Role, version: u16, suite: u16, group: u16) -> Posture {
    Posture {
        transport: Transport::TcpTls,
        role,
        tls_version: version,
        cipher_suite: suite,
        named_group: group,
        tunnel: Tunnel::None,
        cert_sig_oid: String::new(),
        ssh_kex: String::new(),
        ssh_host_key_alg: String::new(),
        quic_version: 0,
    }
}

fn snapshot(name: &str, entries: Vec<Entry>, certs: Vec<(CertSummary, CertSource)>) -> Snapshot {
    Snapshot {
        key: WorkloadKey::new("payments-prod", "Deployment", name),
        entries,
        certs: certs
            .into_iter()
            .map(|(summary, source)| Cert {
                leaf: !summary.is_ca,
                summary,
                source,
            })
            .collect(),
        peer_certs: vec![],
        tokens: vec![],
        fips_mode: Some("Standard".into()),
    }
}

const CHECKOUT: &str = "spiffe://cluster.local/ns/payments-prod/sa/checkout";

/// The representative workloads of the golden documents.
fn goldens() -> Vec<(&'static str, Snapshot)> {
    let mldsa: Vec<_> = pem("mldsa65-go.pem")
        .into_iter()
        .map(|c| (c, CertSource::Issued))
        .collect();
    let rsa: Vec<_> = pem("rsa-chain.pem")
        .into_iter()
        .map(|c| (c, CertSource::Wire))
        .collect();
    let mut legacy = tls(Role::Server, 0x0303, 0xC02F, 0x0017);
    legacy.cert_sig_oid = "1.2.840.113549.1.1.11".into();
    let mut quic = tls(Role::Server, 0x0304, 0x1301, 0x11EC);
    quic.transport = Transport::Quic;
    quic.quic_version = 1;
    let ssh = Posture {
        transport: Transport::Ssh,
        role: Role::Server,
        ssh_kex: "mlkem768x25519-sha256".into(),
        ssh_host_key_alg: "ssh-ed25519".into(),
        ..tls(Role::Server, 0, 0, 0)
    };
    let mut hbone = tls(Role::Server, 0x0304, 0x1302, 0x11EC);
    hbone.tunnel = Tunnel::Hbone;
    let mut wg = tls(Role::Client, 0x0304, 0x1301, 0x001D);
    wg.tunnel = Tunnel::Wireguard;
    let mark = Mark {
        kem: 3,
        sig: Some(3),
        tls: 0x0304,
    };
    let mut strict = snapshot(
        "ledger",
        vec![(None, tls(Role::Server, 0x0304, 0x1302, 0x11ED), None)],
        vec![],
    );
    strict.fips_mode = Some("StrictSp80056C".into());
    strict.tokens = vec![
        TokenAlg {
            issuer: "https://kubernetes.default.svc".into(),
            alg: "RS256".into(),
            algorithm: Some("rsa-2048".into()),
        },
        TokenAlg {
            issuer: String::new(),
            alg: "ML-DSA-65".into(),
            algorithm: Some("ml-dsa-65".into()),
        },
    ];
    vec![
        (
            "hybrid-tls13-mldsa",
            snapshot(
                "payments-api",
                vec![(
                    Some(CHECKOUT.into()),
                    tls(Role::Server, 0x0304, 0x1301, 0x11EC),
                    Some(mark),
                )],
                mldsa,
            ),
        ),
        (
            "tls12-legacy",
            snapshot("billing", vec![(None, legacy, None)], rsa),
        ),
        (
            "quic-listener",
            snapshot("edge", vec![(None, quic, None)], vec![]),
        ),
        ("ssh", snapshot("bastion", vec![(None, ssh, None)], vec![])),
        (
            "hbone-pod",
            snapshot("orders", vec![(Some(CHECKOUT.into()), hbone, None)], vec![]),
        ),
        (
            "wireguard-edge",
            snapshot("worker", vec![(Some(CHECKOUT.into()), wg, None)], vec![]),
        ),
        ("strict-fips-tokens", strict),
    ]
}

fn golden_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("schema/testdata")
}

/// The golden documents, indented, with the random serial number fixed.
/// UPDATE_GOLDEN=1 rewrites them.
#[test]
fn golden_documents() {
    for (name, s) in goldens() {
        let doc = document(&s, NOW).unwrap();
        let mut v: Value = serde_json::from_slice(&doc.json).unwrap();
        assert!(v["serialNumber"].as_str().unwrap().starts_with("urn:uuid:"));
        v["serialNumber"] = "urn:uuid:6a1f3c2e-9b4d-4e8f-a0b1-c2d3e4f5a6b7".into();
        let got = serde_json::to_string_pretty(&v).unwrap() + "\n";
        let path = golden_dir().join(format!("{name}.json"));
        if std::env::var_os("UPDATE_GOLDEN").is_some() {
            std::fs::write(&path, &got).unwrap();
        }
        let want =
            std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        assert_eq!(
            got, want,
            "{name}: run with UPDATE_GOLDEN=1 and review the diff"
        );
        assert_eq!(posture_digest(&v).unwrap(), doc.digest, "{name}");
        // The parse that a new leader runs gives back the entries.
        let (workload, digest, entries) = parse(&doc.json).unwrap();
        assert_eq!((workload, digest), (s.key.bom_ref(), doc.digest.clone()));
        let mut want = s.entries.clone();
        for e in &mut want {
            if e.1.transport == Transport::Quic {
                e.1.tls_version = 0x0304;
            }
        }
        let mut entries = entries;
        entries.sort_by(|a, b| (&a.1, &a.0).cmp(&(&b.1, &b.0)));
        assert_eq!(entries, want, "{name}");
    }
}

#[test]
fn hybrid_group_maps_to_a_combiner_with_constituents() {
    let (_, s) = goldens().remove(0);
    let doc = document(&s, NOW).unwrap();
    let v: Value = serde_json::from_slice(&doc.json).unwrap();
    let by_ref = |r: &str| {
        v["components"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["bom-ref"] == r)
            .cloned()
            .unwrap_or_else(|| panic!("{r}"))
    };
    let combiner = by_ref("algorithm/x25519mlkem768");
    let ap = &combiner["cryptoProperties"]["algorithmProperties"];
    assert_eq!(ap["primitive"], "combiner");
    assert!(ap.get("algorithmFamily").is_none());
    assert_eq!(
        (
            ap["classicalSecurityLevel"].as_u64(),
            ap["nistQuantumSecurityLevel"].as_u64()
        ),
        (Some(128), Some(3))
    );
    assert!(
        combiner["cryptoProperties"]
            .get("relatedCryptographicAssets")
            .is_none()
    );
    let cprops = props(&combiner);
    assert_eq!(cprops["valence:hybrid:secretOrder"], "ML-KEM-768,X25519");
    assert_eq!(cprops["valence:tls:namedGroup"], "0x11EC");
    let deps = v["dependencies"].as_array().unwrap();
    let dep = |r: &str| deps.iter().find(|d| d["ref"] == r).unwrap()["dependsOn"].clone();
    assert_eq!(
        dep("algorithm/x25519mlkem768"),
        serde_json::json!(["algorithm/ml-kem-768", "algorithm/x25519"])
    );
    let kem = by_ref("algorithm/ml-kem-768");
    assert_eq!(
        kem["cryptoProperties"]["algorithmProperties"]["classicalSecurityLevel"],
        192
    );
    assert_eq!(
        by_ref("algorithm/x25519")["cryptoProperties"]["algorithmProperties"]["ellipticCurve"],
        "other/Curve25519"
    );
    let dsa = by_ref("algorithm/ml-dsa-65");
    assert_eq!(dsa["cryptoProperties"]["oid"], "2.16.840.1.101.3.4.3.18");
    assert!(dsa.get("oid").is_none());
    let proto = by_ref("protocol/payments-api/1");
    let pp = &proto["cryptoProperties"]["protocolProperties"];
    assert_eq!(
        pp["cipherSuites"][0]["tlsGroups"],
        serde_json::json!(["X25519MLKEM768"])
    );
    assert_eq!(
        pp["cipherSuites"][0]["identifiers"],
        serde_json::json!(["0x13", "0x01"])
    );
    assert_eq!(
        pp["cipherSuites"][0]["tlsSignatureSchemes"],
        serde_json::json!(["mldsa65"])
    );
    let cert = pp["relatedCryptographicAssets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["type"] == "certificate")
        .unwrap()["ref"]
        .as_str()
        .unwrap()
        .to_owned();
    let c = by_ref(&cert);
    let cp = &c["cryptoProperties"]["certificateProperties"];
    assert!(cp.get("signatureAlgorithmRef").is_none() && cp.get("subjectPublicKeyRef").is_none());
    assert_eq!(
        cp["relatedCryptographicAssets"][1],
        serde_json::json!({"type": "publicKeyAlgorithm", "ref": "algorithm/ml-dsa-65"})
    );
    let pr = props(&proto);
    assert_eq!(pr["valence:edge:peer"], CHECKOUT);
    assert_eq!(pr["valence:ratchet:kemLevel"], "3");
    assert_eq!(s.signature_level(), 3);
    assert_eq!(s.min_kem_level(), 3);
    assert_eq!(
        v["metadata"]["component"]["bom-ref"],
        "workload/payments-prod/Deployment/payments-api"
    );
    assert_eq!(v["metadata"]["timestamp"], "2026-12-20T09:00:00Z");
    assert!(
        !String::from_utf8(doc.json).unwrap().contains('\n'),
        "the document is compact JSON"
    );
}

#[test]
fn strict_fips_claims_no_pq_strength_and_tokens_lower_the_level() {
    let (_, s) = goldens().pop().unwrap();
    let v: Value = serde_json::from_slice(&document(&s, NOW).unwrap().json).unwrap();
    let proto = v["components"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["bom-ref"] == "protocol/ledger/1")
        .unwrap()
        .clone();
    assert_eq!(props(&proto)["valence:fips:pqStrengthClaimed"], "false");
    assert_eq!(
        s.signature_level(),
        0,
        "the RS256 cluster token is classical"
    );
}

#[test]
fn digest_ignores_order_time_and_external_offers() {
    let mut m = Model::new(Limits::default(), "cluster.local");
    for (uid, name, ip, sa) in [
        ("u1", "api-1", "10.0.0.1", "api"),
        ("u2", "web-1", "10.0.0.2", "web"),
        ("u3", "cart-1", "10.0.0.3", "cart"),
    ] {
        m.cluster.upsert_pod(PodInfo {
            uid: uid.into(),
            namespace: "shop".into(),
            name: name.into(),
            node: "n1".into(),
            ips: vec![ip.parse().unwrap()],
            labels: BTreeMap::new(),
            service_account: sa.into(),
            workload: WorkloadKey::new("shop", "Deployment", sa),
            owner: None,
            secrets: vec![],
            sa_token: false,
            mirror: false,
            started: 0,
        });
    }
    let flow = |peer: &str, group: u32, offered: Vec<u32>| FlowCryptoSummary {
        workload_namespace: "shop".into(),
        workload_name: "api".into(),
        workload_kind: "Deployment".into(),
        peer_identity: peer.into(),
        tls_version: 0x0304,
        cipher_suite: 0x1301,
        named_group: group,
        transport: Transport::TcpTls as i32,
        role: Role::Server as i32,
        handshake_success_count: 1,
        offered_groups: offered.clone(),
        caller_offered_groups: offered,
        ..Default::default()
    };
    let key = WorkloadKey::new("shop", "Deployment", "api");
    let flows = [
        flow("shop/web-1", 0x11EC, vec![]),
        flow("shop/cart-1", 0x001D, vec![]),
        flow("203.0.113.0/24", 0x11EC, vec![]),
    ];
    for f in &flows {
        m.ingest_flow("n1", f, NOW).unwrap();
    }
    let d1 = document(&Snapshot::of(&m, &key), NOW).unwrap().digest;

    let mut m2 = Model::new(Limits::default(), "cluster.local");
    m2.cluster = std::mem::take(&mut m.cluster);
    for f in flows.iter().rev() {
        m2.ingest_flow("n1", f, NOW + 5).unwrap();
    }
    // An internet scanner offers a draft group and other groups. Offers are counters only.
    m2.ingest_flow(
        "n1",
        &flow("198.51.100.0/24", 0x11EC, vec![0x6399, 0x0200, 0x11EB]),
        NOW + 6,
    )
    .unwrap();
    let s2 = Snapshot::of(&m2, &key);
    assert_eq!(document(&s2, NOW + 3600).unwrap().digest, d1);
    assert!(
        m2.evidence(&key, NOW + 6).obsolete,
        "the offer still reaches the counters"
    );

    m2.ingest_flow("n1", &flow("shop/web-1", 0x0201, vec![]), NOW + 7)
        .unwrap();
    assert_ne!(
        document(&Snapshot::of(&m2, &key), NOW).unwrap().digest,
        d1,
        "a verified edge with a new group changes the digest"
    );
}

#[test]
fn snapshot_reads_policy_certs_and_tokens() {
    let mut m = Model::new(Limits::default(), "cluster.local");
    let labels = BTreeMap::from([("app".to_owned(), "api".to_owned())]);
    m.cluster.upsert_pod(PodInfo {
        uid: "u1".into(),
        namespace: "shop".into(),
        name: "api-1".into(),
        node: "n1".into(),
        ips: vec![],
        labels: labels.clone(),
        service_account: "api".into(),
        workload: WorkloadKey::new("shop", "Deployment", "api"),
        owner: None,
        secrets: vec!["api-tls".into()],
        sa_token: true,
        mirror: false,
        started: 0,
    });
    m.cluster.policies.insert(
        ("shop".into(), "p".into()),
        Policy {
            namespace: "shop".into(),
            name: "p".into(),
            fips_mode: "StrictSp80056C".into(),
            selector: Some(Selector {
                labels,
                ..Selector::default()
            }),
            ..Policy::default()
        },
    );
    m.cluster
        .certificates
        .insert(("shop".into(), "api".into()), "api-tls".into());
    let chain = std::sync::Arc::new(pem("mldsa65-go.pem"));
    for (rev, chain) in [
        (1, std::sync::Arc::new(pem("ecdsa-chain.pem"))),
        (2, chain.clone()),
    ] {
        m.cluster.issued.insert(
            ("shop".into(), format!("api-{rev}"), String::new()),
            crate::model::IssuedCert {
                namespace: "shop".into(),
                pod_uid: None,
                certificate: Some("api".into()),
                group: "shop/api".into(),
                order: (rev, 0),
                chain,
            },
        );
    }
    m.cluster.cluster_tokens = vec![TokenAlg {
        issuer: "https://kubernetes.default.svc".into(),
        alg: "RS256".into(),
        algorithm: Some("rsa-2048".into()),
    }];
    let s = Snapshot::of(&m, &WorkloadKey::new("shop", "Deployment", "api"));
    assert_eq!(s.fips_mode.as_deref(), Some("StrictSp80056C"));
    let fps: Vec<_> = s.certs.iter().map(|c| c.summary.sha256).collect();
    assert_eq!(
        fps,
        {
            let mut f: Vec<_> = chain.iter().map(|c| c.sha256).collect();
            f.sort();
            f
        },
        "the newest revision replaces the old chain"
    );
    assert_eq!(s.tokens.len(), 1);
    assert_eq!(s.served_signature_level(), Some(3));
}

#[test]
fn jcs_known_answers() {
    let v: Value =
        serde_json::from_str(r#"{"b":[1,"\u0001\n\"é"],"a":{"€":1,"\r":true,"z":null}}"#).unwrap();
    let mut s = String::new();
    jcs(&v, &mut s).unwrap();
    assert_eq!(
        s,
        "{\"a\":{\"\\r\":true,\"z\":null,\"€\":1},\"b\":[1,\"\\u0001\\n\\\"é\"]}"
    );
    assert!(jcs(&serde_json::json!(1.5), &mut String::new()).is_err());
}

fn wire_summary(fp: u8, key_oid: &str, key_usage: u32) -> proto::agility::v1::CertificateSummary {
    proto::agility::v1::CertificateSummary {
        signature_algorithm_oid: "1.2.840.10045.4.3.2".into(),
        public_key_algorithm_oid: key_oid.into(),
        public_key_curve_oid: if key_oid == "1.2.840.10045.2.1" {
            "1.2.840.10045.3.1.7".into()
        } else {
            String::new()
        },
        subject: "CN=legacy.shop.svc".into(),
        issuer: "CN=shop-ca".into(),
        sha256_fingerprint: vec![fp; 32],
        key_usage,
        ..Default::default()
    }
}

#[test]
fn wire_certificates_are_bounded_checked_and_mapped() {
    let mut m = Model::new(Limits::default(), "cluster.local");
    m.cluster.upsert_pod(PodInfo {
        uid: "u1".into(),
        namespace: "shop".into(),
        name: "legacy-1".into(),
        node: "n1".into(),
        ips: vec![],
        labels: BTreeMap::new(),
        service_account: "legacy".into(),
        workload: WorkloadKey::new("shop", "Deployment", "legacy"),
        owner: None,
        secrets: vec![],
        sa_token: false,
        mirror: false,
        started: 0,
    });
    let key = WorkloadKey::new("shop", "Deployment", "legacy");
    let flow = |certs| FlowCryptoSummary {
        workload_namespace: "shop".into(),
        workload_name: "legacy".into(),
        workload_kind: "Deployment".into(),
        peer_identity: "203.0.113.0/24".into(),
        tls_version: 0x0303,
        cipher_suite: 0xC02B,
        named_group: 0x0017,
        cert_sig_oid: "1.2.840.10045.4.3.2".into(),
        transport: Transport::TcpTls as i32,
        role: Role::Server as i32,
        handshake_success_count: 1,
        server_certificates: certs,
        ..Default::default()
    };
    // A composite ML-DSA key with keyEncipherment (named bit 2) breaks RFC 10073 section 5.2.
    let composite = wire_summary(1, "1.3.6.1.5.5.7.6.45", 1 | 1 << 2);
    m.ingest_flow(
        "n1",
        &flow(vec![
            composite.clone(),
            wire_summary(2, "1.2.840.10045.2.1", 1),
        ]),
        NOW,
    )
    .unwrap();
    m.ingest_flow("n1", &flow(vec![composite]), NOW).unwrap();
    for i in 3..40 {
        m.ingest_flow(
            "n1",
            &flow(vec![wire_summary(i, "1.2.840.10045.2.1", 1)]),
            NOW,
        )
        .unwrap();
    }
    assert_eq!(
        m.workloads[&key].seen_certs.len(),
        SEEN_CERTS,
        "deduplicated by fingerprint and bounded"
    );
    let mut bad = wire_summary(99, "1.2.840.10045.2.1", 1);
    bad.sha256_fingerprint.truncate(5);
    assert_eq!(
        m.ingest_flow("n1", &flow(vec![bad]), NOW),
        Err("invalid_flow")
    );
    assert_eq!(
        m.ingest_flow(
            "n1",
            &flow(vec![wire_summary(98, "1.2.840.10045.2.1", 1); 5]),
            NOW
        ),
        Err("invalid_flow")
    );

    let s = Snapshot::of(&m, &key);
    let v: Value = serde_json::from_slice(&document(&s, NOW).unwrap().json).unwrap();
    let certs: Vec<&Value> = v["components"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["cryptoProperties"]["assetType"] == "certificate")
        .collect();
    assert_eq!(certs.len(), SEEN_CERTS);
    assert!(
        certs
            .iter()
            .all(|c| props(c)["valence:certificate:source"] == "wire")
    );
    let violations: Vec<_> = certs
        .iter()
        .filter_map(|c| {
            props(c)
                .get("valence:certificate:keyUsageViolation")
                .cloned()
        })
        .collect();
    assert_eq!(violations, ["forbidden 0x004"]);
    let proto = v["components"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["bom-ref"] == "protocol/legacy/1")
        .unwrap();
    let related = proto["cryptoProperties"]["protocolProperties"]["relatedCryptographicAssets"]
        .as_array()
        .unwrap();
    assert_eq!(
        related
            .iter()
            .filter(|r| r["type"] == "certificate")
            .count(),
        SEEN_CERTS - 1,
        "the server serves the wire leaves of its signature algorithm, not their issuers"
    );
}

fn pod(uid: &str, node: &str, workload: &WorkloadKey) -> PodInfo {
    PodInfo {
        uid: uid.into(),
        namespace: workload.namespace.clone(),
        name: uid.into(),
        node: node.into(),
        ips: vec![],
        labels: BTreeMap::from([("app".into(), workload.name.clone())]),
        service_account: "default".into(),
        workload: workload.clone(),
        owner: None,
        secrets: vec![],
        sa_token: false,
        mirror: false,
        started: 0,
    }
}

#[test]
fn deep_discovery_merges_with_the_other_tiers() {
    use proto::agility::v1::{
        CertificateOrigin as Origin, CertificateUse as Use, WorkloadCertificate,
    };
    let mut m = Model::new(Limits::default(), "cluster.local");
    let key = WorkloadKey::new("shop", "Deployment", "web");
    m.cluster.upsert_pod(pod("u1", "n1", &key));
    let chain = |fps: &[u8]| -> Vec<_> {
        fps.iter()
            .map(|&fp| wire_summary(fp, "1.2.840.10045.2.1", 1))
            .collect()
    };
    let found = |origin: Origin, r#use: Use, chain: Vec<_>| WorkloadCertificate {
        workload_namespace: "shop".into(),
        workload_kind: "Deployment".into(),
        workload_name: "web".into(),
        origin: origin.into(),
        r#use: r#use.into(),
        chain,
    };
    let flow = |tls_version, certs| FlowCryptoSummary {
        workload_namespace: "shop".into(),
        workload_name: "web".into(),
        workload_kind: "Deployment".into(),
        tls_version,
        cipher_suite: 0x1301,
        named_group: 0x11ec,
        transport: Transport::TcpTls as i32,
        role: Role::Server as i32,
        handshake_success_count: 1,
        server_certificates: certs,
        ..Default::default()
    };
    let sources = |m: &Model| -> BTreeMap<String, String> {
        let doc = document(&Snapshot::of(m, &key), NOW).unwrap();
        let v: Value = serde_json::from_slice(&doc.json).unwrap();
        v["components"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|c| c["cryptoProperties"]["assetType"] == "certificate")
            .map(|c| {
                let p = props(c);
                let role = p.get("valence:certificate:role").map_or("own", |r| r);
                let source = format!("{} {role}", p["valence:certificate:source"]);
                (c["bom-ref"].as_str().unwrap()[12..14].to_owned(), source)
            })
            .collect()
    };
    let map = |kv: &[(&str, &str)]| -> BTreeMap<String, String> {
        kv.iter().map(|(k, v)| ((*k).into(), (*v).into())).collect()
    };

    // A workload enters the inventory with its first handshake.
    let mount = found(Origin::Mount, Use::Own, chain(&[1, 2]));
    m.ingest_certificate("n1", &mount, NOW).unwrap();
    assert!(m.workloads.is_empty());
    m.ingest_flow("n1", &flow(0x0304, vec![]), NOW).unwrap();
    assert_eq!(sources(&m), map(&[]));

    // The same certificate from several sources is one component with the strongest source.
    m.ingest_certificate("n1", &mount, NOW).unwrap();
    assert_eq!(
        sources(&m),
        map(&[("01", "mount own"), ("02", "mount own")])
    );
    let uprobe = found(Origin::Uprobe, Use::Own, chain(&[1]));
    m.ingest_certificate("n1", &uprobe, NOW).unwrap();
    m.ingest_certificate("n1", &mount, NOW).unwrap();
    assert_eq!(
        sources(&m),
        map(&[("01", "uprobe own"), ("02", "mount own")])
    );
    m.ingest_flow("n1", &flow(0x0303, chain(&[1])), NOW)
        .unwrap();
    m.ingest_certificate("n1", &uprobe, NOW).unwrap();
    assert_eq!(sources(&m), map(&[("01", "wire own"), ("02", "mount own")]));

    // The certificates of peers are listed and do not change the levels of the workload.
    let before = Snapshot::of(&m, &key);
    let mut peer = pem_summary("mldsa65-go.pem");
    peer.sha256_fingerprint = vec![3; 32];
    let peer = found(Origin::Uprobe, Use::Peer, vec![peer]);
    m.ingest_certificate("n1", &peer, NOW).unwrap();
    assert_eq!(sources(&m)["03"], "uprobe peer");
    let after = Snapshot::of(&m, &key);
    assert_eq!(after.certs, before.certs);
    assert_eq!(after.sunset_facts(), before.sunset_facts());

    // What deep discovery no longer reports goes away long before the edge TTL.
    m.expire(NOW + DISCOVERED_TTL);
    assert_eq!(sources(&m).len(), 3);
    m.expire(NOW + DISCOVERED_TTL + 1);
    assert_eq!(sources(&m), map(&[("01", "wire own")]));

    // Trust boundary.
    assert_eq!(
        m.ingest_certificate("n2", &mount, NOW),
        Err("workload_not_on_node")
    );
    let mut long = chain(&[9]);
    long[0].subject_alt_names = vec!["DNS:x".into(); 9];
    for bad in [
        found(Origin::Unspecified, Use::Own, chain(&[9])),
        found(Origin::Mount, Use::Unspecified, chain(&[9])),
        found(Origin::Mount, Use::Own, chain(&[])),
        found(Origin::Mount, Use::Own, chain(&[5, 6, 7, 8, 9])),
        found(Origin::Mount, Use::Own, long),
    ] {
        assert_eq!(
            m.ingest_certificate("n1", &bad, NOW),
            Err("invalid_certificate")
        );
    }
    for fp in 100..200 {
        let c = found(Origin::Uprobe, Use::Peer, chain(&[fp]));
        m.ingest_certificate("n1", &c, NOW).unwrap();
    }
    assert_eq!(m.workloads[&key].peer_certs.len(), SEEN_CERTS);
}

fn pem_summary(name: &str) -> proto::agility::v1::CertificateSummary {
    let c = &pem(name)[0];
    proto::agility::v1::CertificateSummary {
        signature_algorithm_oid: c.signature_algorithm_oid.clone(),
        public_key_algorithm_oid: c.public_key_algorithm_oid.clone(),
        subject: c.subject.clone(),
        issuer: c.issuer.clone(),
        sha256_fingerprint: c.sha256.to_vec(),
        ..Default::default()
    }
}

#[test]
fn a_self_signed_ca_certificate_is_a_leaf_only_with_evidence() {
    use proto::agility::v1::{
        CertificateOrigin as Origin, CertificateUse as Use, WorkloadCertificate,
    };
    let key = WorkloadKey::new("shop", "Deployment", "web");
    let leaf = |origin: Origin, key_usage| {
        let mut m = Model::new(Limits::default(), "cluster.local");
        m.cluster.upsert_pod(pod("u1", "n1", &key));
        m.workloads.insert(key.clone(), Default::default());
        let mut c = wire_summary(1, "1.2.840.10045.2.1", key_usage);
        c.is_ca = true;
        let c = WorkloadCertificate {
            workload_namespace: "shop".into(),
            workload_kind: "Deployment".into(),
            workload_name: "web".into(),
            origin: origin.into(),
            r#use: Use::Own.into(),
            chain: vec![c],
        };
        m.ingest_certificate("n1", &c, NOW).unwrap();
        Snapshot::of(&m, &key).certs[0].leaf
    };
    // `openssl req -x509` makes a CA certificate without KeyUsage.
    assert!(leaf(Origin::Mount, 0));
    assert!(leaf(Origin::Uprobe, 1 | 1 << 5), "the library served it");
    assert!(!leaf(Origin::Mount, 1 | 1 << 5), "a CA that the pod runs");
}

#[test]
fn a_certificate_has_a_name_for_people() {
    let c = |subject: &str, names: &[&str]| CertSummary {
        subject: subject.into(),
        alt_names: names.iter().map(|n| (*n).into()).collect(),
        ..pem("mldsa65-go.pem").remove(0)
    };
    let sans = ["URI:spiffe://d/ns/a/sa/b", "DNS:a.svc"];
    for (cert, want) in [
        (c("CN=web,O=x", &sans), "web"),
        (c("", &sans), "spiffe://d/ns/a/sa/b"),
        (c("CN=", &["DNS:a.svc"]), "a.svc"),
        (c("O=Example", &[]), "O=Example"),
        (c("", &[]), "certificate/"),
    ] {
        let s = snapshot("web", vec![], vec![(cert, CertSource::Issued)]);
        let doc: Value = serde_json::from_slice(&document(&s, NOW).unwrap().json).unwrap();
        let comps = doc["components"].as_array().unwrap();
        let cert = comps
            .iter()
            .find(|c| c["cryptoProperties"]["assetType"] == "certificate")
            .unwrap();
        assert!(cert["name"].as_str().unwrap().starts_with(want), "{want}");
    }
}

#[test]
fn the_oldest_policy_wins() {
    let mut m = Model::new(Limits::default(), "cluster.local");
    let key = WorkloadKey::new("shop", "Deployment", "web");
    m.cluster.upsert_pod(pod("u1", "n1", &key));
    let mut put = |name: &str, created: &str| {
        let p = Policy {
            namespace: "shop".into(),
            name: name.into(),
            created: created.into(),
            selector: Some(Selector {
                labels: BTreeMap::from([("app".into(), "web".into())]),
                ..Selector::default()
            }),
            ..Policy::default()
        };
        m.cluster.policies.insert(("shop".into(), name.into()), p);
        m.cluster.workload_policy(&key).unwrap().name.clone()
    };
    assert_eq!(put("b", "2026-12-20T09:00:00Z"), "b");
    assert_eq!(put("a", "2026-12-20T09:00:01Z"), "b");
    assert_eq!(put("c", "2026-12-20T08:59:59Z"), "c");
    assert_eq!(put("a", "2026-12-20T08:59:59Z"), "a", "a tie goes by name");
}

#[test]
fn ssh_host_keys_set_the_signature_level() {
    let ssh = |host_key: &str| Posture {
        transport: Transport::Ssh,
        ssh_kex: "mlkem768x25519-sha256".into(),
        ssh_host_key_alg: host_key.into(),
        ..tls(Role::Server, 0, 0, 0)
    };
    for (name, level) in [
        ("ssh-mldsa87-p384", 5),
        ("ssh-mldsa-65", 3),
        ("rsa-sha2-512", 0),
        ("ssh-unknown", 0),
    ] {
        let s = snapshot("bastion", vec![(None, ssh(name), None)], vec![]);
        assert_eq!(s.signature_level(), level, "{name}");
        let v: Value = serde_json::from_slice(&document(&s, NOW).unwrap().json).unwrap();
        let proto = v["components"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["bom-ref"] == "protocol/bastion/1")
            .unwrap();
        assert!(
            proto["cryptoProperties"]["protocolProperties"]["relatedCryptographicAssets"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["type"] == "signature"),
            "{name}"
        );
    }
    let s = snapshot(
        "bastion",
        vec![(None, ssh("ssh-mldsa44-ed25519"), None)],
        vec![],
    );
    let v: Value = serde_json::from_slice(&document(&s, NOW).unwrap().json).unwrap();
    let deps = v["dependencies"].as_array().unwrap();
    let d = deps
        .iter()
        .find(|d| d["ref"] == "algorithm/ssh-ssh-mldsa44-ed25519")
        .unwrap();
    assert_eq!(
        d["dependsOn"],
        serde_json::json!(["algorithm/ed25519", "algorithm/ml-dsa-44"])
    );
    assert!(
        s.sunset_facts()
            .0
            .iter()
            .any(|(c, _)| c == "CompositeMLDSA")
    );
}

#[test]
fn gateway_certificates_come_from_the_policy_namespace_only() {
    let mut m = Model::new(Limits::default(), "cluster.local");
    let labels = BTreeMap::from([("gw".to_owned(), "edge".to_owned())]);
    let key = WorkloadKey::new("envoy-gateway-system", "Deployment", "envoy");
    m.cluster.upsert_pod(PodInfo {
        uid: "e1".into(),
        namespace: "envoy-gateway-system".into(),
        name: "envoy-1".into(),
        node: "n1".into(),
        ips: vec![],
        labels: labels.clone(),
        service_account: "envoy".into(),
        workload: key.clone(),
        owner: None,
        secrets: vec![],
        sa_token: false,
        mirror: false,
        started: 0,
    });
    m.cluster.policies.insert(
        ("payments".into(), "gw".into()),
        Policy {
            namespace: "payments".into(),
            name: "gw".into(),
            execution_mode: "DownstreamListenerWeighted".into(),
            selector: Some(Selector {
                labels,
                ..Selector::default()
            }),
            ..Policy::default()
        },
    );
    for (ns, chain) in [
        ("payments", pem("mldsa65-go.pem")),
        // Another tenant names the pod in the annotation of its own request.
        ("tenant", pem("rsa-chain.pem")),
    ] {
        m.cluster.issued.insert(
            (ns.into(), "r".into(), "cr".into()),
            crate::model::IssuedCert {
                namespace: ns.into(),
                pod_uid: Some("e1".into()),
                certificate: None,
                group: format!("pod/e1/{ns}"),
                order: (0, 0),
                chain: std::sync::Arc::new(chain),
            },
        );
    }
    let s = Snapshot::of(&m, &key);
    assert_eq!(s.served_signature_level(), Some(3));
    assert_eq!(s.certs.len(), pem("mldsa65-go.pem").len());
}
