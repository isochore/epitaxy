// SPDX-License-Identifier: Apache-2.0

//! Resident memory of the posture model filled to its default caps. Run on Linux in a release
//! build, one test per process, because a later test reuses the heap of an earlier one:
//! `cargo test --release -p cbom --test memory -- --ignored --nocapture <test>`.

use std::collections::BTreeMap;

use cbom::cbom::{Snapshot, document};
use cbom::model::{Limits, Model, PodInfo, WorkloadKey};
use proto::agility::v1::{CertificateSummary, FlowCryptoSummary, Role, Transport};

fn rss_kib() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .expect("Linux /proc")
        .lines()
        .find_map(|l| l.strip_prefix("VmRSS:"))
        .and_then(|v| v.trim().trim_end_matches(" kB").trim().parse().ok())
        .expect("VmRSS")
}

fn pod(i: usize, ns: &str, name: String, sa: String, workload: WorkloadKey) -> PodInfo {
    PodInfo {
        uid: format!("00000000-0000-0000-0000-{i:012}"),
        namespace: ns.into(),
        name,
        node: format!("node-{:03}", i % 100),
        ips: vec![
            format!("10.{}.{}.{}", i >> 16 & 255, i >> 8 & 255, i & 255)
                .parse()
                .unwrap(),
        ],
        labels: BTreeMap::from([
            ("app.kubernetes.io/name".into(), "workload".into()),
            ("pod-template-hash".into(), "7d9f8c6b5".into()),
        ]),
        service_account: sa,
        workload,
        owner: Some((
            "apps/v1".into(),
            "ReplicaSet".into(),
            "workload-7d9f8c6b5".into(),
            "11111111-2222-3333-4444-555555555555".into(),
        )),
        secrets: vec!["workload-tls".into()],
        sa_token: true,
        mirror: false,
        started: 0,
    }
}

#[test]
#[ignore = "measures memory: run in a release build on Linux"]
fn memory_at_the_default_caps() {
    let limits = Limits::default();
    let before = rss_kib();
    let mut m = Model::new(limits, "cluster.local");
    let services = ("10.96.0.0".parse().unwrap(), 12);
    m.cluster
        .service_ranges
        .insert("kubernetes".into(), vec![services]);
    let peers = 2_000;
    for i in 0..peers {
        let w = WorkloadKey::new("callers", "Deployment", &format!("caller-{i}"));
        m.cluster.upsert_pod(pod(
            i,
            "callers",
            format!("caller-{i}-7d9f8c6b5-abcde"),
            format!("caller-sa-{i}"),
            w,
        ));
    }
    let workloads = limits.max_workloads;
    for i in 0..workloads {
        let w = WorkloadKey::new(
            &format!("team-{:03}", i % 500),
            "Deployment",
            &format!("service-{i:05}"),
        );
        m.cluster.upsert_pod(pod(
            peers + i,
            &w.namespace.clone(),
            format!("{}-7d9f8c6b5-abcde", w.name),
            "default".into(),
            w,
        ));
    }
    let after_pods = rss_kib();
    let edges_per_workload = limits.max_edges / workloads;
    let now = 1_797_757_200;
    let mut rejected = 0;
    for minute in 0..10 {
        for i in 0..workloads {
            let ns = format!("team-{:03}", i % 500);
            let name = format!("service-{i:05}");
            let node = format!("node-{:03}", (peers + i) % 100);
            let base = FlowCryptoSummary {
                workload_namespace: ns,
                workload_name: name,
                workload_kind: "Deployment".into(),
                tls_version: 0x0304,
                cipher_suite: 0x1301,
                named_group: 0x11EC,
                transport: Transport::TcpTls as i32,
                role: Role::Server as i32,
                handshake_success_count: 3,
                jwt_alg: "RS256".into(),
                ..Default::default()
            };
            // Verified edges, spread over the minutes, and the bucket maps at their caps.
            for e in 0..edges_per_workload {
                let mut f = base.clone();
                let p = (i * 7 + e) % peers;
                f.peer_identity = format!("callers/caller-{p}-7d9f8c6b5-abcde");
                f.min_observed_mss_bytes = 1200 + (e as u32 % 32) * 8;
                rejected += u64::from(m.ingest_flow(&node, &f, now + minute * 60).is_err());
            }
            for e in 0..32u32 {
                let mut f = base.clone();
                f.peer_identity = format!("203.0.{}.0/24", e);
                f.named_group = 0x001D;
                f.cipher_suite = 0x1300 + (e % 64);
                f.min_observed_mss_bytes = 1300 + e;
                if e < 4 && minute == 0 {
                    f.tls_version = 0x0303;
                    f.server_certificates = (0..4)
                        .map(|c| CertificateSummary {
                            signature_algorithm_oid: "1.2.840.10045.4.3.2".into(),
                            public_key_algorithm_oid: "1.2.840.10045.2.1".into(),
                            public_key_curve_oid: "1.2.840.10045.3.1.7".into(),
                            subject: format!("CN=service-{i:05}.team.svc.cluster.local,O=Example Corporation {e}-{c}"),
                            issuer: "CN=Example Issuing CA,O=Example Corporation".into(),
                            sha256_fingerprint: [&(i as u64).to_be_bytes()[..], &[e as u8, c as u8], &[0; 22]].concat(),
                            key_usage: 1,
                            subject_alt_names: vec![
                                format!("DNS:service-{i:05}.team.svc.cluster.local"),
                                format!("DNS:service-{i:05}.team.svc"),
                            ],
                            ..Default::default()
                        })
                        .collect();
                }
                rejected += u64::from(m.ingest_flow(&node, &f, now + minute * 60).is_err());
                f.role = Role::Client as i32;
                f.peer_address = vec![203, 0, e as u8, 9];
                f.server_certificates.clear();
                rejected += u64::from(m.ingest_flow(&node, &f, now + minute * 60).is_err());
            }
        }
    }
    let after = rss_kib();
    let full = m
        .workloads
        .values()
        .filter(|w| w.edges.len() == edges_per_workload && w.seen_certs.len() == 16)
        .count();
    println!(
        "workloads {} edges {} (full workloads {full}), rejected {rejected}\nRSS before {} KiB, after pods {} KiB, after flows {} KiB\n\
         model per workload {} KiB, pod index per pod {} B",
        m.workloads.len(),
        m.edge_count(),
        before,
        after_pods,
        after,
        (after - after_pods) / workloads as u64,
        (after_pods - before) * 1024 / (workloads + peers) as u64,
    );
    let keys: Vec<WorkloadKey> = m.workloads.keys().cloned().collect();
    let started = std::time::Instant::now();
    let bytes: usize = keys
        .iter()
        .map(|k| document(&Snapshot::of(&m, k), now).unwrap().json.len())
        .sum();
    println!(
        "all documents, one at a time: {} KiB on average, {:?}, RSS {} KiB",
        bytes / 1024 / workloads,
        started.elapsed(),
        rss_kib()
    );
    assert_eq!(m.workloads.len(), workloads);
    assert_eq!(m.edge_count(), limits.max_edges);
    assert!(
        after < 512 << 10,
        "the model at its default caps takes {after} KiB"
    );
}

/// A probe can reach only the workloads of its own node, so a hostile one is bounded by the pods
/// of a node times the cost of a workload with maximum-length fields.
#[test]
#[ignore = "measures memory: run in a release build on Linux"]
fn memory_of_a_hostile_node() {
    let mut m = Model::new(Limits::default(), "cluster.local");
    let services = ("10.96.0.0".parse().unwrap(), 12);
    m.cluster
        .service_ranges
        .insert("kubernetes".into(), vec![services]);
    let workloads = 110;
    for i in 0..workloads {
        let w = WorkloadKey::new("shop", "Deployment", &format!("service-{i}"));
        let mut p = pod(i, "shop", format!("service-{i}-x"), "default".into(), w);
        p.node = "evil".into();
        m.cluster.upsert_pod(p);
    }
    let before = rss_kib();
    let now = 1_797_757_200;
    for slot in 0..5u64 {
        for i in 0..workloads {
            for e in 0..200usize {
                let long = |n: usize| format!("{e:0n$}");
                let mut f = FlowCryptoSummary {
                    workload_namespace: "shop".into(),
                    workload_name: format!("service-{i}"),
                    workload_kind: "Deployment".into(),
                    peer_identity: long(320),
                    tls_version: 0x0303,
                    named_group: 0x001D,
                    cert_sig_oid: long(128),
                    ssh_kex: long(128),
                    ssh_host_key_alg: long(128),
                    jwt_alg: long(32),
                    transport: Transport::TcpTls as i32,
                    role: Role::Server as i32,
                    handshake_success_count: 1,
                    min_observed_mss_bytes: 1 + e as u32,
                    server_certificates: vec![CertificateSummary {
                        signature_algorithm_oid: long(128),
                        public_key_algorithm_oid: long(128),
                        public_key_curve_oid: long(128),
                        subject: long(256),
                        issuer: long(256),
                        subject_alt_names: vec![long(256); 8],
                        sha256_fingerprint: format!("{e:032}").into_bytes(),
                        ..Default::default()
                    }],
                    ..Default::default()
                };
                let _ = m.ingest_flow("evil", &f, now + slot * 120);
                f.role = Role::Client as i32;
                f.peer_address = vec![203, 0, 113, 9];
                let _ = m.ingest_flow("evil", &f, now + slot * 120);
            }
        }
    }
    let kib = rss_kib() - before;
    println!(
        "hostile node: {workloads} workloads, {kib} KiB, {} KiB each",
        kib / workloads as u64
    );
    assert!(kib > 0, "run this test in its own process");
    assert!(kib < 64 << 10, "one node holds {kib} KiB");
}
