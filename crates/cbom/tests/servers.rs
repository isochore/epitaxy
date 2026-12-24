// SPDX-License-Identifier: Apache-2.0

//! The engine servers over real sockets: the OTLP receiver with mutual TLS, and the
//! trust-boundary checks of `TelemetryIngest` batches.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use cbom::engine::{Config, Engine, lock, now};
use cbom::grpc::{Ingest, Otlp};
use cbom::model::{Limits, Model, PodInfo, Policy, Selector, WorkloadKey};
use opentelemetry_proto::tonic::collector::logs::v1::ExportLogsServiceRequest;
use opentelemetry_proto::tonic::collector::logs::v1::logs_service_client::LogsServiceClient;
use opentelemetry_proto::tonic::common::v1::{AnyValue, KeyValue, any_value};
use opentelemetry_proto::tonic::logs::v1::{LogRecord, ResourceLogs, ScopeLogs};
use proto::agility::v1::{
    CertificateOrigin, CertificateSummary, CertificateUse, CryptoTelemetryBatch, FlowCryptoSummary,
    KernelGuardSelfTest, ProbeCounters, Role, TelemetryAck, Transport, WorkloadCertificate,
};
use proto::channel::{self, Authenticator};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, SanType};
use rustls::pki_types::pem::PemObject;
use tokio_stream::wrappers::TcpListenerStream;

fn config() -> Config {
    Config {
        namespace: "valence-system".into(),
        probe_sa: ("valence-system".into(), "valence-probe".into()),
        operator_sa: ("valence-system".into(), "valence-operator".into()),
        cluster: "test".into(),
        oci_repository: "registry.invalid/valence".into(),
        registry_ca: None,
        signing_secret: "s".into(),
        registry_secret: "r".into(),
        debounce: 60,
        max_delay: 600,
        summary_interval: 60,
        summary_qps: 10,
    }
}

#[allow(clippy::too_many_arguments)]
fn pod(
    uid: &str,
    ns: &str,
    name: &str,
    sa: &str,
    node: &str,
    ip: &str,
    labels: &[(&str, &str)],
    w: WorkloadKey,
) -> PodInfo {
    PodInfo {
        uid: uid.into(),
        namespace: ns.into(),
        name: name.into(),
        node: node.into(),
        ips: vec![ip.parse().unwrap()],
        labels: labels
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        service_account: sa.into(),
        workload: w,
        owner: None,
        secrets: vec![],
        sa_token: false,
        mirror: false,
    }
}

struct Pki {
    ca: Issuer<'static, KeyPair>,
    ca_pem: String,
}

impl Pki {
    fn new() -> Self {
        let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
        p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let key = KeyPair::generate().unwrap();
        let ca_pem = p.self_signed(&key).unwrap().pem();
        Self {
            ca: Issuer::new(p, key),
            ca_pem,
        }
    }

    fn issue(&self, sans: Vec<SanType>) -> (String, String) {
        let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
        p.subject_alt_names = sans;
        let key = KeyPair::generate().unwrap();
        (
            p.signed_by(&key, &self.ca).unwrap().pem(),
            key.serialize_pem(),
        )
    }
}

fn write(dir: &Path, name: &str, s: &str) -> std::path::PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, s).unwrap();
    p
}

fn attr(k: &str, v: &str) -> KeyValue {
    KeyValue {
        key: format!("valence.{k}"),
        value: Some(AnyValue {
            value: Some(any_value::Value::StringValue(v.into())),
        }),
        ..Default::default()
    }
}

fn request(records: Vec<LogRecord>) -> ExportLogsServiceRequest {
    ExportLogsServiceRequest {
        resource_logs: vec![ResourceLogs {
            scope_logs: vec![ScopeLogs {
                log_records: records,
                ..Default::default()
            }],
            ..Default::default()
        }],
    }
}

fn record(conn: &str, group: &str, chain: &str) -> LogRecord {
    LogRecord {
        // A new leader counts from the next window on.
        time_unix_nano: (now() + 2) * 1_000_000_000,
        attributes: vec![
            attr("connection_id", conn),
            attr("downstream_tls_group", group),
            attr("downstream_tls_version", "TLSv1.3"),
            attr("downstream_tls_cipher", "TLS_AES_128_GCM_SHA256"),
            attr(
                "downstream_peer_uri_san",
                "spiffe://cluster.local/ns/payments/sa/checkout",
            ),
            attr("downstream_remote_address_without_port", "10.1.0.7"),
            attr("filter_chain_name", chain),
            attr("upstream_tls_version", "-"),
        ],
        ..Default::default()
    }
}

#[tokio::test]
async fn otlp_receiver_authenticates_envoy_and_feeds_the_model() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let dir = tempfile::tempdir().unwrap();
    let pki = Pki::new();
    let (cert, key) = pki.issue(vec![SanType::DnsName(
        "valence-cbom-engine.valence-system.svc".try_into().unwrap(),
    )]);
    let ca = write(dir.path(), "ca.crt", &pki.ca_pem);
    let (cert, key) = (
        write(dir.path(), "tls.crt", &cert),
        write(dir.path(), "tls.key", &key),
    );

    let envoy_w = WorkloadKey::new("envoy-gateway-system", "Deployment", "envoy-edge");
    let mut model = Model::new(Limits::default(), "cluster.local");
    model.cluster.upsert_pod(pod(
        "e1",
        "envoy-gateway-system",
        "envoy-edge-1",
        "envoy-edge",
        "n1",
        "127.0.0.1",
        &[("gw", "edge")],
        envoy_w.clone(),
    ));
    model.cluster.policies.insert(
        ("payments".into(), "gw".into()),
        Policy {
            namespace: "payments".into(),
            name: "gw".into(),
            stage: "HybridEnforced".into(),
            generation: 3,
            execution_mode: "DownstreamListenerWeighted".into(),
            downgrade_mode: "AuditAndAlert".into(),
            selector: Some(Selector {
                labels: BTreeMap::from([("gw".into(), "edge".into())]),
                ..Selector::default()
            }),
            ..Policy::default()
        },
    );
    let engine = Engine::new(config(), model);
    engine.lead();

    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let tls = Arc::new(channel::server_config_mtls(&cert, &key, &ca).unwrap());
    let svc = Otlp {
        engine: engine.clone(),
    }
    .service();
    tokio::spawn(
        tonic::transport::Server::builder()
            .add_service(svc)
            .serve_with_incoming(channel::tls_incoming(TcpListenerStream::new(l), tls)),
    );

    let client = |sans: Option<Vec<SanType>>| {
        let (addr, pki_ca) = (addr.clone(), ca.clone());
        let client_cert = sans.map(|s| pki.issue(s));
        async move {
            let mut roots = rustls::RootCertStore::empty();
            for c in rustls::pki_types::CertificateDer::pem_file_iter(&pki_ca).unwrap() {
                roots.add(c.unwrap()).unwrap();
            }
            let b = rustls::ClientConfig::builder_with_provider(channel::provider())
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(roots);
            let mut cfg = match client_cert {
                Some((c, k)) => {
                    let chain = rustls::pki_types::CertificateDer::pem_slice_iter(c.as_bytes())
                        .map(Result::unwrap)
                        .collect();
                    b.with_client_auth_cert(
                        chain,
                        rustls::pki_types::PrivateKeyDer::from_pem_slice(k.as_bytes()).unwrap(),
                    )
                    .unwrap()
                }
                None => b.with_no_client_auth(),
            };
            cfg.alpn_protocols = vec![b"h2".to_vec()];
            channel::connect(
                &addr,
                "valence-cbom-engine.valence-system.svc",
                Arc::new(cfg),
            )
            .await
            .map(LogsServiceClient::new)
        }
    };
    let me = "spiffe://cluster.local/ns/envoy-gateway-system/sa/envoy-edge";
    let mut c = client(Some(vec![SanType::URI(me.try_into().unwrap())]))
        .await
        .unwrap();

    let first = vec![
        record("1", "X25519MLKEM768", "valence-canary-gw-0"),
        record("1", "X25519MLKEM768", "valence-canary-gw-0"),
        record("2", "X25519MLKEM768", "envoy-gateway-system/eg/https"),
    ];
    let resp = c.export(request(first)).await.unwrap().into_inner();
    assert!(resp.partial_success.is_none());
    {
        let m = lock(&engine.model);
        let w = &m.workloads[&envoy_w];
        assert_eq!(w.edges.len(), 1, "one authenticated downstream edge");
        assert_eq!(w.edges.values().next().unwrap().mark.unwrap().kem, 3);
    }
    let slices = lock(&engine.slices).close(now() + 10);
    assert_eq!(slices.len(), 1);
    assert_eq!(
        (
            slices[0].policy_namespace.as_str(),
            slices[0].rollout_generation,
            slices[0].proxy_canary_chain_handshakes
        ),
        ("payments", 3, 1),
        "the duplicate record of connection 1 counts once"
    );

    // A downgrade on the same edge while the policy is enforced.
    c.export(request(vec![record(
        "3",
        "X25519",
        "envoy-gateway-system/eg/https",
    )]))
    .await
    .unwrap();
    let w = lock(&engine.model).workloads[&envoy_w]
        .edges
        .values()
        .next()
        .unwrap()
        .clone();
    assert_eq!(
        (w.posture.named_group, w.mark.unwrap().kem),
        (0x001D, 3),
        "the mark keeps the high water"
    );

    // A record without connection ID is rejected and reported.
    let mut bad = record("", "X25519", "x");
    bad.attributes.remove(0);
    let resp = c.export(request(vec![bad])).await.unwrap().into_inner();
    assert_eq!(resp.partial_success.unwrap().rejected_log_records, 1);

    // Too many records in one export.
    let many: Vec<_> = (0..10_001)
        .map(|i| record(&format!("m{i}"), "X25519MLKEM768", "x"))
        .collect();
    assert_eq!(
        c.export(request(many)).await.unwrap_err().code(),
        tonic::Code::InvalidArgument
    );

    // Another identity than the pod at the source address.
    let mut other = client(Some(vec![SanType::URI(
        "spiffe://cluster.local/ns/payments/sa/checkout"
            .try_into()
            .unwrap(),
    )]))
    .await
    .unwrap();
    assert_eq!(
        other
            .export(request(vec![record("9", "X25519", "x")]))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::PermissionDenied
    );

    // No client certificate: the TLS handshake fails, so no call reaches the service.
    match client(None).await {
        Err(_) => {}
        Ok(mut c) => assert!(
            c.export(request(vec![record("8", "X25519", "x")]))
                .await
                .is_err()
        ),
    }

    // A follower refuses.
    engine
        .leading
        .store(false, std::sync::atomic::Ordering::Release);
    assert_eq!(
        c.export(request(vec![record("7", "X25519", "x")]))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::Unavailable
    );
}

fn flow(node_workload: &str) -> FlowCryptoSummary {
    FlowCryptoSummary {
        workload_namespace: "payments".into(),
        workload_name: node_workload.into(),
        workload_kind: "Deployment".into(),
        peer_identity: "203.0.113.0/24".into(),
        tls_version: 0x0304,
        cipher_suite: 0x1301,
        named_group: 0x11EC,
        transport: Transport::TcpTls as i32,
        role: Role::Server as i32,
        handshake_success_count: 5,
        prefix_capped_handshake_count: 5,
        policy_name: "p".into(),
        rollout_generation: 2,
        ..Default::default()
    }
}

#[tokio::test]
async fn ingest_batches_are_checked_at_the_trust_boundary() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let mut model = Model::new(
        Limits {
            max_workloads: 2,
            ..Limits::default()
        },
        "cluster.local",
    );
    for (i, w) in ["api", "web", "db"].iter().enumerate() {
        model.cluster.upsert_pod(pod(
            &format!("u{i}"),
            "payments",
            &format!("{w}-1"),
            w,
            "n1",
            &format!("10.0.0.{i}"),
            &[("rollout", "p")],
            WorkloadKey::new("payments", "Deployment", w),
        ));
    }
    // An empty selector selects nothing, as in the operator and the probe.
    model.cluster.policies.insert(
        ("payments".into(), "empty".into()),
        Policy {
            namespace: "payments".into(),
            name: "empty".into(),
            generation: 2,
            selector: Some(Selector::default()),
            ..Policy::default()
        },
    );
    // The policy "other" selects pods, but none of the workloads on n1.
    for name in ["p", "other"] {
        model.cluster.policies.insert(
            ("payments".into(), name.into()),
            Policy {
                namespace: "payments".into(),
                name: name.into(),
                generation: 2,
                selector: Some(Selector {
                    labels: BTreeMap::from([("rollout".into(), name.into())]),
                    ..Selector::default()
                }),
                ..Policy::default()
            },
        );
    }
    let engine = Engine::new(config(), model);
    engine.lead();
    let kube =
        kube::Client::try_from(kube::Config::new("https://127.0.0.1:1".parse().unwrap())).unwrap();
    let ingest = Ingest {
        engine: engine.clone(),
        auth: Authenticator::new(kube, "valence-cbom-engine"),
    };
    // A new leader counts from the next window on.
    let t = now() as i64 + 2;
    let ts = |s| {
        Some(prost_types::Timestamp {
            seconds: s,
            nanos: 0,
        })
    };
    let batch = |node: &str, flows| CryptoTelemetryBatch {
        node_name: node.into(),
        window_start: ts(t),
        window_end: ts(t + 1),
        flows,
        ..Default::default()
    };

    // A probe token of node n1 reports for node n2.
    let mut ack = TelemetryAck::default();
    assert_eq!(
        ingest
            .batch("n1", &batch("n2", vec![flow("api")]), &mut ack)
            .unwrap_err()
            .code(),
        tonic::Code::PermissionDenied
    );
    // Oversized batch.
    let big = vec![flow("api"); 16_385];
    assert_eq!(
        ingest
            .batch("n1", &batch("n1", big), &mut ack)
            .unwrap_err()
            .code(),
        tonic::Code::InvalidArgument
    );
    // A window in the future.
    let mut future = batch("n1", vec![flow("api")]);
    future.window_end = ts(t + 3600);
    assert_eq!(
        ingest.batch("n1", &future, &mut ack).unwrap_err().code(),
        tonic::Code::InvalidArgument
    );
    // Flood of distinct workloads: only workloads with pods on n1 count, and only up to the limit.
    let mut flood: Vec<_> = (0..1000).map(|i| flow(&format!("ghost-{i}"))).collect();
    flood.extend(["api", "web", "db"].map(flow));
    let mut ack = TelemetryAck::default();
    ingest.batch("n1", &batch("n1", flood), &mut ack).unwrap();
    assert_eq!(ack.accepted_flows, 2);
    assert_eq!(lock(&engine.model).workloads.len(), 2);
    // The same flows on another node: the workloads have no pod there.
    let mut ack = TelemetryAck::default();
    ingest
        .batch("n2", &batch("n2", vec![flow("api")]), &mut ack)
        .unwrap();
    assert_eq!(ack.accepted_flows, 0);
    // A node must not feed the breaker of a policy that selects none of its pods.
    for (namespace, name) in [
        ("payments", "other"),
        ("payments", "empty"),
        ("payments", "missing"),
        ("shop", "p"),
    ] {
        let mut f = flow("api");
        f.policy_namespace = namespace.into();
        f.policy_name = name.into();
        ingest
            .batch("n1", &batch("n1", vec![f]), &mut TelemetryAck::default())
            .unwrap();
    }
    // A codepoint above 16 bits must not alias a known group, and names have a length limit.
    let mut alias = flow("api");
    alias.caller_offered_groups = vec![0x1_11EC];
    let mut long = flow("api");
    long.policy_namespace = "n".repeat(64);
    let mut ack = TelemetryAck::default();
    ingest
        .batch("n1", &batch("n1", vec![alias, long]), &mut ack)
        .unwrap();
    assert_eq!(ack.accepted_flows, 0);
    let slices = lock(&engine.slices).close(now() + 10);
    assert_eq!(
        slices
            .iter()
            .map(|s| s.canary.unwrap_or_default().handshakes
                + s.baseline.unwrap_or_default().handshakes)
            .sum::<u64>(),
        15,
        "the cohort feed counts api, web and db on n1"
    );
    // A late batch counts in late_flows.
    let mut ack = TelemetryAck::default();
    ingest
        .batch("n1", &batch("n1", vec![flow("api")]), &mut ack)
        .unwrap();
    assert_eq!(ack.late_flows, 1);
}

/// Both DaemonSets report from one node: the batches of deep discovery add certificates and
/// change neither the counts nor the self-test result of the default probe.
#[tokio::test]
async fn deep_discovery_batches_add_only_certificates() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let key = WorkloadKey::new("payments", "Deployment", "api");
    let mut model = Model::new(Limits::default(), "cluster.local");
    model.cluster.upsert_pod(pod(
        "u1",
        "payments",
        "api-1",
        "api",
        "n1",
        "10.0.0.1",
        &[],
        key.clone(),
    ));
    let engine = Engine::new(config(), model);
    engine.lead();
    let kube =
        kube::Client::try_from(kube::Config::new("https://127.0.0.1:1".parse().unwrap())).unwrap();
    let ingest = Ingest {
        engine: engine.clone(),
        auth: Authenticator::new(kube, "valence-cbom-engine"),
    };
    let window = |s: u64| {
        Some(prost_types::Timestamp {
            seconds: s as i64,
            nanos: 0,
        })
    };
    let batch = CryptoTelemetryBatch {
        node_name: "n1".into(),
        window_start: window(now()),
        window_end: window(now() + 1),
        ..Default::default()
    };
    let default_probe = CryptoTelemetryBatch {
        flows: vec![flow("api")],
        kernel_guard_self_test: KernelGuardSelfTest::Passed.into(),
        ..batch.clone()
    };
    let deep = CryptoTelemetryBatch {
        certificates: vec![WorkloadCertificate {
            workload_namespace: "payments".into(),
            workload_kind: "Deployment".into(),
            workload_name: "api".into(),
            origin: CertificateOrigin::Mount.into(),
            r#use: CertificateUse::Own.into(),
            chain: vec![CertificateSummary {
                sha256_fingerprint: vec![7; 32],
                ..Default::default()
            }],
        }],
        ..batch
    };
    let mut ack = TelemetryAck::default();
    for b in [&default_probe, &deep, &deep] {
        ingest.batch("n1", b, &mut ack).unwrap();
    }
    assert_eq!((ack.accepted_flows, ack.late_flows), (1, 0));
    let m = lock(&engine.model);
    assert_eq!(m.evidence(&key, now()).handshakes, 5);
    assert_eq!(m.cluster.guard["n1"], KernelGuardSelfTest::Passed);
    assert_eq!(m.workloads[&key].seen_certs.len(), 1);
    drop(m);

    let since = |b: &CryptoTelemetryBatch, t| {
        ingest.batch("n1", b, &mut TelemetryAck::default()).unwrap();
        let mut m = lock(&engine.model);
        m.expire(t);
        m.workloads[&key].evidence.since
    };
    let t = now() + 30;
    assert!(since(&default_probe, t) < t);
    let lossy = CryptoTelemetryBatch {
        counters: Some(ProbeCounters {
            lost_handshakes: 1,
            ..Default::default()
        }),
        ..default_probe.clone()
    };
    assert_eq!(since(&lossy, t), t, "the probe lost events");
}
