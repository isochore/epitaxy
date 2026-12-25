// SPDX-License-Identifier: Apache-2.0

//! The agent with real tmpfs mounts, real SDS sockets and the fake operator. These tests mount,
//! so `make test-agent-root` runs them as root on Linux.

#![cfg(target_os = "linux")]

mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use common::*;
use credential_agent::agent::{Agent, Config, Mode, PolicyKey, VolumeSpec};
use credential_agent::sync::{self, SyncConfig, Uplink};
use proto::agility::v1::agent_message::Msg;
use proto::agility::v1::*;
use proto::channel::{self, TokenFile};
use tokio::sync::watch;

const NS: &str = "shop";
const POLICY: &str = "web-pqc";

struct Node {
    agent: Arc<Agent>,
    stop: watch::Sender<bool>,
}

impl Node {
    async fn start(dir: &Path, op: &FakeOperator, issue_timeout: Duration) -> Self {
        let agent = Agent::start(
            Config {
                node_name: "node-a".into(),
                kubelet_dir: dir.join("kubelet"),
                state_dir: dir.join("state"),
                issue_timeout,
            },
            Arc::new(Uplink::default()),
        )
        .unwrap();
        let (stop, rx) = watch::channel(false);
        let cfg = SyncConfig {
            address: op.addr.clone(),
            server_name: op.server_name.clone(),
            tls: Arc::new(channel::client_config(&op.ca_file).unwrap()),
            token: TokenFile(op.token_file.clone()),
            version: "test".into(),
        };
        tokio::spawn(sync::run(agent.clone(), cfg, rx));
        Self { agent, stop }
    }

    /// Ends this agent as a crash does: the volumes stay mounted.
    async fn kill(self) {
        self.stop.send_replace(true);
        self.agent.close().await;
    }
}

fn uid(n: u8) -> String {
    format!("{n:08x}-0000-4000-8000-000000000000")
}

fn spec(dir: &Path, n: u8, mode: Mode, fs_group: Option<u32>) -> VolumeSpec {
    VolumeSpec {
        volume_id: format!("csi-{n}"),
        target: dir.join(format!(
            "kubelet/pods/{}/volumes/kubernetes.io~csi/v/mount",
            uid(n)
        )),
        mode,
        policy: PolicyKey::new(NS, POLICY).unwrap(),
        pod_namespace: NS.into(),
        pod_name: format!("pod-{n}"),
        pod_uid: uid(n),
        fs_group,
    }
}

fn binding(n: u8, cohort: TrafficCohort) -> PodBinding {
    PodBinding {
        pod_uid: uid(n),
        cohort: cohort.into(),
        spiffe_id: format!("spiffe://cluster.local/ns/{NS}/sa/web"),
        dns_names: vec![format!("web.{NS}.svc")],
        ..Default::default()
    }
}

fn ring(now: SystemTime) -> EpochStekRing {
    EpochStekRing {
        active: Some(StekKey {
            epoch: 2,
            key: vec![2; 80],
        }),
        draining: vec![StekKey {
            epoch: 1,
            key: vec![1; 80],
        }],
        drain_start: Some(now.into()),
        drain_duration: Some(Duration::from_secs(1200).try_into().unwrap()),
    }
}

fn directive(generation: u64, canary: CredentialSlot) -> StageDirective {
    StageDirective {
        policy_namespace: NS.into(),
        policy_name: POLICY.into(),
        generation,
        payload_digest: digest(generation as u8),
        stage: if canary == CredentialSlot::Pqc {
            MigrationStage::PurePqcCanary
        } else {
            MigrationStage::HybridCanary
        }
        .into(),
        sds_plan: Some(plan((NS, POLICY), canary)),
        stek_ring: Some(ring(SystemTime::now())),
        fuse: Some(FuseParameters {
            distinct_prefixes: 3,
            window: Some(Duration::from_secs(10).try_into().unwrap()),
            min_failure_ratio_bps: 2000,
        }),
        pqc_signature_algorithm: "ML-DSA-65".into(),
        ..Default::default()
    }
}

fn result(a: &StageAck) -> StageResult {
    a.result()
}

fn trip(agent: &Agent, generation: u64) {
    for p in 1..=3u8 {
        agent.outcome(CanaryOutcome {
            policy_namespace: NS.into(),
            policy_name: POLICY.into(),
            rollout_generation: generation,
            remote_addr: vec![10, p, 0, 1],
            post_sh_abort: true,
            at: None,
        });
    }
}

fn mounted(p: &Path) -> bool {
    credential_agent::mount::is_mounted(p).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "mounts tmpfs: run as root on Linux"]
async fn sds_fence_fuse_and_restart() {
    let dir = tempfile::tempdir().unwrap();
    let op = FakeOperator::start(dir.path(), "127.0.0.1:0").await;
    let node = Node::start(dir.path(), &op, Duration::from_secs(20)).await;
    let hello = op.wait_hellos(1).await;
    assert_eq!(
        (hello.node_name.as_str(), hello.token.as_str()),
        ("node-a", "operator-token-1")
    );

    let pods = vec![binding(1, TrafficCohort::Unspecified)];
    op.bindings(NS, POLICY, pods.clone()).await;
    assert_eq!(
        result(&op.directive(directive(1, CredentialSlot::Classical)).await),
        StageResult::Applied
    );

    let a = spec(dir.path(), 1, Mode::Sds, None);
    node.agent.publish(a.clone()).await.unwrap();
    let sock = a.target.join("sds.sock");
    assert_eq!(
        std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777,
        0o666
    );
    let res = |s: &str| format!("epitaxy/{NS}/{POLICY}/{s}");
    let mut canary = SdsWatch::open(&sock, &res("canary")).await;
    let mut baseline = SdsWatch::open(&sock, &res("baseline")).await;
    assert_eq!(leaf_alg(&chain(&canary.next().await)), EC_PUBLIC_KEY);
    assert_eq!(leaf_alg(&chain(&baseline.next().await)), EC_PUBLIC_KEY);
    for name in [res("stek"), res("trust"), "epitaxy/telemetry-client".into()] {
        assert_eq!(SdsWatch::open(&sock, &name).await.next().await.name, name);
    }

    // The canary moves to ML-DSA-65. The agent prepares the PQC key before it acknowledges.
    let ack = op.directive(directive(2, CredentialSlot::Pqc)).await;
    assert_eq!(result(&ack), StageResult::Applied, "{}", ack.detail);
    assert_eq!(leaf_alg(&chain(&canary.next().await)), ML_DSA_65);
    let pqc = op
        .issued()
        .into_iter()
        .find(|r| r.slot() == CredentialSlot::Pqc)
        .unwrap();
    let csr = parse_csr(&pqc.csr_pem).unwrap();
    assert_eq!(
        csr.sans,
        [
            format!("URI:spiffe://cluster.local/ns/{NS}/sa/web"),
            format!("DNS:web.{NS}.svc")
        ]
    );

    // Fence rows.
    assert_eq!(
        result(&op.directive(directive(1, CredentialSlot::Classical)).await),
        StageResult::Stale
    );
    let mut conflict = directive(2, CredentialSlot::Pqc);
    conflict.payload_digest = digest(99);
    assert_eq!(result(&op.directive(conflict).await), StageResult::Conflict);
    assert_eq!(
        result(&op.directive(directive(2, CredentialSlot::Pqc)).await),
        StageResult::Idempotent
    );
    let mut zero = directive(0, CredentialSlot::Pqc);
    zero.generation = 0;
    assert_eq!(
        result(&op.directive(zero).await),
        StageResult::ZeroGeneration
    );

    // Evidence of an older generation does not trip. Evidence of 2 trips and swaps the canary.
    trip(&node.agent, 1);
    let started = Instant::now();
    trip(&node.agent, 2);
    let fallback = canary.next().await;
    let elapsed = started.elapsed();
    assert_eq!(leaf_alg(&chain(&fallback)), EC_PUBLIC_KEY);
    println!("fuse trip to SDS push of the fallback: {elapsed:?}");
    let Msg::FuseTripped(t) = op.recv().await else {
        panic!("expected FuseTripped")
    };
    assert_eq!(
        (t.generation, t.distinct_failed_prefixes, t.failures),
        (2, 3, 3)
    );

    // A tripped fence takes a newer generation only with an acknowledgement that covers the trip.
    let ack = op.directive(directive(3, CredentialSlot::Pqc)).await;
    assert_eq!(
        (result(&ack), ack.active_generation, ack.tripped_generation),
        (StageResult::Tripped, 2, 2)
    );
    let mut wrong = directive(4, CredentialSlot::Pqc);
    wrong.acknowledged_trip_generation = 1;
    assert_eq!(result(&op.directive(wrong).await), StageResult::Tripped);
    let mut resume = directive(4, CredentialSlot::Pqc);
    resume.acknowledged_trip_generation = 3;
    assert_eq!(
        result(&op.directive(resume.clone()).await),
        StageResult::Applied
    );
    assert_eq!(leaf_alg(&chain(&canary.next().await)), ML_DSA_65);

    // Trip again, then crash. The trip survives the restart, and the mount stays.
    trip(&node.agent, 4);
    assert_eq!(leaf_alg(&chain(&canary.next().await)), EC_PUBLIC_KEY);
    let Msg::FuseTripped(_) = op.recv().await else {
        panic!("expected FuseTripped")
    };
    node.kill().await;
    op.disconnect();
    assert!(mounted(&a.target));
    let node = Node::start(dir.path(), &op, Duration::from_secs(20)).await;
    let hello = op.wait_hellos(2).await;
    assert_eq!(
        hello.fences,
        [FenceSnapshot {
            policy_namespace: NS.into(),
            policy_name: POLICY.into(),
            generation: 4,
            tripped_generation: 4,
            payload_digest: digest(4),
            policy_uid: String::new(),
        }]
    );
    // The operator sends the bindings and the current directive again. The canary keeps
    // classical material.
    op.bindings(NS, POLICY, pods.clone()).await;
    assert_eq!(
        result(&op.directive(resume.clone()).await),
        StageResult::Idempotent
    );
    let mut canary = SdsWatch::open(&sock, &res("canary")).await;
    assert_eq!(leaf_alg(&chain(&canary.next().await)), EC_PUBLIC_KEY);
    assert_eq!(
        result(&op.directive(directive(5, CredentialSlot::Pqc)).await),
        StageResult::Tripped
    );

    // Unpublish removes the mount, the socket and the record.
    node.agent.unpublish(&a.volume_id, &a.target).await.unwrap();
    assert!(!mounted(&a.target) && !a.target.exists());
    assert_eq!(
        std::fs::read_dir(dir.path().join("state/volumes"))
            .unwrap()
            .count(),
        0
    );
    node.agent.unpublish(&a.volume_id, &a.target).await.unwrap();
    node.kill().await;
}

fn read(p: PathBuf) -> String {
    std::fs::read_to_string(p).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "mounts tmpfs: run as root on Linux"]
async fn files_volume_layout_rotation_and_operator_outage() {
    let dir = tempfile::tempdir().unwrap();
    let op = FakeOperator::start(dir.path(), "127.0.0.1:0").await;
    let node = Node::start(dir.path(), &op, Duration::from_secs(5)).await;
    op.wait_hellos(1).await;
    let pods = vec![
        binding(1, TrafficCohort::Canary),
        binding(2, TrafficCohort::Baseline),
    ];
    op.bindings(NS, POLICY, pods.clone()).await;
    assert_eq!(
        result(&op.directive(directive(1, CredentialSlot::Pqc)).await),
        StageResult::Applied
    );

    let b = spec(dir.path(), 1, Mode::Files, Some(2000));
    node.agent.publish(b.clone()).await.unwrap();
    // The canary pod gets the PQC slot at the top level once the agent holds it.
    let v = node.agent.volume(&b.volume_id).unwrap();
    v.ready(&[CredentialSlot::Pqc].into(), Duration::from_secs(20))
        .await
        .unwrap();
    let t = &b.target;
    assert_eq!(leaf_alg(&read(t.join("tls.crt"))), ML_DSA_65);
    assert_eq!(leaf_alg(&read(t.join("classical/tls.crt"))), EC_PUBLIC_KEY);
    assert_eq!(leaf_alg(&read(t.join("pqc/tls.crt"))), ML_DSA_65);
    assert!(read(t.join("ca.crt")).contains("BEGIN CERTIFICATE"));
    let meta = |p: &str| std::fs::metadata(t.join(p)).unwrap();
    use std::os::unix::fs::MetadataExt;
    assert_eq!(
        (meta("tls.key").mode() & 0o777, meta("tls.key").gid()),
        (0o440, 2000)
    );
    assert_eq!(meta("tls.crt").mode() & 0o777, 0o444);
    assert_eq!(
        std::fs::read_link(t.join("tls.crt")).unwrap(),
        Path::new("..data/tls.crt")
    );

    // A trip swaps the canary pod to the classical slot.
    trip(&node.agent, 1);
    let Msg::FuseTripped(_) = op.recv().await else {
        panic!("expected FuseTripped")
    };
    // The report does not wait for the files.
    v.ready(&[CredentialSlot::Classical].into(), Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(leaf_alg(&read(t.join("tls.crt"))), EC_PUBLIC_KEY);

    // Renewal at two thirds of the lifetime: a 3 s certificate renews after 2 s.
    op.set_lifetime(Duration::from_secs(3));
    node.agent
        .rotate(&v, CredentialSlot::Classical)
        .await
        .unwrap();
    let first = read(t.join("classical/tls.crt"));
    let (before, started) = (op.issued().len(), Instant::now());
    let mut changes = v.changes();
    tokio::time::timeout(Duration::from_secs(10), async {
        while read(t.join("classical/tls.crt")) == first {
            changes.changed().await.unwrap();
        }
    })
    .await
    .expect("renewal");
    assert!(
        started.elapsed() >= Duration::from_millis(1500),
        "renewed at {:?}",
        started.elapsed()
    );
    assert!(op.issued().len() > before);

    // Operator outage: a new files volume fails to publish within the timeout, and the
    // volume of the running pod keeps its files.
    op.set_lifetime(Duration::from_secs(3600));
    op.set_issuing(false);
    let c = spec(dir.path(), 2, Mode::Files, None);
    let e = node.agent.publish(c.clone()).await.unwrap_err();
    assert_eq!(e.code(), tonic::Code::Unavailable, "{e}");
    assert!(t.join("tls.crt").exists());
    op.set_issuing(true);
    node.agent.publish(c.clone()).await.unwrap();
    assert_eq!(
        std::fs::metadata(c.target.join("tls.key")).unwrap().mode() & 0o777,
        0o444
    );

    for s in [&b, &c] {
        node.agent.unpublish(&s.volume_id, &s.target).await.unwrap();
        assert!(!mounted(&s.target));
    }
    node.kill().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "mounts tmpfs and uses fanotify: run as root on Linux"]
async fn credential_reload_evidence() {
    let dir = tempfile::tempdir().unwrap();
    let op = FakeOperator::start(dir.path(), "127.0.0.1:0").await;
    let node = Node::start(dir.path(), &op, Duration::from_secs(20)).await;
    op.wait_hellos(1).await;
    let pods = vec![binding(1, TrafficCohort::Baseline)];
    op.bindings(NS, POLICY, pods.clone()).await;
    assert_eq!(
        result(&op.directive(directive(1, CredentialSlot::Classical)).await),
        StageResult::Applied
    );
    let b = spec(dir.path(), 1, Mode::Files, None);
    node.agent.publish(b.clone()).await.unwrap();
    let v = node.agent.volume(&b.volume_id).unwrap();
    let crt = b.target.join("tls.crt");
    let first = read(crt.clone());

    // PreFlight rotates the classical slot. Another process then opens the new tls.crt.
    let mut changes = v.changes();
    let mut preflight = directive(2, CredentialSlot::Classical);
    preflight.stage = MigrationStage::Preflight.into();
    assert_eq!(result(&op.directive(preflight).await), StageResult::Applied);
    while read(crt.clone()) == first {
        changes.changed().await.unwrap();
    }
    let out = std::process::Command::new("cat")
        .arg(&crt)
        .output()
        .unwrap();
    assert!(out.status.success());
    let Msg::CredentialReload(r) = op.recv().await else {
        panic!("expected CredentialReload")
    };
    assert_eq!((r.generation, r.pod_uid.as_str()), (2, uid(1).as_str()));
    let (rotated, opened) = (
        SystemTime::try_from(r.rotated_at.unwrap()).unwrap(),
        SystemTime::try_from(r.opened_at.unwrap()).unwrap(),
    );
    assert!(opened >= rotated);

    // Without a reader, the check reports no open. Opens by the agent itself do not count.
    let r = credential_agent::reload::watch(&node.agent, &v, Duration::from_secs(2))
        .await
        .unwrap();
    assert!(r.rotated_at.is_some());
    assert_eq!(r.opened_at, None);

    // The pod holds a lease on each file that it opened during the check. The agent must not wait
    // for these leases when it reads the events.
    let (done, released) = std::sync::mpsc::channel::<()>();
    let pod = std::thread::spawn({
        let dir = b.target.clone();
        move || {
            let open = |i| {
                std::thread::sleep(Duration::from_millis(2));
                let f = std::fs::File::create(dir.join(format!("leased-{i}"))).unwrap();
                // The kernel refuses a lease while the agent has the file open for its event.
                match lease(&f) {
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => None,
                    r => r.map(|()| Some(f)).unwrap(),
                }
            };
            let held: Vec<_> = (0..150).filter_map(open).collect();
            assert!(!held.is_empty());
            let _ = released.recv_timeout(Duration::from_secs(15));
        }
    });
    let started = Instant::now();
    credential_agent::reload::watch(&node.agent, &v, Duration::from_secs(2))
        .await
        .unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "the check waited for a lease: {:?}",
        started.elapsed()
    );
    drop(done);
    pod.join().unwrap();
    node.agent.unpublish(&b.volume_id, &b.target).await.unwrap();
    node.kill().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "mounts tmpfs: run as root on Linux"]
async fn bindings_change_outside_the_fence() {
    let dir = tempfile::tempdir().unwrap();
    let op = FakeOperator::start(dir.path(), "127.0.0.1:0").await;
    let node = Node::start(dir.path(), &op, Duration::from_secs(3)).await;
    op.wait_hellos(1).await;
    assert_eq!(
        result(&op.directive(directive(1, CredentialSlot::Pqc)).await),
        StageResult::Applied
    );
    let generation = |n: &Node| node_generation(&n.agent);

    // A publish before any binding sends no CSR and fails within the timeout.
    let (a, b) = (
        spec(dir.path(), 1, Mode::Files, None),
        spec(dir.path(), 2, Mode::Files, None),
    );
    let e = node.agent.publish(a.clone()).await.unwrap_err();
    assert_eq!(e.code(), tonic::Code::Unavailable, "{e}");
    assert!(op.issued().is_empty(), "no CSR without a binding");

    // Bindings may name pods whose volumes are not published yet.
    op.bindings(
        NS,
        POLICY,
        vec![
            binding(1, TrafficCohort::Canary),
            binding(2, TrafficCohort::Baseline),
        ],
    )
    .await;
    node.agent.publish(a.clone()).await.unwrap();
    node.agent.publish(b.clone()).await.unwrap();
    let (va, vb) = (
        node.agent.volume(&a.volume_id).unwrap(),
        node.agent.volume(&b.volume_id).unwrap(),
    );
    for v in [&va, &vb] {
        v.ready(&[CredentialSlot::Pqc].into(), Duration::from_secs(10))
            .await
            .unwrap();
    }
    let top = |s: &VolumeSpec| leaf_alg(&read(s.target.join("tls.crt")));
    assert_eq!(
        (top(&a), top(&b)),
        (ML_DSA_65.to_owned(), EC_PUBLIC_KEY.to_owned())
    );

    // A cohort change takes effect without a new generation. An idempotent directive on the same
    // stream shows that the agent has applied the bindings before it.
    op.bindings(
        NS,
        POLICY,
        vec![
            binding(1, TrafficCohort::Canary),
            binding(2, TrafficCohort::Canary),
        ],
    )
    .await;
    assert_eq!(
        result(&op.directive(directive(1, CredentialSlot::Pqc)).await),
        StageResult::Idempotent
    );
    assert_eq!(top(&b), ML_DSA_65);
    assert_eq!(generation(&node), 1);

    // The credential list of the operator appears beside the key that it certifies, and only there.
    let list = |s: &VolumeSpec| {
        format!(
            "-----BEGIN CERTIFICATE PROPERTIES-----\nAAA=\n-----END CERTIFICATE PROPERTIES-----\n{}",
            read(s.target.join("tls.crt"))
        )
    };
    let with_list = |n, list: String| PodBinding {
        pqc_credential_list_pem: list,
        ..binding(n, TrafficCohort::Canary)
    };
    op.bindings(
        NS,
        POLICY,
        vec![with_list(1, list(&a)), with_list(2, list(&a))],
    )
    .await;
    assert_eq!(
        result(&op.directive(directive(1, CredentialSlot::Pqc)).await),
        StageResult::Idempotent
    );
    for f in ["credentials.pem", "pqc/credentials.pem"] {
        assert_eq!(read(a.target.join(f)), list(&a), "{f}");
        assert!(!b.target.join(f).exists(), "{f}: the list of another key");
    }
    assert!(!a.target.join("classical/credentials.pem").exists());

    // A removed binding keeps the cohort and the credentials of the mounted volume until
    // unpublish, and stops renewal.
    let before = read(a.target.join("tls.crt"));
    op.bindings(NS, POLICY, vec![binding(2, TrafficCohort::Canary)])
        .await;
    assert_eq!(
        result(&op.directive(directive(1, CredentialSlot::Pqc)).await),
        StageResult::Idempotent
    );
    assert_eq!(read(a.target.join("tls.crt")), before);
    let e = node
        .agent
        .rotate(&va, CredentialSlot::Classical)
        .await
        .unwrap_err();
    assert!(e.contains("no PodBinding"), "{e}");
    assert_eq!(read(a.target.join("tls.crt")), before);
    // The fence still advances while a volume has no binding.
    assert_eq!(
        result(&op.directive(directive(2, CredentialSlot::Pqc)).await),
        StageResult::Applied
    );

    // A reconnect in the middle: the operator sends the full state again after the hello.
    op.disconnect();
    op.wait_hellos(2).await;
    op.bindings(
        NS,
        POLICY,
        vec![
            binding(1, TrafficCohort::Canary),
            binding(2, TrafficCohort::Canary),
        ],
    )
    .await;
    assert_eq!(
        result(&op.directive(directive(2, CredentialSlot::Pqc)).await),
        StageResult::Idempotent
    );
    node.agent
        .rotate(&va, CredentialSlot::Classical)
        .await
        .unwrap();
    assert_eq!(generation(&node), 2);

    for s in [&a, &b] {
        node.agent.unpublish(&s.volume_id, &s.target).await.unwrap();
    }
    node.kill().await;
}

fn node_generation(agent: &Agent) -> u64 {
    agent
        .fence_snapshots()
        .iter()
        .find(|f| f.policy_name == POLICY)
        .map_or(0, |f| f.generation)
}

/// A policy that keeps the certificate of its user sends no SDS plan. Its Envoy pods get only the
/// telemetry client certificate, and the volumes of other modes keep their classical certificate.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "mounts tmpfs: run as root on Linux"]
async fn directives_without_an_sds_plan() {
    let dir = tempfile::tempdir().unwrap();
    let op = FakeOperator::start(dir.path(), "127.0.0.1:0").await;
    let node = Node::start(dir.path(), &op, Duration::from_secs(2)).await;
    op.wait_hellos(1).await;
    let kept = |generation| StageDirective {
        sds_plan: None,
        stek_ring: None,
        ..directive(generation, CredentialSlot::Classical)
    };
    let pods = |n: std::ops::RangeInclusive<u8>| {
        n.map(|n| binding(n, TrafficCohort::Unspecified))
            .collect::<Vec<_>>()
    };
    let res = |s: &str| format!("epitaxy/{NS}/{POLICY}/{s}");
    let only_telemetry = |op: &FakeOperator| {
        let issued = op.issued();
        !issued.is_empty()
            && issued
                .iter()
                .all(|r| r.slot() == CredentialSlot::TelemetryClient)
    };

    op.bindings(NS, POLICY, pods(1..=2)).await;
    let a = spec(dir.path(), 1, Mode::Telemetry, None);
    node.agent.publish(a.clone()).await.unwrap();
    let sock = a.target.join("sds.sock");
    assert_eq!(result(&op.directive(kept(1)).await), StageResult::Applied);
    SdsWatch::open(&sock, "epitaxy/telemetry-client")
        .await
        .next()
        .await;
    assert!(only_telemetry(&op));

    // A rollback does not wait for the certificate of the access log.
    op.set_issuing(false);
    let b = spec(dir.path(), 2, Mode::Telemetry, None);
    node.agent.publish(b.clone()).await.unwrap();
    let ack = op.directive(kept(2)).await;
    assert_eq!(result(&ack), StageResult::Applied, "{}", ack.detail);

    // After a restart, the volume record still says that the pod needs no classical certificate.
    node.kill().await;
    op.disconnect();
    op.set_issuing(true);
    let node = Node::start(dir.path(), &op, Duration::from_secs(2)).await;
    op.wait_hellos(2).await;
    op.bindings(NS, POLICY, pods(1..=2)).await;
    SdsWatch::open(&sock, "epitaxy/telemetry-client")
        .await
        .next()
        .await;
    assert!(only_telemetry(&op));

    // The policy moves to a delivery mode with an issuer: the same volume then serves the certificate.
    op.bindings(NS, POLICY, pods(1..=3)).await;
    let c = spec(dir.path(), 3, Mode::Sds, None);
    node.agent.publish(c.clone()).await.unwrap();
    let ack = op.directive(directive(3, CredentialSlot::Classical)).await;
    assert_eq!(result(&ack), StageResult::Applied, "{}", ack.detail);
    SdsWatch::open(&sock, &res("canary")).await.next().await;

    // A directive without a plan removes no certificate that a volume serves.
    assert_eq!(result(&op.directive(kept(4)).await), StageResult::Applied);
    for r in ["baseline", "canary"] {
        SdsWatch::open(&c.target.join("sds.sock"), &res(r))
            .await
            .next()
            .await;
    }

    // The volumes of the other modes still hold back the acknowledgement until they have one.
    op.set_issuing(false);
    let (d, e) = (
        spec(dir.path(), 4, Mode::Sds, None),
        spec(dir.path(), 5, Mode::Files, None),
    );
    op.bindings(NS, POLICY, pods(1..=4)).await;
    node.agent.publish(d.clone()).await.unwrap();
    assert_eq!(
        result(&op.directive(kept(5)).await),
        StageResult::ApplyFailed
    );
    node.agent.unpublish(&d.volume_id, &d.target).await.unwrap();
    op.bindings(NS, POLICY, pods(1..=5)).await;
    node.agent.publish(e.clone()).await.unwrap_err();
    assert_eq!(
        result(&op.directive(kept(5)).await),
        StageResult::ApplyFailed
    );

    for s in [&a, &b, &c, &e] {
        node.agent.unpublish(&s.volume_id, &s.target).await.unwrap();
    }
    node.kill().await;
}

/// The kernel sends SIGIO to the holder when another process needs the file, and SIGIO ends a
/// process by default.
fn ignore_sigio() {
    use nix::libc;
    // SAFETY: `SIG_IGN` runs no handler.
    #[allow(unsafe_code)]
    unsafe {
        libc::signal(libc::SIGIO, libc::SIG_IGN)
    };
}

/// A write lease: an open by another process waits until the holder closes its descriptor.
fn lease(f: &std::fs::File) -> std::io::Result<()> {
    use nix::libc;
    use std::os::fd::AsRawFd;
    ignore_sigio();
    // SAFETY: `f` is open, and F_SETLEASE takes an integer.
    #[allow(unsafe_code)]
    let r = unsafe { libc::fcntl(f.as_raw_fd(), libc::F_SETLEASE, libc::F_WRLCK) };
    nix::errno::Errno::result(r).map(drop).map_err(Into::into)
}

/// A read delegation: a change in the directory waits until the holder closes its descriptor.
/// `None` on a kernel before 6.19.
fn delegate(dir: &Path) -> Option<std::fs::File> {
    use nix::libc;
    use std::os::fd::AsRawFd;
    #[repr(C)]
    struct Delegation {
        flags: u32,
        kind: u16,
        pad: u16,
    }
    const F_SETDELEG: i32 = 1024 + 16;
    ignore_sigio();
    let f = std::fs::File::open(dir).unwrap();
    let d = Delegation {
        flags: 0,
        kind: libc::F_RDLCK as u16,
        pad: 0,
    };
    // SAFETY: `f` is open, and `d` has the layout of `struct delegation`.
    #[allow(unsafe_code)]
    let r = unsafe { libc::fcntl(f.as_raw_fd(), F_SETDELEG, &raw const d) };
    match nix::errno::Errno::result(r) {
        Ok(_) => Some(f),
        Err(nix::errno::Errno::EINVAL) => None,
        Err(e) => panic!("F_SETDELEG: {e}"),
    }
}

/// The author of a pod chooses the policy in the volume. Only a binding from the operator gives the
/// pod the ticket keys of that policy.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "mounts tmpfs: run as root on Linux"]
async fn ticket_keys_need_a_binding() {
    let dir = tempfile::tempdir().unwrap();
    let op = FakeOperator::start(dir.path(), "127.0.0.1:0").await;
    let node = Node::start(dir.path(), &op, Duration::from_secs(20)).await;
    op.wait_hellos(1).await;
    let names = ["stek", "stek-canary"].map(|s| format!("epitaxy/{NS}/{POLICY}/{s}"));
    let nothing = async |w: &mut SdsWatch| {
        let r = tokio::time::timeout(Duration::from_millis(500), w.next()).await;
        assert!(
            r.is_err(),
            "a pod without a binding got {}",
            r.unwrap().name
        );
    };
    let with_ring = |generation, key: u8| {
        let mut d = directive(generation, CredentialSlot::Classical);
        d.stek_ring = Some(EpochStekRing {
            active: Some(StekKey {
                epoch: u64::from(key),
                key: vec![key; 80],
            }),
            ..Default::default()
        });
        d
    };
    let apply = async |d: StageDirective, want: StageResult| {
        let ack = op.directive(d).await;
        assert_eq!(result(&ack), want, "{}", ack.detail);
    };

    // Directive and volume before the binding. The policy has a binding for another pod only.
    apply(with_ring(1, 1), StageResult::Applied).await;
    let other = vec![binding(2, TrafficCohort::Unspecified)];
    op.bindings(NS, POLICY, other.clone()).await;
    let a = spec(dir.path(), 1, Mode::Sds, None);
    node.agent.publish(a.clone()).await.unwrap();
    let sock = a.target.join("sds.sock");
    let mut watches = Vec::new();
    for n in &names {
        let mut w = SdsWatch::open(&sock, n).await;
        nothing(&mut w).await;
        watches.push(w);
    }
    apply(with_ring(2, 2), StageResult::Applied).await;
    node.agent.tick();
    for w in &mut watches {
        nothing(w).await;
    }

    // The open streams get the keys as soon as the binding arrives.
    let both = vec![
        binding(1, TrafficCohort::Unspecified),
        binding(2, TrafficCohort::Unspecified),
    ];
    op.bindings(NS, POLICY, both.clone()).await;
    let mut served = Vec::new();
    for w in &mut watches {
        served.push(w.next().await);
    }
    assert_eq!(ticket_keys(&served[0]), [vec![2; 80]]);

    // A pod that loses its binding gets no new keys. It keeps the last ones, also on a new stream.
    op.bindings(NS, POLICY, other).await;
    apply(with_ring(3, 3), StageResult::Applied).await;
    node.agent.tick();
    for ((w, n), old) in watches.iter_mut().zip(&names).zip(&served) {
        nothing(w).await;
        assert_eq!(&SdsWatch::open(&sock, n).await.next().await, old);
    }
    op.bindings(NS, POLICY, both.clone()).await;
    assert_eq!(ticket_keys(&watches[0].next().await), [vec![3; 80]]);

    // After a restart, the directive alone gives no keys either.
    node.kill().await;
    op.disconnect();
    let node = Node::start(dir.path(), &op, Duration::from_secs(20)).await;
    op.wait_hellos(2).await;
    apply(with_ring(3, 3), StageResult::Idempotent).await;
    let mut w = SdsWatch::open(&sock, &names[0]).await;
    nothing(&mut w).await;
    op.bindings(NS, POLICY, both).await;
    assert_eq!(ticket_keys(&w.next().await), [vec![3; 80]]);

    node.agent.unpublish(&a.volume_id, &a.target).await.unwrap();
    node.kill().await;
}

/// A pod does what it can to block the agent in its volume. The other policies of the node, and a
/// restart of the agent, must not wait.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "mounts tmpfs: run as root on Linux"]
async fn a_hostile_volume_does_not_stop_the_agent() {
    const SOON: Duration = Duration::from_secs(10);
    let dir = tempfile::tempdir().unwrap();
    let op = FakeOperator::start(dir.path(), "127.0.0.1:0").await;
    let node = Node::start(dir.path(), &op, Duration::from_secs(5)).await;
    op.wait_hellos(1).await;
    let own = vec![
        binding(1, TrafficCohort::Baseline),
        binding(2, TrafficCohort::Baseline),
    ];
    let hostile = |n, mode| VolumeSpec {
        policy: PolicyKey::new("attacker", "own").unwrap(),
        ..spec(dir.path(), n, mode, None)
    };
    let (files, sds) = (hostile(1, Mode::Files), hostile(2, Mode::Sds));
    op.bindings("attacker", "own", own.clone()).await;
    node.agent.publish(files.clone()).await.unwrap();
    node.agent.publish(sds.clone()).await.unwrap();
    let others = async |generation, want: StageResult| {
        let d = directive(generation, CredentialSlot::Classical);
        let ack = tokio::time::timeout(SOON, op.directive(d))
            .await
            .expect("another policy waits for the hostile volume");
        assert_eq!(result(&ack), want, "{}", ack.detail);
    };
    others(1, StageResult::Applied).await;

    let crt = files.target.join("..data/tls.crt");
    std::fs::remove_file(&crt).unwrap();
    nix::unistd::mkfifo(&crt, nix::sys::stat::Mode::from_bits_truncate(0o444)).unwrap();
    op.bindings("attacker", "own", own.clone()).await;
    node.agent.tick();
    others(2, StageResult::Applied).await;
    let v = node.agent.volume(&files.volume_id).unwrap();
    node.agent
        .rotate(&v, CredentialSlot::Classical)
        .await
        .unwrap();
    assert_eq!(leaf_alg(&read(crt.clone())), EC_PUBLIC_KEY);

    let Some(held) = delegate(&files.target) else {
        println!("this kernel has no F_SETDELEG");
        for s in [&files, &sds] {
            node.agent.unpublish(&s.volume_id, &s.target).await.unwrap();
        }
        return node.kill().await;
    };
    let before = read(crt.clone());
    let e = node
        .agent
        .rotate(&v, CredentialSlot::Classical)
        .await
        .unwrap_err();
    assert_eq!(read(crt.clone()), before, "{e}");
    op.bindings("attacker", "own", own.clone()).await;
    node.agent.tick();
    others(3, StageResult::Applied).await;
    drop(held);
    v.ready(&[CredentialSlot::Classical].into(), SOON)
        .await
        .unwrap();
    assert_ne!(read(crt), before);

    // A restart binds the sockets again.
    node.kill().await;
    op.disconnect();
    let held = delegate(&sds.target).unwrap();
    let started = Instant::now();
    let node = Node::start(dir.path(), &op, Duration::from_secs(5)).await;
    op.wait_hellos(2).await;
    others(3, StageResult::Idempotent).await;
    assert!(started.elapsed() < SOON, "{:?}", started.elapsed());
    drop(held);
    op.bindings("attacker", "own", own).await;
    let vol = std::fs::File::open(&sds.target).unwrap();
    let connected = async {
        use std::os::fd::AsRawFd;
        let short = format!("/proc/self/fd/{}/sds.sock", vol.as_raw_fd());
        while tokio::net::UnixStream::connect(&short).await.is_err() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    tokio::time::timeout(SOON, connected)
        .await
        .expect("the socket is back");
    drop(vol);

    for s in [&files, &sds] {
        node.agent.unpublish(&s.volume_id, &s.target).await.unwrap();
        assert!(!mounted(&s.target));
    }
    node.kill().await;
}
