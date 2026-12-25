// SPDX-License-Identifier: Apache-2.0

//! A real Envoy, the image that Envoy Gateway v1.10.1 pins, against the SDS socket of a volume.
//! `make test-agent-envoy` runs it as root on Linux with Docker.

#![cfg(target_os = "linux")]

mod common;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use common::*;
use credential_agent::agent::{Agent, Config, Mode, PolicyKey, VolumeSpec};
use credential_agent::stek::{DRAIN_TICK, removes};
use credential_agent::sync::{self, SyncConfig, Uplink};
use proto::agility::v1::*;
use proto::channel::{self, TokenFile};
use rustls::pki_types::ServerName;

const ENVOY: &str = "docker.io/envoyproxy/envoy:distroless-v1.40.2@sha256:09ca6f2140a61ad8df11779a4a30d52b48433d444466328494f9188c9c35eded";
const NS: &str = "shop";
const POLICY: &str = "web-pqc";

fn res(s: &str) -> String {
    format!("epitaxy/{NS}/{POLICY}/{s}")
}

fn bootstrap(node: &str, admin: u16, baseline: u16, canary: u16) -> String {
    let sds = r#"{"resource_api_version": "V3", "api_config_source": {"api_type": "GRPC", "transport_api_version": "V3", "grpc_services": [{"envoy_grpc": {"cluster_name": "sds"}}]}}"#;
    // As in the listeners of the operator: no connection before the certificate and the keys.
    let required = format!(r#"{{"initial_fetch_timeout": "0s", {}"#, &sds[1..]);
    let listener = |name: &str, port: u16| {
        format!(
            r#"{{"name": "{name}", "address": {{"socket_address": {{"address": "127.0.0.1", "port_value": {port}}}}},
  "filter_chains": [{{"filters": [{{"name": "envoy.filters.network.http_connection_manager", "typed_config": {{
      "@type": "type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager",
      "stat_prefix": "{name}", "delayed_close_timeout": "0s", "http_filters": [{{"name": "envoy.filters.http.router", "typed_config": {{"@type": "type.googleapis.com/envoy.extensions.filters.http.router.v3.Router"}}}}],
      "route_config": {{"virtual_hosts": [{{"name": "all", "domains": ["*"], "routes": [{{"match": {{"prefix": "/"}}, "direct_response": {{"status": 200, "body": {{"inline_string": "{name}"}}}}}}]}}]}}}}}}],
    "transport_socket": {{"name": "envoy.transport_sockets.tls", "typed_config": {{
      "@type": "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext",
      "require_client_certificate": false,
      "session_ticket_keys_sds_secret_config": {{"name": "{stek}", "sds_config": {required}}},
      "common_tls_context": {{"tls_params": {{"tls_minimum_protocol_version": "TLSv1_3"}},
        "tls_certificate_sds_secret_configs": [{{"name": "{cert}", "sds_config": {required}}}],
        "validation_context_sds_secret_config": {{"name": "{trust}", "sds_config": {sds}}}}}}}}}}}]}}"#,
            // Each chain has its own ticket keys, so a baseline ticket never resumes on the canary.
            stek = res(if name == "canary" {
                "stek-canary"
            } else {
                "stek"
            }),
            cert = res(name),
            trust = res("trust"),
        )
    };
    format!(
        r#"{{"node": {{"id": "{node}", "cluster": "gateway"}},
"admin": {{"address": {{"socket_address": {{"address": "127.0.0.1", "port_value": {admin}}}}}}},
"static_resources": {{
  "listeners": [{}, {}],
  "clusters": [
    {{"name": "sds", "type": "STATIC",
      "typed_extension_protocol_options": {{"envoy.extensions.upstreams.http.v3.HttpProtocolOptions": {{
        "@type": "type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions", "explicit_http_config": {{"http2_protocol_options": {{}}}}}}}},
      "load_assignment": {{"cluster_name": "sds", "endpoints": [{{"lb_endpoints": [{{"endpoint": {{"address": {{"pipe": {{"path": "/var/run/epitaxy/sds/sds.sock"}}}}}}}}]}}]}}}},
    {{"name": "telemetry", "type": "STATIC",
      "load_assignment": {{"cluster_name": "telemetry", "endpoints": [{{"lb_endpoints": [{{"endpoint": {{"address": {{"socket_address": {{"address": "127.0.0.1", "port_value": 4317}}}}}}}}]}}]}},
      "transport_socket": {{"name": "envoy.transport_sockets.tls", "typed_config": {{
        "@type": "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext",
        "common_tls_context": {{"tls_certificate_sds_secret_configs": [{{"name": "epitaxy/telemetry-client", "sds_config": {sds}}}],
          "validation_context_sds_secret_config": {{"name": "epitaxy/telemetry-trust", "sds_config": {sds}}}}}}}}}}}]}}}}"#,
        listener("baseline", baseline),
        listener("canary", canary),
    )
}

struct Container(String);

impl Drop for Container {
    fn drop(&mut self) {
        if std::thread::panicking()
            && let Ok(out) = std::process::Command::new("docker")
                .args(["logs", &self.0])
                .output()
        {
            eprintln!(
                "Envoy log:\n{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        }
        let _ = std::process::Command::new("docker")
            .args(["rm", "-f", &self.0])
            .output();
    }
}

/// Below 32768, where the ports of outgoing connections start: such a connection could take the port
/// before Envoy listens on it.
fn free_port() -> u16 {
    use std::sync::atomic::{AtomicU16, Ordering};
    static NEXT: AtomicU16 = AtomicU16::new(20_000);
    std::iter::repeat_with(|| NEXT.fetch_add(1, Ordering::Relaxed))
        .find(|p| std::net::TcpListener::bind(("127.0.0.1", *p)).is_ok())
        .unwrap()
}

struct Client(Arc<rustls::ClientConfig>);

struct Handshake {
    /// When the TLS handshake completed.
    at: Instant,
    leaf_alg: String,
    leaf: Vec<u8>,
    resumed: bool,
}

impl Client {
    /// With `resume`, the client keeps tickets. Both listeners decrypt the same tickets, so the
    /// certificate checks use a client without resumption.
    fn new(trust_pem: &str, resume: bool) -> Self {
        use rustls::pki_types::{CertificateDer, pem::PemObject};
        let mut roots = rustls::RootCertStore::empty();
        for c in CertificateDer::pem_slice_iter(trust_pem.as_bytes()) {
            roots.add(c.unwrap()).unwrap();
        }
        let config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        let mut config = config;
        if !resume {
            config.resumption = rustls::client::Resumption::disabled();
        }
        Self(Arc::new(config))
    }

    /// One full TLS connection that reads the response, so the client also takes the ticket.
    fn handshake(&self, port: u16) -> std::io::Result<Handshake> {
        let mut tcp = TcpStream::connect(("127.0.0.1", port))?;
        let name = ServerName::try_from(format!("web.{NS}.svc")).unwrap();
        let mut conn =
            rustls::ClientConnection::new(self.0.clone(), name).map_err(std::io::Error::other)?;
        while conn.is_handshaking() {
            conn.complete_io(&mut tcp)?;
        }
        let at = Instant::now();
        let mut tls = rustls::Stream::new(&mut conn, &mut tcp);
        let mut body = String::new();
        // HTTP answers after the request, so the handshake completes before the response.
        tls.write_all(b"GET / HTTP/1.1\r\nHost: web\r\nConnection: close\r\n\r\n")?;
        tls.read_to_string(&mut body)?;
        if !body.starts_with("HTTP/1.1 200") {
            return Err(std::io::Error::other(format!(
                "unexpected response {body:?}"
            )));
        }
        let leaf = conn
            .peer_certificates()
            .and_then(|c| c.first())
            .ok_or_else(|| std::io::Error::other("no certificate"))?;
        let pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            b64(leaf)
        );
        Ok(Handshake {
            at,
            leaf_alg: leaf_alg(&pem),
            leaf: leaf.to_vec(),
            resumed: conn.handshake_kind() == Some(rustls::HandshakeKind::Resumed),
        })
    }

    /// Envoy accepts once it has every secret of the listener.
    fn wait(&self, port: u16) -> Handshake {
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            match self.handshake(port) {
                Ok(h) => return h,
                // An external process has no readiness event, so the client retries.
                Err(_) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(50))
                }
                Err(e) => panic!("Envoy on port {port} did not serve TLS: {e}"),
            }
        }
    }
}

fn b64(b: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in b.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            out.push(if i <= c.len() {
                T[(n >> (18 - 6 * i) & 63) as usize] as char
            } else {
                '='
            });
        }
    }
    out
}

fn directive(generation: u64, canary: CredentialSlot, ring: EpochStekRing) -> StageDirective {
    StageDirective {
        policy_namespace: NS.into(),
        policy_name: POLICY.into(),
        generation,
        payload_digest: digest(generation as u8),
        stage: MigrationStage::PurePqcCanary.into(),
        sds_plan: Some(plan((NS, POLICY), canary)),
        stek_ring: Some(ring),
        fuse: Some(FuseParameters {
            distinct_prefixes: 3,
            window: Some(Duration::from_secs(10).try_into().unwrap()),
            min_failure_ratio_bps: 2000,
        }),
        pqc_signature_algorithm: "ML-DSA-65".into(),
        ..Default::default()
    }
}

fn ring(active: u8, draining: &[u8]) -> EpochStekRing {
    EpochStekRing {
        active: Some(StekKey {
            epoch: u64::from(active),
            key: vec![active; 80],
        }),
        draining: draining
            .iter()
            .map(|e| StekKey {
                epoch: u64::from(*e),
                key: vec![*e; 80],
            })
            .collect(),
        drain_start: Some(SystemTime::now().into()),
        drain_duration: Some(Duration::from_secs(3600).try_into().unwrap()),
    }
}

fn uid(n: u8) -> String {
    format!("00000001-0000-4000-8000-0000000000{n:02x}")
}

/// One node: a fake operator, an agent with one SDS volume, and an Envoy on that socket.
struct Side {
    op: FakeOperator,
    agent: Arc<Agent>,
    spec: VolumeSpec,
    binding: PodBinding,
    admin: u16,
    baseline: u16,
    canary: u16,
    container: Option<Container>,
    _stop: tokio::sync::watch::Sender<bool>,
}

impl Side {
    async fn start(
        dir: &std::path::Path,
        n: u8,
        uid: String,
        first: StageDirective,
        like: Option<&FakeOperator>,
    ) -> Self {
        let side = Self::unbound(dir, n, uid, first, like).await;
        side.bind().await;
        side
    }

    /// Without a binding for the pod.
    async fn unbound(
        dir: &std::path::Path,
        n: u8,
        uid: String,
        first: StageDirective,
        like: Option<&FakeOperator>,
    ) -> Self {
        let dir = dir.join(format!("node-{n}"));
        std::fs::create_dir_all(&dir).unwrap();
        let op = match like {
            Some(other) => FakeOperator::start_like(&dir, "127.0.0.1:0", other).await,
            None => FakeOperator::start(&dir, "127.0.0.1:0").await,
        };
        let agent = Agent::start(
            Config {
                node_name: format!("node-{n}"),
                kubelet_dir: dir.join("kubelet"),
                state_dir: dir.join("state"),
                issue_timeout: Duration::from_secs(20),
            },
            Arc::new(Uplink::default()),
        )
        .unwrap();
        let (stop, rx) = tokio::sync::watch::channel(false);
        let cfg = SyncConfig {
            address: op.addr.clone(),
            server_name: op.server_name.clone(),
            tls: Arc::new(channel::client_config(&op.ca_file).unwrap()),
            token: TokenFile(op.token_file.clone()),
            version: "test".into(),
        };
        tokio::spawn(sync::run(agent.clone(), cfg, rx));
        tokio::spawn(agent.clone().run_ticks());
        op.wait_hellos(1).await;
        let binding = PodBinding {
            pod_uid: uid.clone(),
            cohort: TrafficCohort::Unspecified.into(),
            spiffe_id: format!("spiffe://cluster.local/ns/{NS}/sa/gateway"),
            dns_names: vec![format!("web.{NS}.svc")],
            ..Default::default()
        };
        assert_eq!(op.directive(first).await.result(), StageResult::Applied);
        let spec = VolumeSpec {
            volume_id: format!("csi-envoy-{n}"),
            target: dir.join(format!(
                "kubelet/pods/{uid}/volumes/kubernetes.io~csi/sds/mount"
            )),
            mode: Mode::Sds,
            policy: PolicyKey::new(NS, POLICY).unwrap(),
            pod_namespace: "envoy-gateway-system".into(),
            pod_name: format!("envoy-{n}"),
            pod_uid: uid,
            fs_group: None,
        };
        agent.publish(spec.clone()).await.unwrap();
        let (admin, baseline, canary) = (free_port(), free_port(), free_port());
        let boot = write(
            &dir,
            "envoy.json",
            &bootstrap(&format!("envoy-{n}"), admin, baseline, canary),
        );
        std::fs::set_permissions(&boot, std::os::unix::fs::PermissionsExt::from_mode(0o644))
            .unwrap();
        let out = std::process::Command::new("docker")
            .args(["run", "-d", "--network", "host"])
            .arg("-v")
            .arg(format!("{}:/var/run/epitaxy/sds", spec.target.display()))
            .arg("-v")
            .arg(format!("{}:/etc/envoy/envoy.json:ro", boot.display()))
            .args([
                ENVOY,
                "-c",
                "/etc/envoy/envoy.json",
                "--log-level",
                "info",
                "--disable-hot-restart",
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        Self {
            op,
            agent,
            spec,
            binding,
            admin,
            baseline,
            canary,
            container: Some(Container(
                String::from_utf8(out.stdout).unwrap().trim().into(),
            )),
            _stop: stop,
        }
    }

    async fn bind(&self) {
        let bindings = vec![self.binding.clone()];
        self.op.bindings(NS, POLICY, bindings).await;
        let slots = [
            CredentialSlot::Classical,
            CredentialSlot::Pqc,
            CredentialSlot::TelemetryClient,
        ];
        self.agent
            .volume(&self.spec.volume_id)
            .unwrap()
            .ready(&slots.into(), Duration::from_secs(20))
            .await
            .unwrap();
    }

    /// A counter or gauge from the Envoy admin interface.
    fn stat(&self, name: &str) -> Option<u64> {
        let mut tcp = TcpStream::connect(("127.0.0.1", self.admin)).ok()?;
        write!(
            tcp,
            "GET /stats?filter=^{name}$ HTTP/1.1\r\nHost: admin\r\nConnection: close\r\n\r\n"
        )
        .ok()?;
        let mut body = String::new();
        tcp.read_to_string(&mut body).ok()?;
        body.lines()
            .find_map(|l| l.strip_prefix(&format!("{name}: "))?.trim().parse().ok())
    }

    async fn stop(mut self) {
        self.agent.close().await;
        drop(self.container.take());
        self.agent
            .unpublish(&self.spec.volume_id, &self.spec.target)
            .await
            .unwrap();
    }
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(f).await.unwrap()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "runs Envoy in Docker and mounts tmpfs: run as root on Linux"]
async fn envoy_serves_agent_secrets_and_falls_back_on_a_trip() {
    let dir = tempfile::tempdir().unwrap();
    // Two nodes of one cluster: the same issuers and the same ring. Envoy resumes a ticket only
    // when the certificates and the trust of the two contexts match.
    let one = Side::start(
        dir.path(),
        1,
        uid(1),
        directive(1, CredentialSlot::Pqc, ring(2, &[1])),
        None,
    )
    .await;
    let two = Side::start(
        dir.path(),
        2,
        uid(2),
        directive(1, CredentialSlot::Pqc, ring(2, &[1])),
        Some(&one.op),
    )
    .await;
    let trust = one.op.trust();
    let (client, resuming) = (Arc::new(Client::new(&trust, false)), || {
        Client::new(&trust, true)
    });
    let (b1, c1, c2) = (one.baseline, one.canary, two.canary);
    let (b0, c0) = blocking({
        let c = client.clone();
        move || (c.wait(b1), c.wait(c1))
    })
    .await;
    blocking({
        let c = client.clone();
        let (b2, c2) = (two.baseline, two.canary);
        move || (c.wait(b2), c.wait(c2))
    })
    .await;
    println!("baseline leaf {}, canary leaf {}", b0.leaf_alg, c0.leaf_alg);
    assert_eq!(b0.leaf_alg, EC_PUBLIC_KEY);
    assert_eq!(
        c0.leaf_alg, ML_DSA_65,
        "Envoy serves the ML-DSA-65 canary certificate"
    );
    // The OTLP cluster has its client certificate and the internal CA to check the engine.
    for name in ["epitaxy/telemetry-client", "epitaxy/telemetry-trust"] {
        assert!(
            one.stat(&format!("sds.{name}.update_success")).unwrap_or(0) >= 1,
            "{name}"
        );
    }

    // Tickets: a reconnect resumes within a chain, also on the other node with the same ring.
    // A baseline ticket does not resume on the canary chain.
    let b2 = two.baseline;
    let (same_chain, other_node, cross) = blocking({
        let (r1, r2, r3) = (resuming(), resuming(), resuming());
        move || {
            r1.handshake(b1).unwrap();
            let same = r1.handshake(b1).unwrap().resumed;
            r2.handshake(b1).unwrap();
            let other = r2.handshake(b2).unwrap().resumed;
            r3.handshake(b1).unwrap();
            let cross = r3.handshake(c1).unwrap();
            (same, other, (cross.resumed, cross.leaf_alg))
        }
    })
    .await;
    assert!(same_chain, "baseline ticket resumes on the baseline chain");
    assert!(
        other_node,
        "baseline ticket resumes on the baseline chain of the other node"
    );
    assert_eq!(
        cross,
        (false, ML_DSA_65.to_owned()),
        "baseline ticket must not resume on the canary chain"
    );
    let canary_other_node = blocking({
        let r = resuming();
        move || {
            r.handshake(c1).unwrap();
            r.handshake(c2).unwrap().resumed
        }
    })
    .await;
    assert!(
        canary_other_node,
        "canary ticket resumes on the canary chain of the other node"
    );

    // A new ring without the old epoch makes Envoy reject the old ticket.
    let r = Arc::new(resuming());
    blocking({
        let r = r.clone();
        move || r.handshake(b1).unwrap()
    })
    .await;
    assert_eq!(
        one.op
            .directive(directive(2, CredentialSlot::Pqc, ring(3, &[])))
            .await
            .result(),
        StageResult::Applied
    );
    let after = blocking(move || {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let h = r.handshake(b1).unwrap();
            if !h.resumed || Instant::now() > deadline {
                return h;
            }
        }
    })
    .await;
    assert!(!after.resumed, "the old ticket no longer resumes");

    // Rotation without a restart.
    let v = one.agent.volume(&one.spec.volume_id).unwrap();
    one.agent
        .rotate(&v, CredentialSlot::Classical)
        .await
        .unwrap();
    let rotated = blocking({
        let (c, old) = (client.clone(), b0.leaf.clone());
        move || {
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                let h = c.handshake(b1).unwrap();
                if h.leaf != old || Instant::now() > deadline {
                    return h;
                }
            }
        }
    })
    .await;
    assert_ne!(
        rotated.leaf, b0.leaf,
        "Envoy serves the rotated certificate"
    );

    // Fuse trip: measure from the trip to the first handshake with the classical fallback.
    let mut samples = Vec::new();
    for round in 0..5u64 {
        let generation = 3 + 2 * round;
        let d = directive(generation, CredentialSlot::Pqc, ring(3, &[]));
        assert_eq!(one.op.directive(d).await.result(), StageResult::Applied);
        blocking({
            let c = client.clone();
            move || {
                let deadline = Instant::now() + Duration::from_secs(10);
                while c.handshake(c1).unwrap().leaf_alg != ML_DSA_65 && Instant::now() < deadline {}
            }
        })
        .await;
        let started = Instant::now();
        for p in 1..=3u8 {
            one.agent.outcome(CanaryOutcome {
                policy_namespace: NS.into(),
                policy_name: POLICY.into(),
                rollout_generation: generation,
                remote_addr: vec![10, p, 0, 1],
                post_sh_abort: true,
                at: None,
            });
        }
        let (n, elapsed) = blocking({
            let c = client.clone();
            move || {
                let mut n = 0;
                loop {
                    n += 1;
                    let h = c.handshake(c1).unwrap();
                    if h.leaf_alg == EC_PUBLIC_KEY {
                        return (n, h.at - started);
                    }
                    assert!(started.elapsed() < Duration::from_secs(5), "no fallback");
                }
            }
        })
        .await;
        println!(
            "round {round}: trip to first fallback handshake {elapsed:?} after {n} handshakes"
        );
        samples.push(elapsed);
        // Clear the trip for the next round with the acknowledgement in the next directive.
        let mut d = directive(generation + 1, CredentialSlot::Pqc, ring(3, &[]));
        d.acknowledged_trip_generation = generation;
        assert_eq!(one.op.directive(d).await.result(), StageResult::Applied);
    }
    samples.sort();
    println!(
        "trip to fallback handshake: min {:?} median {:?} max {:?}",
        samples[0], samples[2], samples[4]
    );
    assert!(
        samples[4] < Duration::from_millis(250),
        "target: at most 250 ms"
    );
    one.stop().await;
    two.stop().await;
}

/// Envoy starts before the operator knows the pod. It waits, and serves as soon as the binding is
/// there.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "runs Envoy in Docker and mounts tmpfs: run as root on Linux"]
async fn envoy_becomes_ready_when_the_binding_arrives() {
    let dir = tempfile::tempdir().unwrap();
    let first = directive(1, CredentialSlot::Pqc, ring(1, &[]));
    let side = Side::unbound(dir.path(), 1, uid(1), first, None).await;
    let deadline = Instant::now() + Duration::from_secs(60);
    while side.stat("cluster.sds.upstream_rq_active").unwrap_or(0) == 0 {
        assert!(Instant::now() < deadline, "Envoy asked for no secret");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    let client = Arc::new(Client::new(&side.op.trust(), false));
    let ports = [side.baseline, side.canary];
    for p in ports {
        let c = client.clone();
        let served = blocking(move || c.handshake(p).is_ok()).await;
        assert!(!served, "port {p} serves without a binding");
    }
    side.bind().await;
    let bound = Instant::now();
    blocking(move || ports.map(|p| client.wait(p).at)).await;
    println!("Envoy serves {:?} after the certificates", bound.elapsed());
    side.stop().await;
}

/// The drain on a fleet of proxies. Each client has one ticket from before the rotation and comes
/// back at some time to some proxy. The share of resumed sessions must fall in small steps, so the
/// full handshakes do not come at once.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "runs Envoy in Docker and mounts tmpfs: run as root on Linux"]
async fn resumption_falls_step_by_step_over_the_fleet() {
    const PROXIES: usize = 6;
    const DRAIN: Duration = Duration::from_secs(60);
    const EVERY: Duration = Duration::from_secs(5);
    // Pod UIDs whose hash puts them at even steps of the drain.
    let threshold = |u: &str| (0..=10_000).find(|bps| removes(u, 1, *bps)).unwrap();
    let step = 10_000 / PROXIES as u32;
    let mut fleet: Vec<(u32, String)> = Vec::new();
    for i in 0..PROXIES as u32 {
        let middle = i * step + step / 2;
        let found = (0..).map(|k: u64| format!("00000001-0000-4000-8000-{k:012x}"));
        let u = found
            .into_iter()
            .find(|u| threshold(u).abs_diff(middle) < 100)
            .unwrap();
        fleet.push((threshold(&u), u));
    }
    let dir = tempfile::tempdir().unwrap();
    let mut sides: Vec<Side> = Vec::new();
    for (i, (_, u)) in fleet.iter().enumerate() {
        let first = directive(1, CredentialSlot::Pqc, ring(1, &[]));
        let like = sides.first().map(|s| &s.op);
        let side = Side::start(dir.path(), i as u8 + 1, u.clone(), first, like).await;
        sides.push(side);
    }
    let ports: Vec<u16> = sides.iter().map(|s| s.baseline).collect();
    let trust = sides[0].op.trust();
    let rounds = ((DRAIN + 2 * DRAIN_TICK).as_secs() / EVERY.as_secs()) as usize + 1;
    // A client uses a ticket once, so each measurement has its own client.
    let clients: Vec<Vec<Client>> = blocking({
        let ports = ports.clone();
        move || {
            for p in &ports {
                Client::new(&trust, false).wait(*p);
            }
            let ticket = |i: usize| {
                let c = Client::new(&trust, true);
                c.handshake(ports[i % ports.len()]).unwrap();
                c
            };
            (0..rounds)
                .map(|r| (0..ports.len()).map(|i| ticket(r + i)).collect())
                .collect()
        }
    })
    .await;

    let rotated = EpochStekRing {
        drain_duration: Some(DRAIN.try_into().unwrap()),
        ..ring(2, &[1])
    };
    let started = Instant::now();
    for s in &sides {
        let d = directive(2, CredentialSlot::Pqc, rotated.clone());
        assert_eq!(s.op.directive(d).await.result(), StageResult::Applied);
    }
    let mut accepts: Vec<Vec<bool>> = Vec::new();
    let mut last = None;
    for (round, clients) in clients.into_iter().enumerate() {
        tokio::time::sleep_until((started + EVERY * round as u32).into()).await;
        let ports = ports.clone();
        let (resumed, clients) = blocking(move || {
            let r: Vec<bool> = clients
                .iter()
                .zip(&ports)
                .map(|(c, p)| c.handshake(*p).unwrap().resumed)
                .collect();
            (r, clients)
        })
        .await;
        println!(
            "{:>3} s: {} of {PROXIES} proxies resume an old ticket",
            EVERY.as_secs() * round as u64,
            resumed.iter().filter(|r| **r).count()
        );
        accepts.push(resumed);
        last = Some(clients);
    }
    assert!(
        accepts[0].iter().all(|r| *r),
        "every proxy resumes at the start"
    );
    assert!(
        accepts.last().unwrap().iter().all(|r| !*r),
        "no proxy resumes after the drain"
    );
    for (i, (bps, _)) in fleet.iter().enumerate() {
        let at = accepts.iter().position(|r| !r[i]).unwrap();
        assert!(
            accepts[at..].iter().all(|r| !r[i]),
            "proxy {i} took a drained ticket again"
        );
        // The agent looks at the drain every 10 s.
        let due = DRAIN * *bps / 10_000;
        let seen = EVERY * at as u32;
        assert!(
            seen + EVERY >= due && seen <= due + DRAIN_TICK + EVERY,
            "proxy {i} rejects from {seen:?}, due at {due:?}"
        );
    }
    let counts: Vec<usize> = accepts
        .iter()
        .map(|r| r.iter().filter(|a| **a).count())
        .collect();
    assert!(
        counts.windows(2).all(|w| w[0] - w[1] <= 2),
        "the proxies reject old tickets one after the other: {counts:?}"
    );
    // The full handshake gave a new ticket, which every proxy resumes.
    let clients = last.unwrap();
    let again = blocking(move || {
        clients
            .iter()
            .zip(ports.iter().cycle().skip(1))
            .all(|(c, p)| c.handshake(*p).unwrap().resumed)
    })
    .await;
    assert!(again, "tickets of the new epoch resume on every proxy");
    for s in sides {
        s.stop().await;
    }
}
