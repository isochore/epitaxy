// SPDX-License-Identifier: Apache-2.0

//! The whole probe against real stacks on the real kernel sensor. Two network namespaces joined by veth; the peers run as
//! processes in a fake kubepods tree, so attribution walks real cgroups. The probe
//! runs in-process with a test cluster and sends to an in-process `TelemetryIngest`
//! and `NodeLocal` server. Each case asserts the flows that reach the engine.
//!
//! Peers: OpenSSL 3.5 `s_server`, rustls with aws-lc-rs (this binary, started with
//! `peer`), quic-go (`EPITAXY_GOPEER`), OpenSSH 10. `make test-probe` builds them
//! and runs the test as root. An argument filters cases by name.

#[path = "peers.rs"]
mod peers;
#[path = "rig.rs"]
mod rig;

use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::ops::{Deref, DerefMut};
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use probe::cluster::{Policy, RATCHET_STRICT};
use proto::agility::v1::{FlowCryptoSummary, KernelGuardSelfTest, Role, TrafficCohort, Transport};
use rig::{Rig, T, WAIT, check, handshakes, pod, sh, sum};

const NAME: &str = "epitaxy-probe-net";
const NS_S: &str = "epitaxy-probe-net-s";
const NS_C: &str = "epitaxy-probe-net-c";
const IF_S: &str = "vpu0";
const IF_C: &str = "vpu1";
const ADDR_S: &str = "10.232.0.1";
const ADDR_C: &str = "10.232.0.2";
const QUIC_CLIENT_PORT: u16 = 24100;
const ADDR6_S: &str = "fd00:232::1";
const ADDR6_C: &str = "fd00:232::2";
const WEB_UID: &str = "11111111-2222-4333-8444-000000000001";
const CLIENT_UID: &str = "11111111-2222-4333-8444-000000000002";
const DB_UID: &str = "11111111-2222-4333-8444-000000000003";
/// Quota table size of the test probe; the overflow case uses more prefixes.
const MAX_PREFIXES: usize = 8;
const HANDSHAKE_CAP: u32 = 10;
const ALERT_CAP: u32 = 2;
struct Env {
    rig: Rig,
    other_ca: PathBuf,
    ports: Ports,
    exe: String,
    gopeer: String,
}

impl Deref for Env {
    type Target = Rig;
    fn deref(&self) -> &Rig {
        &self.rig
    }
}

impl DerefMut for Env {
    fn deref_mut(&mut self) -> &mut Rig {
        &mut self.rig
    }
}

#[derive(Clone, Copy)]
struct Ports {
    tls13: u16,
    tls13_v6: u16,
    hrr: u16,
    tls12: u16,
    mtls: u16,
    strict: u16,
    quic_v1: u16,
    quic_v2: u16,
    ssh: u16,
}

fn source(i: u8, j: u8) -> String {
    format!("10.233.{i}.{j}")
}

impl Env {
    fn new() -> Result<Self, String> {
        let mut cmds = vec![
            format!("ip link add {IF_S} netns {NS_S} type veth peer name {IF_C} netns {NS_C}"),
            format!("ip -n {NS_S} addr add {ADDR_S}/24 dev {IF_S}"),
            format!("ip -n {NS_C} addr add {ADDR_C}/24 dev {IF_C}"),
            format!("ip -n {NS_S} -6 addr add {ADDR6_S}/64 dev {IF_S} nodad"),
            format!("ip -n {NS_C} -6 addr add {ADDR6_C}/64 dev {IF_C} nodad"),
            format!("ip -n {NS_S} link set {IF_S} up"),
            format!("ip -n {NS_C} link set {IF_C} up"),
            format!("ip -n {NS_S} route add 10.233.0.0/16 dev {IF_S}"),
        ];
        // Source addresses in many /24 prefixes for the quota cases.
        for i in 1..=80u8 {
            cmds.push(format!(
                "ip -n {NS_C} addr add {}/32 dev {IF_C}",
                source(i, 2)
            ));
        }
        let pods = vec![
            pod(
                WEB_UID,
                "web-0",
                "web",
                ADDR_S,
                &[
                    ("app", "web"),
                    ("epitaxy.isochore.github.io/cohort", "canary"),
                ],
            ),
            pod(
                CLIENT_UID,
                "client-0",
                "client",
                ADDR_C,
                &[("app", "client")],
            ),
            pod(
                DB_UID,
                "db-0",
                "db",
                "",
                &[("app", "db"), (RATCHET_STRICT, "true")],
            ),
        ];
        let mut rig = Rig::new(NAME, &cmds, &pods)?;
        let (srv_crt, srv_key) = rig.pki.server("server", &["server.test", ADDR_S, ADDR6_S]);
        let other_ca = peers::Pki::new(&{
            let d = rig.dir.path().join("other");
            fs::create_dir_all(&d).map_err(|e| e.to_string())?;
            d
        })
        .ca;
        let exe = std::env::current_exe()
            .map_err(|e| e.to_string())?
            .display()
            .to_string();
        let gopeer = std::env::var("EPITAXY_GOPEER").map_err(|_| "EPITAXY_GOPEER is not set")?;
        let ports = Ports {
            tls13: 24001,
            tls13_v6: 24002,
            hrr: 24003,
            tls12: 24004,
            mtls: 24005,
            strict: 24006,
            quic_v1: 24007,
            quic_v2: 24008,
            ssh: 24009,
        };
        let ss = |accept: String, extra: &str| -> Vec<String> {
            let mut v: Vec<String> = ["openssl", "s_server", "-quiet", "-www", "-accept"]
                .map(String::from)
                .to_vec();
            v.push(accept);
            v.extend([
                "-cert".into(),
                srv_crt.clone(),
                "-key".into(),
                srv_key.clone(),
            ]);
            v.extend(extra.split_whitespace().map(String::from));
            v
        };
        let ca = rig.pki.ca.display().to_string();
        for (uid, argv) in [
            (WEB_UID, ss(format!("{ADDR_S}:{}", ports.tls13), "")),
            (WEB_UID, ss(format!("[{ADDR6_S}]:{}", ports.tls13_v6), "")),
            (
                WEB_UID,
                ss(
                    format!("{ADDR_S}:{}", ports.hrr),
                    "-groups SecP256r1MLKEM768",
                ),
            ),
            (WEB_UID, ss(format!("{ADDR_S}:{}", ports.tls12), "-tls1_2")),
            (
                WEB_UID,
                ss(
                    format!("{ADDR_S}:{}", ports.mtls),
                    &format!("-Verify 1 -CAfile {ca}"),
                ),
            ),
            (DB_UID, ss(format!("{ADDR_S}:{}", ports.strict), "")),
        ] {
            let a: Vec<&str> = argv.iter().map(String::as_str).collect();
            let c = rig.spawn(uid, "s", &a)?;
            rig.servers.push(c);
        }
        for (port, version) in [(ports.quic_v1, "1"), (ports.quic_v2, "2")] {
            let c = rig.spawn(
                WEB_UID,
                "s",
                &[
                    &gopeer,
                    "-mode",
                    "quic-server",
                    "-addr",
                    &format!("{ADDR_S}:{port}"),
                    "-version",
                    version,
                    "-retry",
                    "-n",
                    "100",
                    "-cert",
                    &srv_crt,
                    "-key",
                    &srv_key,
                ],
            )?;
            rig.servers.push(c);
        }
        let host_key = rig.dir.path().join("ssh_host_ed25519");
        sh(&format!(
            "ssh-keygen -q -t ed25519 -N '' -f {}",
            host_key.display()
        ))?;
        let sshd_cfg = rig.dir.path().join("sshd_config");
        fs::write(
            &sshd_cfg,
            format!(
                "Port {}\nListenAddress {ADDR_S}\nHostKey {}\nPidFile none\nUsePAM no\nStrictModes no\n\
                 KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n",
                ports.ssh,
                host_key.display()
            ),
        )
        .map_err(|e| e.to_string())?;
        fs::create_dir_all("/run/sshd").map_err(|e| e.to_string())?;
        let sshd = rig.spawn(
            WEB_UID,
            "s",
            &[
                "/usr/sbin/sshd",
                "-D",
                "-e",
                "-f",
                &sshd_cfg.display().to_string(),
            ],
        )?;
        rig.servers.push(sshd);
        for p in [
            ports.tls13,
            ports.hrr,
            ports.tls12,
            ports.mtls,
            ports.strict,
            ports.ssh,
            ports.tls13_v6,
        ] {
            rig.wait_listen(p, "-t")?;
        }
        for p in [ports.quic_v1, ports.quic_v2] {
            rig.wait_listen(p, "-u")?;
        }

        let policy = Policy {
            namespace: "shop".into(),
            name: "web-pqc".into(),
            created: "2026-01-01T00:00:00Z".into(),
            downstream: false,
            selector: Some(
                k8s_openapi::apimachinery::pkg::apis::meta::v1::LabelSelector {
                    match_labels: Some([("app".to_owned(), "web".to_owned())].into()),
                    ..Default::default()
                },
            ),
            stage: "HybridCanary".into(),
            rollout_generation: 3,
            seed: 0,
            weight_bps: 500,
            socket_reset: false,
            may_reject: false,
            min_kem_level: 3,
            handshake_cap: HANDSHAKE_CAP,
            alert_cap: ALERT_CAP,
        };
        rig.start_probe(pods, vec![policy], MAX_PREFIXES)?;
        Ok(Self {
            rig,
            other_ca,
            ports,
            exe,
            gopeer,
        })
    }

    /// Runs the rustls client peer in the client pod.
    fn client(&self, args: &[&str]) -> Result<(usize, usize), String> {
        let ca = self.pki.ca.display().to_string();
        let mut argv = vec![self.exe.as_str(), "peer", "--ca", ca.as_str()];
        argv.extend_from_slice(args);
        let out = self.run(CLIENT_UID, "c", &argv)?;
        let line = out
            .lines()
            .find(|l| l.starts_with("ok "))
            .ok_or_else(|| format!("peer output: {out}"))?;
        let v: Vec<usize> = line
            .split_whitespace()
            .filter_map(|w| w.parse().ok())
            .collect();
        Ok((v[0], v[1]))
    }
}

fn server_from(prefix: &'static str) -> impl Fn(&FlowCryptoSummary) -> bool {
    move |f| f.role == Role::Server as i32 && f.peer_identity == prefix && f.workload_name == "web"
}

// ---------------------------------------------------------------- cases

fn self_test_and_attribution(env: &mut Env) -> T {
    let (ok, _) = env.client(&[
        "--src",
        &source(1, 2),
        "--dst",
        &format!("{ADDR_S}:{}", env.ports.tls13),
    ])?;
    check!(ok == 1, "handshake");
    let s = env.wait("server flow", server_from("10.233.1.0/24"), |f| {
        sum(f, handshakes) >= 1
    })?;
    let f = &s[0];
    check!(
        (
            f.workload_namespace.as_str(),
            f.workload_kind.as_str(),
            f.workload_name.as_str()
        ) == ("shop", "Deployment", "web"),
        "{f:?}"
    );
    check!(
        (
            f.policy_namespace.as_str(),
            f.policy_name.as_str(),
            f.rollout_generation
        ) == ("shop", "web-pqc", 3),
        "{f:?}"
    );
    check!(f.cohort == TrafficCohort::Canary as i32, "cohort label");
    // The client end: its pod, and the server pod as peer.
    let c = env.wait(
        "client flow",
        |f| {
            f.role == Role::Client as i32
                && f.workload_name == "client"
                && f.peer_identity == "shop/web-0"
        },
        |f| sum(f, |x| x.handshake_success_count) >= 1,
    )?;
    check!(
        c[0].cohort == TrafficCohort::Unspecified as i32 && c[0].policy_name.is_empty(),
        "{:?}",
        c[0]
    );
    let batches = env.engine.batches.lock().unwrap().clone();
    check!(
        batches.iter().all(
            |b| b.kernel_guard_self_test == KernelGuardSelfTest::Passed as i32
                && b.node_name == "node-a"
        ),
        "self-test result"
    );
    check!(
        batches
            .iter()
            .all(|b| b.window_start.as_ref().map(|t| (t.seconds, t.nanos))
                < b.window_end.as_ref().map(|t| (t.seconds, t.nanos))
                && b.counters.is_some()),
        "windows"
    );
    // The probe connection to the engine is in cgroup_skip: no feedback loop.
    check!(
        env.flows()
            .iter()
            .all(|f| !f.peer_identity.starts_with("127.") && f.workload_kind != "Host"),
        "a probe connection was observed"
    );
    // The canary connection reached the agent socket for the local fuse.
    let end = Instant::now() + WAIT;
    while env
        .agent
        .outcomes
        .lock()
        .unwrap()
        .iter()
        .all(|o| o.remote_addr != [10, 233, 1, 2])
    {
        check!(Instant::now() < end, "no canary outcome");
        std::thread::sleep(Duration::from_millis(100));
    }
    let o = env
        .agent
        .outcomes
        .lock()
        .unwrap()
        .iter()
        .find(|o| o.remote_addr == [10, 233, 1, 2])
        .cloned()
        .unwrap();
    check!(
        (
            o.policy_name.as_str(),
            o.rollout_generation,
            o.post_sh_abort
        ) == ("web-pqc", 3, false),
        "{o:?}"
    );
    Ok(())
}

fn groups(env: &mut Env) -> T {
    let dst = format!("{ADDR_S}:{}", env.ports.tls13);
    env.client(&["--src", &source(2, 2), "--dst", &dst, "--groups", "hybrid"])?;
    env.client(&[
        "--src",
        &source(3, 2),
        "--dst",
        &dst,
        "--groups",
        "classical",
    ])?;
    let h = env.wait("hybrid", server_from("10.233.2.0/24"), |f| {
        sum(f, |x| x.handshake_success_count) >= 1
    })?;
    check!(
        (h[0].named_group, h[0].group_class, h[0].tls_version) == (0x11ec, 2, 0x0304),
        "{:?}",
        h[0]
    );
    check!(
        h[0].caller_offered_groups.contains(&0x11ec) && h[0].key_share_groups == [0x11ec],
        "{:?}",
        h[0]
    );
    let c = env.wait("classical", server_from("10.233.3.0/24"), |f| {
        sum(f, |x| x.handshake_success_count) >= 1
    })?;
    check!(
        (c[0].named_group, c[0].group_class) == (0x001d, 0),
        "{:?}",
        c[0]
    );
    check!(
        c[0].caller_offered_groups.is_empty() && c[0].offered_groups == [0x001d],
        "{:?}",
        c[0]
    );
    check!(
        c[0].min_observed_mss_bytes > 1000 && c[0].cipher_suite != 0,
        "{:?}",
        c[0]
    );
    // IPv6: a /48 peer.
    env.client(&[
        "--src",
        ADDR6_C,
        "--dst",
        &format!("[{ADDR6_S}]:{}", env.ports.tls13_v6),
    ])?;
    env.wait("ipv6", server_from("fd00:232::/48"), |f| {
        sum(f, |x| x.handshake_success_count) >= 1
    })?;
    Ok(())
}

fn hello_retry(env: &mut Env) -> T {
    // OpenSSL sends one key share, for the first group; the server wants the second.
    let ca = env.pki.ca.display().to_string();
    let dst = format!("{ADDR_S}:{}", env.ports.hrr);
    env.run(
        CLIENT_UID,
        "c",
        &[
            "sh",
            "-c",
            r#"printf 'GET / HTTP/1.0\r\n\r\n' | openssl s_client -quiet -connect "$0" -CAfile "$1" -groups X25519:SecP256r1MLKEM768"#,
            &dst,
            &ca,
        ],
    )?;
    let f = env.wait(
        "hrr",
        // The main client address is the IP of the client pod.
        |f| {
            f.role == Role::Server as i32
                && f.peer_identity == "shop/client-0"
                && f.transport == Transport::TcpTls as i32
        },
        |f| sum(f, |x| x.handshake_success_count) >= 1,
    )?;
    check!(
        f[0].hello_retry_count == 1 && f[0].named_group == 0x11eb && f[0].quic_retry_count == 0,
        "{:?}",
        f[0]
    );
    check!(
        f[0].key_share_groups == [0x11eb],
        "the second ClientHello: {:?}",
        f[0]
    );
    Ok(())
}

fn psk(env: &mut Env) -> T {
    let (ok, _) = env.client(&[
        "--src",
        &source(5, 2),
        "--dst",
        &format!("{ADDR_S}:{}", env.ports.tls13),
        "--count",
        "2",
    ])?;
    check!(ok == 2, "two handshakes");
    let f = env.wait("psk", server_from("10.233.5.0/24"), |f| {
        sum(f, |x| x.handshake_success_count) >= 2
    })?;
    check!(
        sum(&f, |x| x.psk_resumed_count) == 1 && sum(&f, |x| x.psk_ke_count) == 0,
        "{f:?}"
    );
    Ok(())
}

fn tls12(env: &mut Env) -> T {
    env.client(&[
        "--src",
        &source(6, 2),
        "--dst",
        &format!("{ADDR_S}:{}", env.ports.tls12),
        "--tls12",
        "--groups",
        "tls12",
    ])?;
    let f = env.wait("tls12", server_from("10.233.6.0/24"), |f| {
        sum(f, |x| x.handshake_success_count) >= 1
    })?;
    check!(
        f[0].tls_version == 0x0303 && f[0].named_group == 0x001d && f[0].group_class == 0,
        "{:?}",
        f[0]
    );
    let pem = fs::read(env.dir.path().join("server.crt")).map_err(|e| e.to_string())?;
    let leaf = wire::x509::from_pem(&pem)
        .remove(0)
        .map_err(|e| e.to_string())?;
    check!(
        f[0].cert_sig_oid == leaf.signature_algorithm_oid,
        "leaf {}: {:?}",
        leaf.signature_algorithm_oid,
        f[0]
    );
    let chain = &f[0].server_certificates;
    check!(
        chain.len() == 1
            && chain[0].sha256_fingerprint == leaf.sha256
            && chain[0].signature_algorithm_oid == leaf.signature_algorithm_oid,
        "{chain:?}"
    );
    let c = env.wait(
        "tls12 client",
        |f| f.role == Role::Client as i32 && f.tls_version == 0x0303 && f.workload_name == "client",
        |f| !f.is_empty(),
    )?;
    check!(
        c[0].cert_sig_oid == leaf.signature_algorithm_oid,
        "{:?}",
        c[0]
    );
    Ok(())
}

fn aborts(env: &mut Env) -> T {
    let other = env.other_ca.display().to_string();
    let (ok, fail) = env.client(&[
        "--src",
        &source(7, 2),
        "--dst",
        &format!("{ADDR_S}:{}", env.ports.tls13),
        "--ca-override",
        &other,
    ])?;
    check!((ok, fail) == (0, 1), "client rejects the server");
    let c = env.wait("client abort", server_from("10.233.7.0/24"), |f| {
        sum(f, |x| x.abort_client_alert_count) >= 1
    })?;
    check!(
        c[0].post_sh_abort_count == 1 && c[0].prefix_capped_failure_count == 1,
        "{:?}",
        c[0]
    );
    let (ok, fail) = env.client(&[
        "--src",
        &source(8, 2),
        "--dst",
        &format!("{ADDR_S}:{}", env.ports.mtls),
    ])?;
    check!((ok, fail) == (0, 1), "server requires a client certificate");
    let s = env.wait("server abort", server_from("10.233.8.0/24"), |f| {
        sum(f, |x| x.abort_server_alert_count) >= 1
    })?;
    check!(
        s[0].alert_counts_by_desc
            .keys()
            .all(|d| [116, 255].contains(d)),
        "{:?}",
        s[0]
    );
    // Post-ServerHello aborts reach the fuse as failures.
    check!(
        env.agent
            .outcomes
            .lock()
            .unwrap()
            .iter()
            .any(|o| o.remote_addr == [10, 233, 7, 2] && o.post_sh_abort),
        "fuse outcome"
    );
    Ok(())
}

fn quic(env: &mut Env) -> T {
    // The second connection to each server comes from the same port as the first one, and the client
    // closes it directly after the handshake.
    let (v1, v2) = ((env.ports.quic_v1, "1"), (env.ports.quic_v2, "2"));
    for ((port, version), count) in [(v1, "1"), (v2, "1"), (v1, "0"), (v2, "0")] {
        env.run(
            CLIENT_UID,
            "c",
            &[
                &env.gopeer,
                "-mode",
                "quic-client",
                "-addr",
                &format!("{ADDR_S}:{port}"),
                "-src",
                &format!("{ADDR_C}:{QUIC_CLIENT_PORT}"),
                "-version",
                version,
                "-count",
                count,
                "-ca",
                &env.pki.ca.display().to_string(),
            ],
        )?;
    }
    let s = env.wait(
        "quic server",
        |f| {
            f.transport == Transport::Quic as i32
                && f.role == Role::Server as i32
                && f.workload_name == "web"
        },
        |f| sum(f, |x| x.handshake_success_count) >= 4,
    )?;
    check!(
        s.iter()
            .all(|f| f.named_group == 0x11ec && f.tls_version == 0x0304 && f.is_quic_listener),
        "{s:?}"
    );
    check!(
        sum(&s, |x| x.quic_retry_count) == 4 && sum(&s, |x| x.hello_retry_count) == 0,
        "{s:?}"
    );
    let versions: std::collections::BTreeSet<u32> = s.iter().map(|f| f.quic_version).collect();
    check!(
        versions == [1, 0x6b33_43cf].into(),
        "QUIC v1 and v2: {versions:?}"
    );
    let c = env.wait(
        "quic client",
        |f| f.transport == Transport::Quic as i32 && f.role == Role::Client as i32,
        |f| sum(f, |x| x.handshake_success_count) >= 4,
    )?;
    check!(
        sum(&c, |x| x.quic_retry_count) == 0 && c.iter().all(|f| f.peer_identity == "shop/web-0"),
        "{c:?}"
    );
    Ok(())
}

fn ssh(env: &mut Env) -> T {
    for kex in ["mlkem768x25519-sha256", "curve25519-sha256"] {
        let _ = env.run(
            CLIENT_UID,
            "c",
            &[
                "ssh",
                "-F",
                "/dev/null",
                "-o",
                "BatchMode=yes",
                "-o",
                "StrictHostKeyChecking=no",
                "-o",
                "UserKnownHostsFile=/dev/null",
                "-o",
                &format!("KexAlgorithms={kex}"),
                "-p",
                &env.ports.ssh.to_string(),
                &format!("nobody@{ADDR_S}"),
                "true",
            ],
        );
    }
    let s = env.wait(
        "ssh server",
        |f| f.transport == Transport::Ssh as i32 && f.role == Role::Server as i32,
        |f| f.len() >= 2,
    )?;
    let kexes: Vec<(&str, i32)> = s
        .iter()
        .map(|f| (f.ssh_kex.as_str(), f.group_class))
        .collect();
    check!(
        kexes.contains(&("mlkem768x25519-sha256", 2)) && kexes.contains(&("curve25519-sha256", 0)),
        "{s:?}"
    );
    check!(
        s.iter()
            .all(|f| f.handshake_success_count == 1 && !f.ssh_host_key_alg.is_empty()),
        "{s:?}"
    );
    env.wait(
        "ssh client",
        |f| {
            f.transport == Transport::Ssh as i32
                && f.role == Role::Client as i32
                && f.workload_name == "client"
        },
        |f| f.len() >= 2,
    )?;
    Ok(())
}

fn alert_flood(env: &mut Env) -> T {
    let other = env.other_ca.display().to_string();
    let n = 30;
    let (_, fail) = env.client(&[
        "--src",
        &source(11, 2),
        "--dst",
        &format!("{ADDR_S}:{}", env.ports.tls13),
        "--ca-override",
        &other,
        "--count",
        &n.to_string(),
    ])?;
    check!(fail == n, "all fail");
    let f = env.wait("flood", server_from("10.233.11.0/24"), |f| {
        sum(f, |x| x.abort_client_alert_count) >= n as u64
    })?;
    check!(
        f.iter()
            .all(|w| w.prefix_capped_failure_count <= u64::from(ALERT_CAP)),
        "per window: {f:?}"
    );
    check!(
        f.iter()
            .all(|w| w.prefix_capped_failure_count <= w.prefix_capped_handshake_count),
        "{f:?}"
    );
    check!(
        sum(&f, |x| x.prefix_capped_failure_count) < n as u64,
        "the cap held: {f:?}"
    );
    Ok(())
}

fn masking_flood(env: &mut Env) -> T {
    let dst = format!("{ADDR_S}:{}", env.ports.tls13);
    let other = env.other_ca.display().to_string();
    let flood = {
        let ca = env.pki.ca.display().to_string();
        env.spawn(
            CLIENT_UID,
            "c",
            &[
                &env.exe,
                "peer",
                "--ca",
                &ca,
                "--src",
                &source(12, 2),
                "--dst",
                &dst,
                "--count",
                "200",
            ],
        )?
    };
    for i in 13..16 {
        env.client(&[
            "--src",
            &source(i, 2),
            "--dst",
            &dst,
            "--ca-override",
            &other,
            "--count",
            "2",
        ])?;
    }
    flood.wait_with_output().map_err(|e| e.to_string())?;
    let flooder = env.wait("flooder", server_from("10.233.12.0/24"), |f| {
        sum(f, |x| x.handshake_success_count) >= 200
    })?;
    check!(
        flooder
            .iter()
            .all(|w| w.prefix_capped_handshake_count <= u64::from(HANDSHAKE_CAP)),
        "{flooder:?}"
    );
    let mut failed = 0;
    for p in ["10.233.13.0/24", "10.233.14.0/24", "10.233.15.0/24"] {
        let f = env.wait(p, server_from(p), |f| {
            sum(f, |x| x.abort_client_alert_count) >= 2
        })?;
        failed += sum(&f, |x| x.prefix_capped_failure_count);
    }
    // Each failing prefix keeps all its failures (2 = ALERT_CAP), whatever the flood did.
    check!(failed == 6, "failures counted: {failed}");
    Ok(())
}

fn prefix_overflow(env: &mut Env) -> T {
    let srcs: Vec<String> = (20..60).map(|i| source(i, 2)).collect();
    let mut args = vec!["--dst".to_owned(), format!("{ADDR_S}:{}", env.ports.tls13)];
    for s in &srcs {
        args.extend(["--src".to_owned(), s.clone()]);
    }
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    let (ok, _) = env.client(&a)?;
    check!(ok == srcs.len(), "{ok} handshakes");
    let in_range = |f: &FlowCryptoSummary| {
        f.role == Role::Server as i32
            && f.peer_identity
                .strip_prefix("10.233.")
                .and_then(|r| r.split('.').next()?.parse::<u8>().ok())
                .is_some_and(|i| (20..60).contains(&i))
    };
    let f = env.wait("overflow", in_range, |f| {
        sum(f, |x| x.handshake_success_count) >= 40
    })?;
    let capped = sum(&f, |x| x.prefix_capped_handshake_count);
    // Per window at most MAX_PREFIXES own buckets plus one shared overflow bucket.
    check!(capped < 40, "capped {capped} of 40");
    let batches = env.engine.batches.lock().unwrap().clone();
    for b in &batches {
        let w: u64 = b
            .flows
            .iter()
            .filter(|f| in_range(f))
            .map(|f| f.prefix_capped_handshake_count)
            .sum();
        check!(
            w <= MAX_PREFIXES as u64 + u64::from(HANDSHAKE_CAP),
            "window {w}"
        );
    }
    Ok(())
}

fn engine_away_and_back(env: &mut Env) -> T {
    env.engine.down.store(true, Ordering::Relaxed);
    // The batch in flight when the engine goes away is lost; two windows later the
    // uplink buffers.
    std::thread::sleep(Duration::from_millis(2500));
    let before = env.engine.batches.lock().unwrap().len();
    let (ok, _) = env.client(&[
        "--src",
        &source(70, 2),
        "--dst",
        &format!("{ADDR_S}:{}", env.ports.tls13),
    ])?;
    check!(ok == 1, "handshake");
    std::thread::sleep(Duration::from_secs(3));
    check!(
        env.engine.batches.lock().unwrap().len() == before,
        "the engine was away"
    );
    env.engine.down.store(false, Ordering::Relaxed);
    env.wait("buffered flow", server_from("10.233.70.0/24"), |f| {
        sum(f, |x| x.handshake_success_count) >= 1
    })?;
    Ok(())
}

fn kernel_guard(env: &mut Env) -> T {
    let dst = format!("{ADDR_S}:{}", env.ports.strict);
    let start = Instant::now();
    let (ok, fail) = env.client(&[
        "--src",
        &source(71, 2),
        "--dst",
        &dst,
        "--groups",
        "classical",
    ])?;
    check!((ok, fail) == (0, 1), "the classical client is blocked");
    check!(
        start.elapsed() < Duration::from_secs(5),
        "blocked after {:?}",
        start.elapsed()
    );
    let f = env.wait(
        "blocked",
        |f| f.workload_name == "db" && f.role == Role::Server as i32,
        |f| sum(f, |x| x.guard_blocked_count) >= 1,
    )?;
    check!(
        f[0].named_group == 0x001d && f[0].prefix_capped_handshake_count == 0,
        "{:?}",
        f[0]
    );
    let (ok, _) = env.client(&["--src", &source(72, 2), "--dst", &dst, "--groups", "hybrid"])?;
    check!(ok == 1, "a hybrid client passes");
    let text = env.metrics.prometheus();
    check!(
        text.lines().any(
            |l| l.starts_with("epitaxy_security_downgrade_anomalies_total{")
                && l.contains("layer=\"kernel\"")
        ),
        "downgrade metric"
    );
    Ok(())
}

/// The validation and the policy rule of the real engine, on every flow of the run.
fn engine_accepts_every_flow(env: &mut Env) -> T {
    use cbom::model::{self, Limits, Model, PodInfo, Selector, WorkloadKey};
    let mut m = Model::new(Limits::default(), "cluster.local");
    for (uid, name, app) in [
        (WEB_UID, "web-0", "web"),
        (CLIENT_UID, "client-0", "client"),
        (DB_UID, "db-0", "db"),
    ] {
        m.cluster.upsert_pod(PodInfo {
            uid: uid.into(),
            namespace: "shop".into(),
            name: name.into(),
            node: "node-a".into(),
            ips: vec![],
            labels: [("app".to_owned(), app.to_owned())].into(),
            service_account: "default".into(),
            workload: WorkloadKey::new("shop", "Deployment", app),
            owner: None,
            secrets: vec![],
            sa_token: false,
            mirror: false,
            started: 0,
        });
    }
    m.cluster.policies.insert(
        ("shop".into(), "web-pqc".into()),
        model::Policy {
            namespace: "shop".into(),
            name: "web-pqc".into(),
            execution_mode: "ReplicaCanary".into(),
            selector: Some(Selector {
                labels: [("app".to_owned(), "web".to_owned())].into(),
                expressions: vec![],
            }),
            ..Default::default()
        },
    );
    let flows = env.flows();
    check!(!flows.is_empty(), "no flows");
    for f in &flows {
        let key = m
            .flow_workload("node-a", f)
            .map_err(|e| format!("rejected as {e}: {f:?}"))?;
        m.ingest_flow("node-a", f, 1)
            .map_err(|e| format!("rejected as {e}: {f:?}"))?;
        check!(
            f.policy_name.is_empty()
                || m.cluster
                    .policy_on_node(&f.policy_namespace, &f.policy_name, &key, "node-a"),
            "policy of another workload: {f:?}"
        );
    }
    println!("     the engine accepts {} flows", flows.len());
    Ok(())
}

fn shutdown_keeps_links(env: &mut Env) -> T {
    env.stop.store(true, Ordering::Relaxed);
    env.sensor
        .take()
        .expect("sensor")
        .join()
        .map_err(|_| "join")?
        .map_err(|e| e.to_string())?;
    let links = fs::read_dir(env.pins.join("links"))
        .map_err(|e| e.to_string())?
        .count();
    check!(links == 3, "{links} pinned links");
    // A handshake after the stop still runs the pinned programs: the strict floor holds.
    let (ok, fail) = env.client(&[
        "--src",
        &source(73, 2),
        "--dst",
        &format!("{ADDR_S}:{}", env.ports.strict),
        "--groups",
        "classical",
    ])?;
    check!(
        (ok, fail) == (0, 1),
        "the guard stays after the probe exits"
    );
    Ok(())
}

// ---------------------------------------------------------------- rustls peer

fn peer(args: &[String]) -> Result<(), String> {
    use rustls::crypto::aws_lc_rs as aws;
    let mut it = args.iter();
    let (mut ca, mut srcs, mut dst, mut groups, mut count, mut tls12) = (
        String::new(),
        Vec::new(),
        String::new(),
        "default".to_owned(),
        1,
        false,
    );
    while let Some(a) = it.next() {
        let mut v = || it.next().cloned().ok_or(format!("{a} needs a value"));
        match a.as_str() {
            "--ca" | "--ca-override" => ca = v()?,
            "--src" => srcs.push(v()?),
            "--dst" => dst = v()?,
            "--groups" => groups = v()?,
            "--count" => count = v()?.parse().map_err(|e| format!("{e}"))?,
            "--tls12" => tls12 = true,
            _ => return Err(format!("unknown peer flag {a}")),
        }
    }
    let kx: Vec<&'static dyn rustls::crypto::SupportedKxGroup> = match groups.as_str() {
        "hybrid" => vec![aws::kx_group::X25519MLKEM768],
        "classical" => vec![aws::kx_group::X25519],
        // TLS 1.2 needs the curve of the ECDSA certificate in supported_groups (RFC 8422).
        "tls12" => vec![
            aws::kx_group::X25519,
            aws::kx_group::SECP256R1,
            aws::kx_group::SECP384R1,
        ],
        _ => aws::default_provider().kx_groups,
    };
    let provider = Arc::new(rustls::crypto::CryptoProvider {
        kx_groups: kx,
        ..aws::default_provider()
    });
    let mut roots = rustls::RootCertStore::empty();
    use rustls::pki_types::pem::PemObject;
    for c in rustls::pki_types::CertificateDer::pem_file_iter(&ca).map_err(|e| e.to_string())? {
        roots
            .add(c.map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
    }
    let versions: &[&rustls::SupportedProtocolVersion] = if tls12 {
        &[&rustls::version::TLS12]
    } else {
        &[&rustls::version::TLS13]
    };
    let cfg = Arc::new(
        rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)
            .map_err(|e| e.to_string())?
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    let dst: SocketAddr = dst.parse().map_err(|e| format!("{dst}: {e}"))?;
    let name = rustls::pki_types::ServerName::IpAddress(dst.ip().into());
    let (mut ok, mut fail) = (0, 0);
    for src in &srcs {
        let src: IpAddr = src.parse().map_err(|e| format!("{src}: {e}"))?;
        for _ in 0..count {
            match once(cfg.clone(), name.clone(), src, dst) {
                Ok(()) => ok += 1,
                Err(_) => fail += 1,
            }
        }
    }
    println!("ok {ok} fail {fail}");
    Ok(())
}

fn connect_from(src: IpAddr, dst: SocketAddr) -> std::io::Result<TcpStream> {
    use nix::sys::socket::{
        AddressFamily, SockFlag, SockType, SockaddrStorage, bind, connect, socket,
    };
    let fam = if dst.is_ipv4() {
        AddressFamily::Inet
    } else {
        AddressFamily::Inet6
    };
    let fd: OwnedFd = socket(fam, SockType::Stream, SockFlag::SOCK_CLOEXEC, None)?;
    bind(
        std::os::fd::AsRawFd::as_raw_fd(&fd),
        &SockaddrStorage::from(SocketAddr::new(src, 0)),
    )?;
    connect(
        std::os::fd::AsRawFd::as_raw_fd(&fd),
        &SockaddrStorage::from(dst),
    )?;
    let s = TcpStream::from(fd);
    s.set_read_timeout(Some(Duration::from_secs(10)))?;
    Ok(s)
}

fn once(
    cfg: Arc<rustls::ClientConfig>,
    name: rustls::pki_types::ServerName<'static>,
    src: IpAddr,
    dst: SocketAddr,
) -> Result<(), String> {
    let sock = connect_from(src, dst).map_err(|e| e.to_string())?;
    let conn = rustls::ClientConnection::new(cfg, name).map_err(|e| e.to_string())?;
    let mut tls = rustls::StreamOwned::new(conn, sock);
    tls.write_all(b"GET / HTTP/1.0\r\n\r\n")
        .map_err(|e| e.to_string())?;
    let mut body = Vec::new();
    match tls.read_to_end(&mut body) {
        Ok(_) => {}
        // OpenSSL -www closes without close_notify.
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && !body.is_empty() => {}
        Err(e) => return Err(e.to_string()),
    }
    if body.starts_with(b"HTTP/") {
        Ok(())
    } else {
        Err("no response".into())
    }
}

type Case = (&'static str, fn(&mut Env) -> T);

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("peer") {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        if let Err(e) = peer(&args[1..]) {
            eprintln!("{e}");
            std::process::exit(2);
        }
        return;
    }
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()),
        )
        .init();
    let filter: Vec<String> = args
        .iter()
        .filter(|a| !a.starts_with('-'))
        .cloned()
        .collect();
    let cases: &[Case] = &[
        ("self_test_and_attribution", self_test_and_attribution),
        ("groups", groups),
        ("hello_retry", hello_retry),
        ("psk", psk),
        ("tls12", tls12),
        ("aborts", aborts),
        ("quic", quic),
        ("ssh", ssh),
        ("alert_flood", alert_flood),
        ("masking_flood", masking_flood),
        ("prefix_overflow", prefix_overflow),
        ("engine_away_and_back", engine_away_and_back),
        ("kernel_guard", kernel_guard),
        ("engine_accepts_every_flow", engine_accepts_every_flow),
        ("shutdown_keeps_links", shutdown_keeps_links),
    ];
    let mut env = match Env::new() {
        Ok(e) => e,
        Err(e) => {
            eprintln!("setup: {e}");
            std::process::exit(1);
        }
    };
    let (mut pass, mut failed) = (0, Vec::new());
    for (name, f) in cases {
        if !filter.is_empty()
            && !filter.iter().any(|x| name.contains(x.as_str()))
            && *name != "self_test_and_attribution"
        {
            continue;
        }
        let t = Instant::now();
        match f(&mut env) {
            Ok(()) => {
                pass += 1;
                println!("ok   {name} ({:?})", t.elapsed());
            }
            Err(e) => {
                println!("FAIL {name}: {e}");
                failed.push(*name);
            }
        }
    }
    drop(env);
    println!(
        "probe-net: {pass} passed, {} failed {failed:?}",
        failed.len()
    );
    if !failed.is_empty() {
        std::process::exit(1);
    }
}
