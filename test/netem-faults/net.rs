// SPDX-License-Identifier: Apache-2.0

//! Network faults between real peers, seen by the whole probe and by the model of the real
//! engine. A router namespace joins the client and the server. It limits the path MTU, with or
//! without the ICMP errors, and adds loss, duplicates and reordering. The faults must never look
//! like a failure of a handshake that completed, and a path that cannot carry a hybrid
//! handshake must change the evidence that check `PathMss` of a rollout reads.
//!
//! `make faults` builds the Go peer and runs this as root. An argument filters the cases.

#[path = "../probe/peers.rs"]
mod peers;
#[path = "../probe/rig.rs"]
mod rig;

use std::process::ExitCode;
use std::time::{Duration, Instant};

use cbom::model::{Evidence, Limits, Model, PodInfo, WorkloadKey};
use cbom::status::ratio;
use probe::cluster::Pod;
use proto::agility::v1::{FlowCryptoSummary, Role};
use rig::{Rig, T, brief, check, handshakes, pod, sh, sum, until};

const NAME: &str = "valence-faults";
const ADDR_S: &str = "10.234.2.2";
const CLIENT: &str = "11111111-2222-4333-8444-0000000000ff";
/// Limits of check PathMss: the defaults of `--preflight-min-mss` and
/// `--preflight-max-retrans-ratio`.
const MIN_MSS: u32 = 1360;
const MAX_RETRANS_PER_MILLE: i64 = 20;
/// The path of an overlay network.
const PATH_MTU: u32 = 1380;

/// A case has its own server workload, so its evidence is its own.
struct Case {
    name: &'static str,
    run: fn(&Node, &Server) -> T,
    mldsa: bool,
    quic: bool,
}

const CASES: &[Case] = &[
    Case {
        name: "pmtu/icmp",
        run: pmtu_icmp,
        mldsa: false,
        quic: false,
    },
    Case {
        name: "pmtu/black_hole_client_hello",
        run: black_hole_client_hello,
        mldsa: false,
        quic: false,
    },
    Case {
        name: "pmtu/black_hole_server_flight",
        run: black_hole_server_flight,
        mldsa: true,
        quic: false,
    },
    Case {
        name: "netem/tls",
        run: netem_tls,
        mldsa: true,
        quic: false,
    },
    Case {
        name: "netem/quic",
        run: netem_quic,
        mldsa: false,
        quic: true,
    },
];

struct Server {
    workload: String,
    port: u16,
}

struct Node {
    rig: Rig,
    pods: Vec<Pod>,
    peer: String,
}

fn uid(i: usize) -> String {
    format!("11111111-2222-4333-8444-{i:012}")
}

fn router(cmd: &str) -> T {
    sh(&format!("ip netns exec {NAME}-r {cmd}"))
}

/// Undoes every fault.
fn heal() -> T {
    router(
        "sh -c 'nft flush ruleset; tc qdisc del dev rc root 2>/dev/null; tc qdisc del dev rs root 2>/dev/null; true'",
    )?;
    path_mtu(1500)?;
    // The peers cache a path MTU per destination.
    for ns in ["s", "c"] {
        sh(&format!("ip -n {NAME}-{ns} route flush cache"))?;
    }
    Ok(())
}

fn path_mtu(mtu: u32) -> T {
    router(&format!(
        "sh -c 'ip route replace 10.234.1.0/24 dev rc src 10.234.1.1 mtu lock {mtu} && \
         ip route replace 10.234.2.0/24 dev rs src 10.234.2.1 mtu lock {mtu}'"
    ))
}

fn drop_icmp_errors() -> T {
    router(
        "nft 'add table inet f; add chain inet f o { type filter hook output priority 0; }; \
         add rule inet f o icmp type destination-unreachable drop'",
    )
}

fn netem(args: &str) -> T {
    for dev in ["rc", "rs"] {
        router(&format!("tc qdisc replace dev {dev} root netem {args}"))?;
    }
    Ok(())
}

impl Node {
    fn new() -> T<Self> {
        let mut links = vec![format!("ip netns add {NAME}-r")];
        for (ns, net) in [("c", 1), ("s", 2)] {
            links.extend([
                format!("ip link add r{ns} netns {NAME}-r type veth peer name eth0 netns {NAME}-{ns}"),
                format!("ip -n {NAME}-r addr add 10.234.{net}.1/24 dev r{ns}"),
                format!("ip -n {NAME}-r link set r{ns} up"),
                format!("ip -n {NAME}-{ns} addr add 10.234.{net}.2/24 dev eth0"),
                format!("ip -n {NAME}-{ns} link set eth0 up"),
                format!("ip -n {NAME}-{ns} route add default via 10.234.{net}.1"),
                // Real links carry segments. A veth pair would carry one large packet, and the
                // router would drop it as a whole.
                format!("ip netns exec {NAME}-{ns} ethtool -K eth0 tso off gso off gro off tx-udp-segmentation off >/dev/null"),
                format!("ip netns exec {NAME}-r ethtool -K r{ns} tso off gso off gro off >/dev/null"),
            ]);
        }
        links.push(format!(
            "ip netns exec {NAME}-r sysctl -qw net.ipv4.ip_forward=1"
        ));
        let mut pods: Vec<Pod> = CASES
            .iter()
            .enumerate()
            .map(|(i, c)| {
                let w = c.name.replace(['/', '_'], "-");
                pod(&uid(i), &format!("{w}-0"), &w, "", &[])
            })
            .collect();
        pods.push(pod(CLIENT, "client-0", "client", "", &[]));
        let mut rig = Rig::new(NAME, &links, &pods)?;
        rig.start_probe(pods.clone(), Vec::new(), 4096)?;
        let d = rig.dir.path().display();
        let (ec_crt, ec_key) = rig.pki.server("ec", &["server.test"]);
        // Two ML-DSA-65 certificates: a server flight of about 14 KB.
        // Go reads an ML-DSA key only as its seed.
        let seed = "-provparam ml-dsa.output_formats=seed-only";
        let ext = "-addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign";
        sh(&format!(
            "cd {d} && {{ openssl req -x509 {seed} -newkey ML-DSA-65 -nodes -keyout ca-k.pem -out m-ca.pem -subj /CN=ca -days 2 {ext} && \
             openssl req -x509 {seed} -newkey ML-DSA-65 -nodes -keyout m.key -out m.pem -subj /CN=leaf -days 2 \
             -CA m-ca.pem -CAkey ca-k.pem -addext subjectAltName=DNS:server.test -addext basicConstraints=critical,CA:FALSE && \
             cat m-ca.pem >>m.pem; }} 2>/dev/null"
        ))?;
        let peer = std::env::var("VALENCE_GOPEER").map_err(|_| "VALENCE_GOPEER is not set")?;
        for (i, c) in CASES.iter().enumerate() {
            let (crt, key) = if c.mldsa {
                (format!("{d}/m.pem"), format!("{d}/m.key"))
            } else {
                (ec_crt.clone(), ec_key.clone())
            };
            let addr = format!("{ADDR_S}:{}", port(i));
            let mode = if c.quic { "quic-server" } else { "tls-server" };
            let args = [
                &peer, "-mode", mode, "-addr", &addr, "-cert", &crt, "-key", &key, "-n", "1000",
            ];
            let child = rig.spawn(&uid(i), "s", &args)?;
            rig.servers.push(child);
            rig.wait_listen(port(i), if c.quic { "-u" } else { "-t" })?;
        }
        Ok(Self { rig, pods, peer })
    }

    /// Runs `count` clients and returns the handshakes that worked and those that did not.
    fn clients(&self, s: &Server, count: usize, args: &[&str]) -> T<(u64, u64)> {
        let (addr, n) = (format!("{ADDR_S}:{}", s.port), count.to_string());
        let base = [
            self.peer.as_str(),
            "-mode",
            "tls-client",
            "-insecure",
            "-addr",
            &addr,
            "-count",
            &n,
        ];
        let out = self.rig.run(CLIENT, "c", &[&base, args].concat())?;
        let v: Vec<u64> = out
            .split_whitespace()
            .filter_map(|w| w.parse().ok())
            .collect();
        match v[..] {
            [ok, fail] => Ok((ok, fail)),
            _ => Err(format!("peer output {out}")),
        }
    }

    fn server_flows(&self, s: &Server) -> Vec<FlowCryptoSummary> {
        let mine =
            |f: &FlowCryptoSummary| f.workload_name == s.workload && f.role == Role::Server as i32;
        self.rig.flows().into_iter().filter(mine).collect()
    }

    /// The window sums of the engine for the server of a case.
    fn evidence(&self, s: &Server) -> T<Evidence> {
        let mut m = Model::new(Limits::default(), "cluster.local");
        for p in &self.pods {
            m.cluster.upsert_pod(PodInfo {
                uid: p.uid.clone(),
                namespace: p.namespace.clone(),
                name: p.name.clone(),
                node: "node-a".into(),
                ips: vec![],
                labels: Default::default(),
                service_account: "default".into(),
                workload: WorkloadKey::new(&p.namespace, "Deployment", &p.workload_name),
                owner: None,
                secrets: vec![],
                sa_token: false,
                mirror: false,
            });
        }
        for f in self.server_flows(s) {
            m.ingest_flow("node-a", &f, 1)
                .map_err(|e| format!("{e}: {f:?}"))?;
        }
        Ok(m.evidence(&WorkloadKey::new("shop", "Deployment", &s.workload), 1))
    }

    /// Waits until the engine evidence satisfies `done`.
    fn wait_evidence(&self, s: &Server, done: impl Fn(&Evidence) -> bool) -> T<Evidence> {
        let mut last = Ok(Evidence::default());
        until("evidence", rig::WAIT, || {
            last = self.evidence(s);
            last.as_ref().is_ok_and(&done).then_some(())
        })
        .map_err(|e| format!("{e}: {last:?} from {}", brief(&self.server_flows(s))))?;
        last
    }
}

fn retrans(e: &Evidence) -> i64 {
    ratio(e.retrans, e.handshakes, 1000)
}

fn port(case: usize) -> u16 {
    24_200 + case as u16
}

// ---------------------------------------------------------------- cases

/// The router drops large packets and says so: every handshake works, with smaller segments.
fn pmtu_icmp(n: &Node, s: &Server) -> T {
    path_mtu(PATH_MTU)?;
    let (ok, fail) = n.clients(s, 5, &[])?;
    check!((ok, fail) == (5, 0), "{ok} ok, {fail} failed");
    // The first ClientHello of a destination arrives with a hole, so its outcome can be unknown.
    let e = n.wait_evidence(s, |e| e.handshakes >= 4)?;
    let f = n.server_flows(s);
    check!(
        sum(&f, handshakes) == sum(&f, |f| f.handshake_success_count),
        "{}",
        brief(&f)
    );
    check!(
        e.mss_p1 > 0 && e.mss_p1 < MIN_MSS,
        "the MSS shows the path: {e:?}"
    );
    println!("     path MTU {PATH_MTU}: MSS p1 {} bytes", e.mss_p1);
    Ok(())
}

/// Classical callers work and the hybrid ClientHello disappears. A server sees no ClientHello and
/// so no handshake, but the evidence must stop a rollout.
fn black_hole_client_hello(n: &Node, s: &Server) -> T {
    path_mtu(PATH_MTU)?;
    drop_icmp_errors()?;
    let (ok, fail) = n.clients(s, 20, &["-classical"])?;
    check!((ok, fail) == (20, 0), "classical: {ok} ok, {fail} failed");
    let e = n.wait_evidence(s, |e| e.handshakes >= 20)?;
    check!(
        retrans(&e) <= MAX_RETRANS_PER_MILLE && e.mss_p1 >= MIN_MSS,
        "classical callers alone show no problem: {e:?}"
    );
    let (ok, fail) = n.clients(s, 1, &[])?;
    check!((ok, fail) == (0, 1), "hybrid: {ok} ok, {fail} failed");
    let e = n.wait_evidence(s, |e| retrans(e) > MAX_RETRANS_PER_MILLE)?;
    check!(
        e.handshakes == 20,
        "a lost ClientHello is no handshake: {e:?}"
    );
    println!(
        "     20 classical callers and 1 hybrid caller: {} lost or retransmitted segments per 1,000 handshakes",
        retrans(&e)
    );
    Ok(())
}

/// The large server flight disappears after a small ClientHello.
fn black_hole_server_flight(n: &Node, s: &Server) -> T {
    path_mtu(PATH_MTU)?;
    drop_icmp_errors()?;
    let (ok, fail) = n.clients(s, 1, &["-classical"])?;
    check!((ok, fail) == (0, 1), "{ok} ok, {fail} failed");
    let e = n.wait_evidence(s, |e| e.handshakes >= 1)?;
    check!(retrans(&e) > MAX_RETRANS_PER_MILLE, "{e:?}");
    let f = n.server_flows(s);
    check!(
        sum(&f, |f| f.abort_close_count) == 1 && sum(&f, |f| f.post_sh_abort_count) == 1,
        "{}",
        brief(&f)
    );
    Ok(())
}

/// Loss, duplicates and reordering in both directions, with a ClientHello and a server flight of
/// several segments. The outcome is OK or unknown, and never a failure.
fn netem_tls(n: &Node, s: &Server) -> T {
    netem("delay 2ms 1ms loss 2% duplicate 2% reorder 20% 50%")?;
    let jobs: Vec<T<(u64, u64)>> = std::thread::scope(|sc| {
        let t: Vec<_> = (0..8).map(|_| sc.spawn(|| n.clients(s, 15, &[]))).collect();
        t.into_iter().map(|t| t.join().unwrap()).collect()
    });
    let (mut ok, mut fail) = (0, 0);
    for j in jobs {
        let (o, f) = j?;
        ok += o;
        fail += f;
    }
    check!(fail == 0, "{fail} of {} handshakes failed", ok + fail);
    // A ClientHello that completes the TCP handshake reaches only the listener. The probe counts
    // it as lost, once per copy.
    let missed = || -> u64 {
        let b = n.rig.batches();
        b.iter()
            .filter_map(|b| b.counters)
            .map(|c| c.lost_handshakes)
            .sum()
    };
    let seen = |f: &[FlowCryptoSummary]| sum(f, |f| handshakes(f) + f.outcome_unknown_count);
    until("every connection", rig::WAIT, || {
        (seen(&n.server_flows(s)) + missed() >= ok).then_some(())
    })?;
    let f = n.server_flows(s);
    let good = sum(&f, |f| f.handshake_success_count);
    check!(
        sum(&f, handshakes) == good && seen(&f) <= ok,
        "{ok} completed: {}",
        brief(&f)
    );
    check!(
        good > 0 && sum(&f, |f| f.handshake_retrans_count) > 0,
        "{}",
        brief(&f)
    );
    println!(
        "     {ok} handshakes completed; the server probe reports {good} ok, {} unknown and {} missed",
        seen(&f) - good,
        missed()
    );
    Ok(())
}

/// The same faults on QUIC.
fn netem_quic(n: &Node, s: &Server) -> T {
    netem("delay 2ms 1ms loss 2% duplicate 2% reorder 20% 50%")?;
    let addr = format!("{ADDR_S}:{}", s.port);
    let client = [
        n.peer.as_str(),
        "-mode",
        "quic-client",
        "-insecure",
        "-addr",
        &addr,
    ];
    const N: u64 = 60;
    let jobs: Vec<T> = std::thread::scope(|sc| {
        let t: Vec<_> = (0..N)
            .map(|_| sc.spawn(|| n.rig.run(CLIENT, "c", &client).map(|_| ())))
            .collect();
        t.into_iter().map(|t| t.join().unwrap()).collect()
    });
    for j in jobs {
        j?;
    }
    n.rig.wait(
        "every connection",
        |f| f.workload_name == s.workload && f.role == Role::Server as i32,
        |f| sum(f, |f| handshakes(f) + f.outcome_unknown_count) >= N,
    )?;
    let f = n.server_flows(s);
    let good = sum(&f, |f| f.handshake_success_count);
    let unknown = sum(&f, |f| f.outcome_unknown_count);
    check!(
        sum(&f, handshakes) == good && good + unknown == N,
        "{good} ok, {unknown} unknown, {N} completed: {}",
        brief(&f)
    );
    println!(
        "     {N} QUIC handshakes completed; the server probe reports {good} ok and {unknown} unknown"
    );
    Ok(())
}

fn main() -> ExitCode {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    let filter = std::env::args().nth(1).unwrap_or_default();
    let node = match Node::new() {
        Ok(n) => n,
        Err(e) => {
            eprintln!("setup: {e}");
            return ExitCode::FAILURE;
        }
    };
    let (mut run, mut failed) = (0, 0);
    for (i, c) in CASES
        .iter()
        .enumerate()
        .filter(|(_, c)| c.name.contains(&filter))
    {
        let s = Server {
            workload: node.pods[i].workload_name.clone(),
            port: port(i),
        };
        let t = Instant::now();
        let r = heal().and_then(|()| (c.run)(&node, &s));
        run += 1;
        let ms = Duration::as_millis(&t.elapsed());
        match r {
            Ok(()) => println!("ok   {} ({ms} ms)", c.name),
            Err(e) => {
                failed += 1;
                println!("FAIL {}: {e}", c.name);
            }
        }
    }
    println!("faults-net: {} passed, {failed} failed", run - failed);
    if failed == 0 && run > 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
