// SPDX-License-Identifier: Apache-2.0

//! Measurements of the probe. Each prints one line `RESULT <name> <JSON>`; `run.sh` collects them.
//!
//! | Argument | Measures |
//! | :--- | :--- |
//! | `parse` | user-space parsing of recorded TLS and QUIC handshakes, per connection and datagram |
//! | `datapath` | each run of the kernel programs, and the capture traffic of a connection |
//! | `application` | handshake latency, handshake rate and throughput with and without the probe |
//!
//! `datapath` and `application` need root, and `VALENCE_GOPEER` with the Go peer.

#[path = "../probe/peers.rs"]
mod peers;
#[path = "../probe/rig.rs"]
mod rig;

#[allow(clippy::all, clippy::pedantic, unsafe_code, unused_imports, dead_code)]
mod skel {
    include!(concat!(env!("OUT_DIR"), "/valence_timing.skel.rs"));
}

use std::mem::MaybeUninit;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use libbpf_rs::skel::{OpenSkel, SkelBuilder};
use libbpf_rs::{MapCore, MapFlags, Program};
use probe::cluster::Pod;
use probe::flow::{self, Pipeline, kabi};
use rig::{Rig, T, pod, until};
use serde_json::{Value, json};
use wire::{QuicDir, quic::QuicFlow};

const NAME: &str = "wt-suites-bench";
const SERVER: &str = "11111111-2222-4333-8444-000000000001";
const CLIENT: &str = "11111111-2222-4333-8444-000000000002";
const ADDR: &str = "10.235.0.1";

fn result(name: &str, v: Value) {
    println!("RESULT {name} {v}");
}

fn percentiles(mut ns: Vec<u64>) -> Value {
    ns.sort_unstable();
    let at = |per_mille: usize| ns[(ns.len() - 1) * per_mille / 1000];
    json!({"samples": ns.len(), "p50_ns": at(500), "p99_ns": at(990), "p999_ns": at(999)})
}

// ---------------------------------------------------------------- parse

/// Records of a fixture: direction (0 client to server) and bytes.
fn fixture(name: &str) -> T<Vec<(u8, Vec<u8>)>> {
    let path = format!("crates/wire/testdata/{name}");
    let b = std::fs::read(&path).map_err(|e| format!("{path}: {e}"))?;
    let (mut out, mut rest) = (Vec::new(), &b[..]);
    while let [dir, a, b, tail @ ..] = rest {
        let n = usize::from(u16::from_be_bytes([*a, *b]));
        out.push((*dir, tail[..n].to_vec()));
        rest = &tail[n..];
    }
    Ok(out)
}

fn parse() -> T {
    const N: usize = 200_000;
    // One connection: the chunks as the kernel sends them, the summary, and the observation.
    let mut streams = [Vec::new(), Vec::new()];
    for (dir, b) in fixture("tls13-x25519mlkem768.bin")? {
        streams[usize::from(dir)].extend(b);
    }
    let chunks: Vec<(u8, u32, &[u8])> = [(0u8, &streams[0]), (1, &streams[1])]
        .into_iter()
        .flat_map(|(dir, s)| {
            let plain = &s[..s.len().min(2_000)];
            plain
                .chunks(1_448)
                .enumerate()
                .map(move |(i, c)| (dir, i as u32 * 1_448, c))
        })
        .collect();
    let mut out = Vec::new();
    let mut times = Vec::with_capacity(N);
    for i in 0..N as u64 {
        let t0 = Instant::now();
        let mut p = Pipeline::new(t0);
        for (dir, stream_off, data) in &chunks {
            p.chunk(
                &flow::Chunk {
                    cookie: i,
                    dir: *dir,
                    stream_off: *stream_off,
                    flags: 0,
                    data,
                },
                t0,
            );
        }
        p.summary(
            flow::Summary {
                cookie: i,
                local: Some(([10, 0, 0, 1], 443).into()),
                remote: Some(([10, 0, 0, 2], 40_000).into()),
                transport: kabi::TR_TCP_TLS,
                role: kabi::ROLE_SERVER,
                outcome: kabi::OUT_OK,
                flags: kabi::F_SH_SEEN,
                ..Default::default()
            },
            t0,
        );
        p.tick(t0 + flow::SUMMARY_GRACE, &mut out);
        times.push(t0.elapsed().as_nanos() as u64);
        let o = out.pop().ok_or("no observation")?;
        if o.key_share_groups.is_empty() {
            return Err(format!("the ClientHello did not parse: {o:?}"));
        }
    }
    result("tls_parse", percentiles(times));

    let flight = fixture("quic-v1.bin")?;
    let mut times = Vec::with_capacity(N);
    while times.len() < N {
        let mut f = QuicFlow::new(0);
        for (dir, d) in &flight {
            let dir = if *dir == 0 {
                QuicDir::Ingress
            } else {
                QuicDir::Egress
            };
            let t = Instant::now();
            f.push(dir, d);
            // Handshake and short-header packets need no key and cost nothing.
            if d[0] & 0xf0 == 0xc0 {
                times.push(t.elapsed().as_nanos() as u64);
            }
        }
        if f.poll(u64::MAX)
            .is_none_or(|r| r.tls.server_hello.is_none())
        {
            return Err("the QUIC fixture did not decrypt".into());
        }
    }
    result("quic_initial", percentiles(times));
    Ok(())
}

// ---------------------------------------------------------------- the node

fn pods() -> [Pod; 2] {
    [
        pod(SERVER, "server-0", "server", ADDR, &[]),
        pod(CLIENT, "client-0", "client", "10.235.0.2", &[]),
    ]
}

struct Node {
    rig: Rig,
    peer: String,
}

impl Node {
    /// Two namespaces with a veth pair, a Go TLS server and an iperf3 server.
    fn new() -> T<Self> {
        let (s, c) = (format!("{NAME}-s"), format!("{NAME}-c"));
        let links = [
            format!("ip link add eth0 netns {s} type veth peer name eth0 netns {c}"),
            format!("ip -n {s} addr add {ADDR}/24 dev eth0 && ip -n {s} link set eth0 up"),
            format!("ip -n {c} addr add 10.235.0.2/24 dev eth0 && ip -n {c} link set eth0 up"),
        ];
        let mut rig = Rig::new(NAME, &links, &pods())?;
        let peer = std::env::var("VALENCE_GOPEER").map_err(|_| "VALENCE_GOPEER is not set")?;
        let (crt, key) = rig.pki.server("server", &["server.test"]);
        let at = format!("{ADDR}:8443");
        let tls = [
            &peer,
            "-mode",
            "tls-server",
            "-addr",
            &at,
            "-cert",
            &crt,
            "-key",
            &key,
        ];
        for (argv, port) in [
            (&tls[..], 8443),
            (&["iperf3", "-s", "-p", "5201"][..], 5201),
        ] {
            let child = rig.spawn(SERVER, "s", argv)?;
            rig.servers.push(child);
            rig.wait_listen(port, "-t")?;
        }
        Ok(Self { rig, peer })
    }

    /// Handshakes from `workers` clients at the same time.
    fn handshakes(&self, count: usize, workers: usize) -> T<Value> {
        let (at, count, workers) = (
            format!("{ADDR}:8443"),
            count.to_string(),
            workers.to_string(),
        );
        let argv = [
            self.peer.as_str(),
            "-mode",
            "tls-client",
            "-insecure",
            "-addr",
            &at,
            "-count",
            &count,
            "-workers",
            &workers,
        ];
        serde_json::from_str(&self.rig.run(CLIENT, "c", &argv)?).map_err(|e| e.to_string())
    }

    /// Bulk TCP traffic; returns Gbit/s.
    fn bulk(&self, seconds: u32) -> T<f64> {
        let secs = seconds.to_string();
        let argv = ["iperf3", "-c", ADDR, "-p", "5201", "-t", &secs, "-J"];
        let v: Value =
            serde_json::from_str(&self.rig.run(CLIENT, "c", &argv)?).map_err(|e| e.to_string())?;
        v["end"]["sum_received"]["bits_per_second"]
            .as_f64()
            .map(|b| b / 1e9)
            .ok_or(format!("iperf3: {v}"))
    }
}

// ---------------------------------------------------------------- datapath

/// Times each run of one BPF program.
struct Timer {
    skel: skel::ValenceTimingSkel<'static>,
    _links: [libbpf_rs::Link; 2],
}

impl Timer {
    /// `min_len` leaves out the packets below that size; `None` is for programs without a packet.
    fn attach(target: BorrowedFd<'_>, function: &str, min_len: Option<u32>) -> T<Self> {
        let e = |e: libbpf_rs::Error| format!("time {function}: {e:#}");
        let storage = Box::leak(Box::new(MaybeUninit::uninit()));
        let mut open = skel::ValenceTimingSkelBuilder::default()
            .open(storage)
            .map_err(e)?;
        if let Some(r) = open.maps.rodata_data.as_deref_mut() {
            r.min_len = min_len.unwrap_or(0);
        }
        let p = &mut open.progs;
        let name = || Some(function.to_owned());
        p.start
            .set_attach_target(target.as_raw_fd(), name())
            .map_err(e)?;
        p.stop_skb.set_autoload(min_len.is_some());
        p.stop_any.set_autoload(min_len.is_none());
        let stop = if min_len.is_some() {
            &mut p.stop_skb
        } else {
            &mut p.stop_any
        };
        stop.set_attach_target(target.as_raw_fd(), name())
            .map_err(e)?;
        let skel = open.load().map_err(e)?;
        let stop = if min_len.is_some() {
            &skel.progs.stop_skb
        } else {
            &skel.progs.stop_any
        };
        let links = [
            stop.attach_trace().map_err(e)?,
            skel.progs.start.attach_trace().map_err(e)?,
        ];
        Ok(Self {
            skel,
            _links: links,
        })
    }

    /// The counts of the 8 ns buckets.
    fn buckets(&self) -> T<Vec<u64>> {
        let map = &self.skel.maps.runs;
        (0..map.max_entries())
            .map(|i| {
                let v = map
                    .lookup_percpu(&i.to_ne_bytes(), MapFlags::ANY)
                    .map_err(|e| e.to_string())?
                    .unwrap_or_default();
                Ok(v.iter()
                    .map(|b| b.first_chunk().map_or(0, |b| u64::from_ne_bytes(*b)))
                    .sum())
            })
            .collect()
    }

    fn result(&self) -> T<Value> {
        let b = self.buckets()?;
        let total: u64 = b.iter().sum();
        if total == 0 {
            return Err("the program did not run".into());
        }
        let at = |per_mille: u64| {
            let mut seen = 0;
            b.iter()
                .position(|n| {
                    seen += n;
                    seen * 1000 >= total * per_mille
                })
                .map(|i| i * 8)
        };
        let mean = b
            .iter()
            .enumerate()
            .map(|(i, n)| (i as u64 * 8 + 4) * n)
            .sum::<u64>()
            / total;
        Ok(
            json!({"samples": total, "mean_ns": mean, "p50_ns": at(500), "p99_ns": at(990), "p999_ns": at(999)}),
        )
    }
}

/// The program that a pinned link runs.
fn pinned(path: &std::path::Path) -> T<OwnedFd> {
    let link = libbpf_rs::Link::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let id = link.info().map_err(|e| e.to_string())?.prog_id;
    Program::fd_from_id(id).map_err(|e| e.to_string())
}

fn datapath() -> T {
    // The step of the clock limits the resolution.
    let step = (0..100_000)
        .map(|_| {
            let a = Instant::now();
            loop {
                let d = a.elapsed().as_nanos();
                if d > 0 {
                    return d;
                }
            }
        })
        .min();
    result("clock_step_ns", json!(step.map(|s| s as u64)));

    let mut node = Node::new()?;
    node.rig.start_probe(pods().to_vec(), Vec::new(), 4096)?;
    let programs: Vec<(String, OwnedFd)> = ["skb_ingress", "skb_egress", "sockops"]
        .iter()
        .map(|p| {
            Ok((
                format!("valence_{p}"),
                pinned(&node.rig.pins.join(format!("links/valence_{p}")))?,
            ))
        })
        .collect::<T<_>>()?;

    // The measurement of a program that does nothing, on the same packets.
    let storage = Box::leak(Box::new(MaybeUninit::uninit()));
    let mut nothing = skel::ValenceTimingSkelBuilder::default()
        .open(storage)
        .map_err(|e| e.to_string())?;
    for mut p in nothing.open_object_mut().progs_mut() {
        p.set_autoload(p.name() == "valence_nothing");
    }
    let nothing = nothing.load().map_err(|e| e.to_string())?;
    let root = std::fs::File::open(format!("/sys/fs/cgroup/valence-test-{NAME}"))
        .map_err(|e| e.to_string())?;
    let _link = nothing
        .progs
        .valence_nothing
        .attach_cgroup(root.as_raw_fd())
        .map_err(|e| e.to_string())?;

    // The capture ring buffer wraps once. In a guest, the first write to a page can fault in the hypervisor.
    node.handshakes(6_000, 2)?;
    // Data packets, with at least 20 bytes after the headers. The rest is the TCP handshake and ACKs.
    let data = Some(72);
    for (workload, min_len) in [("bulk", Some(0)), ("handshake", data)] {
        let mut timers = vec![(
            "nothing".to_owned(),
            Timer::attach(
                nothing.progs.valence_nothing.as_fd(),
                "valence_nothing",
                min_len,
            )?,
        )];
        for (name, fd) in &programs {
            let len = if name.ends_with("sockops") {
                None
            } else {
                min_len
            };
            timers.push((name.clone(), Timer::attach(fd.as_fd(), name, len)?));
        }
        if workload == "bulk" {
            node.bulk(5)?;
        } else {
            node.handshakes(10_000, 2)?;
        }
        for (name, t) in timers {
            // Bulk traffic has almost no state changes.
            if workload == "handshake" || !name.ends_with("sockops") {
                result(&format!("{workload}_{name}"), t.result()?);
            }
        }
    }
    node.rig.stop_probe()?;

    // The records of the capture ring buffer have a fixed size.
    let p = probe::Probe::load(&probe::Options {
        cgroup: format!("/sys/fs/cgroup/valence-test-{NAME}").into(),
        pin_root: node.rig.pins.clone(),
        skip_own_cgroup: true,
    })
    .map_err(|e| e.to_string())?;
    let mut events = p.events().map_err(|e| e.to_string())?;
    let mut seen = Vec::new();
    node.handshakes(100, 1)?;
    until("200 summaries", Duration::from_secs(10), || {
        events.poll(Duration::from_millis(100), &mut seen).ok()?;
        (seen
            .iter()
            .filter(|e| matches!(e, probe::Event::Summary(_)))
            .count()
            >= 200)
            .then_some(())
    })?;
    let chunks = seen
        .iter()
        .filter(|e| matches!(e, probe::Event::Chunk(_)))
        .count();
    let bytes: usize = seen
        .iter()
        .map(|e| {
            if let probe::Event::Chunk(c) = e {
                c.data().len()
            } else {
                0
            }
        })
        .sum();
    // Both ends of a connection are on this node, and each end has its own records.
    result(
        "capture_per_connection",
        json!({"records": chunks as f64 / 200.0, "handshake_bytes": bytes / 200,
               "ring_buffer_bytes": (chunks * size_of::<probe::abi::CaptureChunk>()) / 200 + size_of::<probe::abi::ConnSummary>()}),
    );
    p.unpin().map_err(|e| e.to_string())
}

// ---------------------------------------------------------------- application

/// The median of paired differences in percent of the value without the probe, and the 96 percent
/// confidence interval from the third smallest and the third largest of 12 differences.
fn compare(pairs: &[(f64, f64)]) -> Value {
    let mut d: Vec<f64> = pairs
        .iter()
        .map(|(without, with)| 100.0 * (with - without) / without)
        .collect();
    let mut base: Vec<f64> = pairs.iter().map(|p| p.0).collect();
    d.sort_by(f64::total_cmp);
    base.sort_by(f64::total_cmp);
    let round = |x: f64| (x * 100.0).round() / 100.0;
    let median = |v: &[f64]| round((v[v.len() / 2 - 1] + v[v.len() / 2]) / 2.0);
    json!({"without_probe": median(&base), "change_percent": median(&d),
           "interval_percent": [round(d[2]), round(d[d.len() - 3])], "rounds": pairs.len()})
}

fn application() -> T {
    const ROUNDS: usize = 12;
    let mut node = Node::new()?;
    let cpus = std::thread::available_parallelism().map_or(1, |n| n.get());
    let mut runs: [Vec<[f64; 4]>; 2] = Default::default();
    // The first round warms the caches and does not count.
    for round in 0..=ROUNDS {
        // Alternate the order, so that a trend of the machine cancels out.
        for with in if round % 2 == 0 {
            [false, true]
        } else {
            [true, false]
        } {
            if with {
                node.rig.start_probe(pods().to_vec(), Vec::new(), 4096)?;
            }
            let one = node.handshakes(2_000, 1)?;
            let many = node.handshakes(4_000, 4 * cpus)?;
            let gbps = node.bulk(2)?;
            if with {
                node.rig.stop_probe()?;
            }
            if round > 0 {
                let f = |v: &Value, k: &str| v[k].as_f64().ok_or(format!("{v}"));
                runs[usize::from(with)].push([
                    f(&one, "p50_us")?,
                    f(&one, "p99_us")?,
                    f(&many, "per_second")?,
                    gbps,
                ]);
            }
        }
    }
    for (i, name) in [
        "handshake_latency_p50_us",
        "handshake_latency_p99_us",
        "handshakes_per_second",
        "bulk_gbit_per_second",
    ]
    .iter()
    .enumerate()
    {
        let pairs: Vec<(f64, f64)> = runs[0]
            .iter()
            .zip(&runs[1])
            .map(|(a, b)| (a[i], b[i]))
            .collect();
        result(name, compare(&pairs));
    }
    Ok(())
}

fn main() -> ExitCode {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let done = match std::env::args().nth(1).as_deref() {
        Some("parse") => parse(),
        Some("datapath") => datapath(),
        Some("application") => application(),
        _ => Err("usage: measure parse|datapath|application".into()),
    };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
