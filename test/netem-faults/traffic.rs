// SPDX-License-Identifier: Apache-2.0

//! Handshakes of ordinary callers and of an attacker, counted by the real probe and engine code:
//! attribution, cohort hash, per-prefix quota and window of the probe, and the cohort slices of
//! the engine. It takes one JSON scenario as its argument and writes one `CohortSlice` per second
//! to stdout, each with a length prefix. The attack test feeds them to the breaker.

use std::error::Error;
use std::io::{BufWriter, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, SystemTime};

use cbom::slices::{GRACE, Slices};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::LabelSelector;
use probe::cgroup::{CgroupOwner, Owner};
use probe::cluster::{Cluster, Pod, Policy, hash_canary};
use probe::flow::{Observation, Outcome};
use probe::telemetry::{Effects, Telemetry};
use prost::Message;
use proto::agility::v1::{ProbeCounters, Role, Transport};
use serde::Deserialize;

const HASH_SEED: u64 = 0x5eed;

#[derive(Deserialize)]
struct Scenario {
    seed: u64,
    weight_bps: u32,
    seconds: u64,
    nodes: usize,
    handshake_cap: u32,
    alert_cap: u32,
    /// In the order of arrival within each window.
    sources: Vec<Source>,
}

#[derive(Deserialize)]
struct Source {
    /// The first 16 bits of the addresses; each source has its own.
    net: u16,
    #[serde(default)]
    ipv6: bool,
    prefixes: u32,
    /// Handshakes per second and node, in turn from each prefix.
    rate: f64,
    /// `canary` or `baseline`: the source picks addresses that the cohort hash puts there.
    #[serde(default)]
    cohort: String,
    canary_failures: f64,
    baseline_failures: f64,
    /// The first second of the source.
    #[serde(default)]
    from: u64,
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let z = (self.0 ^ (self.0 >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, p: f64) -> bool {
        ((self.next() >> 11) as f64) < p * (1u64 << 53) as f64
    }
}

impl Source {
    fn address(&self, prefix: u32, host: u8) -> IpAddr {
        let [a, b] = self.net.to_be_bytes();
        let p = prefix.to_be_bytes();
        if self.ipv6 {
            let p = [
                (u16::from(p[0]) << 8) | u16::from(p[1]),
                (u16::from(p[2]) << 8) | u16::from(p[3]),
            ];
            Ipv6Addr::new(self.net, p[0], p[1], 0, 0, 0, 0, host.into()).into()
        } else {
            Ipv4Addr::new(a.wrapping_add(p[2]), b.wrapping_add(p[1]), p[3], host).into()
        }
    }

    fn pick(&self, prefix: u32, weight_bps: u32, rng: &mut Rng) -> IpAddr {
        let start = rng.next() as u8;
        let hosts = (0..=255u8).map(|h| self.address(prefix, start.wrapping_add(h)));
        match self.cohort.as_str() {
            "canary" => hosts
                .clone()
                .find(|ip| hash_canary(*ip, HASH_SEED, weight_bps)),
            "baseline" => hosts
                .clone()
                .find(|ip| !hash_canary(*ip, HASH_SEED, weight_bps)),
            _ => None,
        }
        .unwrap_or_else(|| self.address(prefix, start))
    }
}

fn observation(ip: IpAddr, outcome: Outcome) -> Observation {
    Observation {
        cgroup_id: 1,
        local: "10.0.0.5:443".parse().expect("address"),
        remote: (ip, 40_000).into(),
        transport: Transport::TcpTls,
        role: Role::Server,
        outcome,
        post_sh: true,
        tls_version: 0x0304,
        cipher_suite: 0x1301,
        named_group: 0x11ec,
        group_class: 2,
        offered_groups: vec![0x11ec],
        key_share_groups: vec![0x11ec],
        psk_resumed: false,
        psk_ke: false,
        hello_retries: 0,
        quic_retry: false,
        quic_answered: false,
        alert_desc: None,
        retrans_segs: 0,
        head_lost: false,
        mss: 1448,
        capture_truncated: false,
        downgrade_sentinel: false,
        cert_sig_oid: String::new(),
        ssh_kex: String::new(),
        ssh_host_key_alg: String::new(),
        quic_version: 0,
        server_chain: Vec::new(),
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    let arg = std::env::args()
        .nth(1)
        .ok_or("usage: attack-traffic <scenario>")?;
    let s: Scenario = serde_json::from_str(&arg)?;
    let mut cluster = Cluster::new("node".into(), &[], "envoy-gateway-system");
    cluster.put_pod(Pod {
        uid: "u".into(),
        namespace: "shop".into(),
        name: "web-0".into(),
        labels: [("app".to_owned(), "web".to_owned())].into(),
        ips: vec!["10.0.0.5".parse()?],
        workload_kind: "Deployment",
        workload_name: "web".into(),
        ..Default::default()
    });
    cluster.put_policy(Policy {
        namespace: "shop".into(),
        name: "web".into(),
        created: String::new(),
        downstream: true,
        selector: Some(LabelSelector {
            match_labels: Some([("app".to_owned(), "web".to_owned())].into()),
            ..Default::default()
        }),
        stage: "HybridCanary".into(),
        rollout_generation: 1,
        seed: HASH_SEED,
        weight_bps: s.weight_bps,
        socket_reset: false,
        may_reject: false,
        min_kem_level: 0,
        handshake_cap: s.handshake_cap,
        alert_cap: s.alert_cap,
    });
    let owner = Owner::Pod(CgroupOwner {
        pod_uid: "u".into(),
        container_id: "c".into(),
    });
    let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000);
    let mut nodes: Vec<Telemetry> = (0..s.nodes)
        .map(|n| {
            Telemetry::new(
                format!("n{n}"),
                probe::quota::DEFAULT_MAX_TRACKED_PREFIXES,
                t0,
            )
        })
        .collect();
    let mut slices = Slices::new(0, 64);
    let mut rng = Rng(s.seed);
    let mut turn = vec![0u64; s.sources.len()];
    let mut out = BufWriter::new(std::io::stdout().lock());
    let mut fx = Effects::default();
    for sec in 0..s.seconds {
        let start = 1_000 + sec;
        let wall = t0 + Duration::from_secs(sec);
        for tel in &mut nodes {
            for (src, turn) in s
                .sources
                .iter()
                .zip(&mut turn)
                .filter(|(src, _)| sec >= src.from)
            {
                let n = src.rate as u64 + u64::from(rng.below(src.rate.fract()));
                for _ in 0..n {
                    let prefix = (*turn % u64::from(src.prefixes)) as u32;
                    *turn += 1;
                    let ip = src.pick(prefix, s.weight_bps, &mut rng);
                    let p = if hash_canary(ip, HASH_SEED, s.weight_bps) {
                        src.canary_failures
                    } else {
                        src.baseline_failures
                    };
                    let outcome = if rng.below(p) {
                        Outcome::AbortClientAlert
                    } else {
                        Outcome::Ok
                    };
                    tel.observe(observation(ip, outcome), &cluster, &owner, wall, &mut fx)
                        .ok_or("the pod is unknown")?;
                }
                fx = Effects::default();
            }
            let batch = tel.close(wall + Duration::from_secs(1), ProbeCounters::default());
            for f in &batch.flows {
                slices.add_flow(&batch.node_name, start, f)?;
            }
        }
        for slice in slices.close(start + 1 + GRACE) {
            out.write_all(&slice.encode_length_delimited_to_vec())?;
        }
    }
    out.flush()?;
    Ok(())
}
