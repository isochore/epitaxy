// SPDX-License-Identifier: Apache-2.0

//! From observations to telemetry: attribution, policy and cohort, the per-prefix quota, the
//! window, the canary outcomes of the local fuse and the downgrade events of the kernel guard.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::time::SystemTime;

use proto::agility::v1::{
    CanaryOutcome, CryptoTelemetryBatch, KernelGuardSelfTest, ProbeCounters, Role, TrafficCohort,
    Transport, Tunnel,
};

use crate::cgroup::Owner;
use crate::cluster::{
    Attribution, Cluster, DEFAULT_ALERT_CAP, DEFAULT_HANDSHAKE_CAP, Floor, HBONE_PORT, Pod,
};
use crate::flow::{Observation, Outcome};
use crate::quota::{Caps, Quota};
use crate::window::{Flow, Window, octets};

/// One `epitaxy.security.quantum_downgrade` event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Downgrade {
    pub caller: String,
    pub callee: String,
    pub previous_kem_level: u8,
    pub kem_level: u8,
    pub previous_tls_version: u16,
    pub tls_version: u16,
    pub named_group: u16,
    pub offered_groups: Vec<u16>,
    /// `kernel` for a blocked socket, `quic` for a QUIC flow that the kernel cannot block.
    pub layer: &'static str,
    /// `SocketReset` when the kernel blocked the socket, `Alert` otherwise.
    pub action: &'static str,
}

/// What one observation produced besides its flow.
#[derive(Debug, Default)]
pub struct Effects {
    pub outcomes: Vec<CanaryOutcome>,
    pub downgrades: Vec<Downgrade>,
}

type QuotaKey = (String, String, TrafficCohort);

/// A server chain goes to the engine at most once in this time per workload and leaf.
/// The chain of a server is nearly constant, so a busy server does not resend it every window.
pub const CHAIN_RESEND: std::time::Duration = std::time::Duration::from_secs(60);
/// Workload and leaf pairs that remember when their chain was sent; the memo is cleared when full.
pub const MAX_CHAIN_MEMO: usize = 4_096;

pub struct Telemetry {
    pub node: String,
    quota: Quota<QuotaKey>,
    window: Window,
    start: SystemTime,
    pub self_test: KernelGuardSelfTest,
    /// Observations of this window without a known owner. They are not reported.
    pub pod_unknown: u64,
    /// Observations of this window that are absent from the flows and can be a TLS handshake
    /// with a server pod.
    pub lost: u64,
    chains: HashMap<(String, String, Vec<u8>), SystemTime>,
}

fn kem_level(group: u16) -> u8 {
    registry::group(group).map_or(0, |g| g.quantum_level)
}

impl Telemetry {
    pub fn new(node: String, max_prefixes: usize, now: SystemTime) -> Self {
        Self {
            node,
            quota: Quota::new(max_prefixes),
            window: Window::default(),
            start: now,
            self_test: KernelGuardSelfTest::Unspecified,
            pod_unknown: 0,
            lost: 0,
            chains: HashMap::new(),
        }
    }

    /// Attributes one observation and adds it to the window. Returns the flow, or `None` when
    /// the pod of its cgroup is not known yet or ztunnel only relays the connection.
    pub fn observe(
        &mut self,
        o: Observation,
        cluster: &Cluster,
        owner: &Owner,
        now: SystemTime,
        fx: &mut Effects,
    ) -> Option<Flow> {
        let local = match cluster.attribute(owner, o.local, o.remote) {
            Attribution::Local(local) => local,
            Attribution::PodUnknown => {
                self.pod_unknown += 1;
                let server = o.role != Role::Client && o.local.port() != HBONE_PORT;
                self.lost += u64::from(server && o.transport != Transport::Ssh);
                return None;
            }
            Attribution::Relayed => return None,
        };
        // A policy configures the groups of the pod and not those of ztunnel.
        let configured = local.pod.filter(|_| local.tunnel != Tunnel::Hbone);
        let view = cluster.view(configured, o.role, o.remote.ip());
        let (peer, address) = cluster.peer(o.remote.ip());
        let (policy_namespace, policy_name, generation, caps) = match view.policy {
            Some(p) => (
                p.namespace.clone(),
                p.name.clone(),
                p.rollout_generation,
                Caps {
                    handshakes: p.handshake_cap,
                    failures: p.alert_cap,
                },
            ),
            None => (
                String::new(),
                String::new(),
                0,
                Caps {
                    handshakes: DEFAULT_HANDSHAKE_CAP,
                    failures: DEFAULT_ALERT_CAP,
                },
            ),
        };
        // The refusal of a classical client is what an enforced ProxyReject does, as a guard block is what
        // SocketReset does. Counted as a failure, it would trip the breaker and end the enforcement.
        let handshake = o.outcome.is_handshake()
            && !(o.refused_classical_client()
                && view
                    .policy
                    .is_some_and(crate::cluster::Policy::rejects_classical));
        // A QUIC server answers an Initial packet before it knows that the source address is real. Only
        // a ServerHello after a Retry shows it. The probe also sees connection IDs and packet types,
        // but these are easy to forge.
        let forgeable = o.role == Role::Server
            && o.transport == Transport::Quic
            && !(o.quic_retry && o.post_sh);
        let source = if forgeable {
            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        } else {
            o.remote.ip()
        };
        let admitted = if handshake {
            self.quota.admit(
                (policy_namespace.clone(), policy_name.clone(), view.cohort),
                source,
                caps,
                o.outcome.is_failure(),
            )
        } else {
            Default::default()
        };
        let callee = format!("{}/{}", local.namespace, local.name);
        if let Some(d) = downgrade(&o, local.pod, cluster, &peer, &callee) {
            fx.downgrades.push(d);
        }
        if view.cohort == TrafficCohort::Canary && handshake && !forgeable {
            fx.outcomes.push(CanaryOutcome {
                policy_namespace: policy_namespace.clone(),
                policy_name: policy_name.clone(),
                rollout_generation: generation,
                remote_addr: octets(o.remote.ip().to_canonical()),
                post_sh_abort: o.outcome.is_failure() && o.post_sh,
                at: Some(now.into()),
            });
        }
        let mut o = o;
        // A chain counts only as the posture of a server that completed a handshake.
        if o.role != Role::Server || o.outcome != Outcome::Ok {
            o.server_chain.clear();
        }
        let mut chain = None;
        if let Some(leaf) = o.server_chain.first() {
            let key = (
                local.namespace.clone(),
                local.name.clone(),
                leaf.sha256_fingerprint.clone(),
            );
            let due = self
                .chains
                .get(&key)
                .is_none_or(|t| now.duration_since(*t).unwrap_or_default() >= CHAIN_RESEND);
            if due {
                chain = Some(key);
            } else {
                o.server_chain.clear();
            }
        }
        let flow = Flow {
            obs: o,
            namespace: local.namespace,
            kind: local.kind,
            name: local.name,
            peer,
            address,
            cohort: view.cohort,
            tunnel: local.tunnel,
            policy_namespace,
            policy_name,
            rollout_generation: generation,
        };
        // A chain that the window left out goes with a later handshake.
        if self.window.add(&flow, admitted)
            && let Some(key) = chain
        {
            if self.chains.len() >= MAX_CHAIN_MEMO {
                self.chains.clear();
            }
            self.chains.insert(key, now);
        }
        Some(flow)
    }

    /// Closes the window at `now`. `counters` are the deltas of this window.
    pub fn close(&mut self, now: SystemTime, counters: ProbeCounters) -> CryptoTelemetryBatch {
        let start = std::mem::replace(&mut self.start, now);
        self.quota.reset();
        self.pod_unknown = 0;
        self.lost = 0;
        CryptoTelemetryBatch {
            node_name: self.node.clone(),
            window_start: Some(start.into()),
            window_end: Some(now.into()),
            flows: self.window.take(),
            counters: Some(counters),
            kernel_guard_self_test: self.self_test.into(),
            certificates: Vec::new(),
        }
    }

    /// Observations of this window that the key bound dropped, those that lost their peer, and
    /// those that lost their server chain.
    pub fn window_bounds(&self) -> (u64, u64, u64) {
        let w = &self.window;
        (w.dropped, w.peers_folded, w.chains_left_out)
    }
}

fn downgrade(
    o: &Observation,
    pod: Option<&Pod>,
    cluster: &Cluster,
    caller: &str,
    callee: &str,
) -> Option<Downgrade> {
    let floor: Floor = pod.and_then(|p| cluster.floor(p))?;
    let (layer, action) = match (o.outcome, o.transport) {
        (Outcome::Blocked, _) => ("kernel", "SocketReset"),
        // The kernel cannot decrypt QUIC Initial packets, so QUIC is only reported.
        (_, Transport::Quic)
            if o.role == Role::Server
                && o.post_sh
                && (o.tls_version < floor.min_tls_version || o.group_class < floor.min_class) =>
        {
            ("quic", "Alert")
        }
        _ => return None,
    };
    Some(Downgrade {
        caller: caller.to_owned(),
        callee: callee.to_owned(),
        previous_kem_level: floor.kem_level,
        kem_level: kem_level(o.named_group),
        previous_tls_version: floor.min_tls_version,
        tls_version: o.tls_version,
        named_group: o.named_group,
        offered_groups: o.offered_groups.clone(),
        layer,
        action,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cluster::{Policy, RATCHET_STRICT};
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::LabelSelector;
    use std::collections::BTreeMap;

    fn cluster() -> Cluster {
        let mut c = Cluster::new("node-a".into(), &[], "envoy-gateway-system");
        let labels = |kv: &[(&str, &str)]| -> BTreeMap<String, String> {
            kv.iter().map(|(k, v)| ((*k).into(), (*v).into())).collect()
        };
        c.put_pod(Pod {
            uid: "u1".into(),
            namespace: "shop".into(),
            name: "web-c".into(),
            labels: labels(&[
                ("app", "web"),
                ("epitaxy.isochore.github.io/cohort", "canary"),
                (RATCHET_STRICT, "true"),
            ]),
            ips: vec!["10.0.0.5".parse().unwrap()],
            workload_kind: "Deployment",
            workload_name: "web-epitaxy-canary".into(),
            ..Default::default()
        });
        c.put_policy(Policy {
            namespace: "shop".into(),
            name: "web-pqc".into(),
            created: "2026-01-01T00:00:00Z".into(),
            downstream: false,
            selector: Some(LabelSelector {
                match_labels: Some(labels(&[("app", "web")])),
                ..Default::default()
            }),
            stage: "HybridCanary".into(),
            rollout_generation: 9,
            seed: 1,
            weight_bps: 0,
            socket_reset: false,
            may_reject: false,
            min_kem_level: 3,
            handshake_cap: 2,
            alert_cap: 1,
        });
        c
    }

    fn owner_of(uid: &str) -> Owner {
        Owner::Pod(crate::cgroup::CgroupOwner {
            pod_uid: uid.into(),
            container_id: "c".into(),
        })
    }

    fn owner() -> Owner {
        owner_of("u1")
    }

    #[test]
    fn proxy_reject_does_not_count_the_clients_that_it_refuses() {
        let (hybrid, x25519) = (0x11EC, 0x001D);
        // Stage, mode, offered groups, and whether the refusal counts against the rollout.
        for (stage, reject, offered, counts) in [
            ("HybridEnforced", true, vec![x25519], false),
            ("HybridEnforced", true, vec![hybrid, x25519], true),
            ("HybridEnforced", true, vec![], true),
            ("HybridEnforced", false, vec![x25519], true),
            ("HybridCanary", true, vec![x25519], true),
        ] {
            let mut c = cluster();
            let mut p = c.policy("shop", "web-pqc").unwrap().clone();
            (p.stage, p.may_reject) = (stage.into(), reject);
            c.put_policy(p);
            let mut t = Telemetry::new("node-a".into(), 4096, SystemTime::UNIX_EPOCH);
            let mut fx = Effects::default();
            let mut o = crate::window::tests::obs(Outcome::AbortServerAlert);
            (o.post_sh, o.offered_groups) = (false, offered.clone());
            t.observe(o, &c, &owner(), SystemTime::UNIX_EPOCH, &mut fx)
                .unwrap();
            assert_eq!(
                fx.outcomes.len(),
                usize::from(counts),
                "{stage} {reject} {offered:x?}"
            );
        }
    }

    #[test]
    fn a_policy_does_not_apply_to_hbone() {
        let mut c = cluster();
        c.put_pod(Pod {
            uid: "zt".into(),
            namespace: crate::cluster::ZTUNNEL.0.into(),
            labels: BTreeMap::from([(
                crate::cluster::ZTUNNEL.1.into(),
                crate::cluster::ZTUNNEL.2.into(),
            )]),
            ips: vec!["10.0.0.2".parse().unwrap()],
            ..Default::default()
        });
        let mut t = Telemetry::new("node-a".into(), 4096, SystemTime::UNIX_EPOCH);
        let mut fx = Effects::default();
        let mut o = crate::window::tests::obs(Outcome::AbortClientAlert);
        o.local = "10.0.0.5:15008".parse().unwrap();
        let zt = owner_of("zt");
        let f = t
            .observe(o.clone(), &c, &zt, SystemTime::UNIX_EPOCH, &mut fx)
            .unwrap();
        assert_eq!(
            (f.name.as_str(), f.tunnel, f.policy_name.as_str()),
            ("web-epitaxy-canary", Tunnel::Hbone, "")
        );
        o.local = "127.0.0.1:15001".parse().unwrap();
        let relayed = t.observe(o, &c, &zt, SystemTime::UNIX_EPOCH, &mut fx);
        assert!(relayed.is_none());
        assert_eq!((fx.outcomes.len(), t.pod_unknown), (0, 0));
    }

    #[test]
    fn canary_outcomes_quota_and_policy_fields() {
        let c = cluster();
        let mut t = Telemetry::new("node-a".into(), 4096, SystemTime::UNIX_EPOCH);
        let mut fx = Effects::default();
        for outcome in [
            Outcome::AbortClientAlert,
            Outcome::AbortClientAlert,
            Outcome::Ok,
            Outcome::Unknown,
        ] {
            let mut o = crate::window::tests::obs(outcome);
            o.remote = "[::ffff:198.51.100.7]:5000".parse().unwrap();
            let f = t
                .observe(o, &c, &owner(), SystemTime::UNIX_EPOCH, &mut fx)
                .unwrap();
            assert_eq!(
                (f.kind, f.name.as_str(), f.peer.as_str()),
                ("Deployment", "web-epitaxy-canary", "198.51.100.0/24")
            );
        }
        // Unknown outcomes go neither to the fuse nor into the quota.
        assert_eq!(fx.outcomes.len(), 3);
        assert!(
            fx.outcomes
                .iter()
                .all(|o| o.remote_addr == [198, 51, 100, 7] && o.rollout_generation == 9)
        );
        assert_eq!(fx.outcomes.iter().filter(|o| o.post_sh_abort).count(), 2);
        let b = t.close(SystemTime::UNIX_EPOCH, ProbeCounters::default());
        assert_eq!(b.flows.len(), 1);
        let s = &b.flows[0];
        assert_eq!(s.peer_address, [198, 51, 100, 7]);
        // Caps 2 and 1: the third handshake of the prefix is over the cap.
        assert_eq!(
            (
                s.prefix_capped_handshake_count,
                s.prefix_capped_failure_count
            ),
            (2, 1)
        );
        assert_eq!(
            (
                s.abort_client_alert_count,
                s.handshake_success_count,
                s.outcome_unknown_count
            ),
            (2, 1, 1)
        );
        assert_eq!(
            (s.policy_name.as_str(), s.rollout_generation),
            ("web-pqc", 9)
        );
        assert_eq!(
            b.kernel_guard_self_test,
            KernelGuardSelfTest::Unspecified as i32
        );
        // The next window has a fresh quota.
        t.observe(
            crate::window::tests::obs(Outcome::Ok),
            &c,
            &owner(),
            SystemTime::UNIX_EPOCH,
            &mut fx,
        );
        assert_eq!(
            t.close(SystemTime::UNIX_EPOCH, ProbeCounters::default())
                .flows[0]
                .prefix_capped_handshake_count,
            1
        );
    }

    #[test]
    fn quic_sources_without_a_retry_count_as_one_prefix() {
        let c = cluster();
        for (role, retry, prefixes) in [
            (Role::Server, false, 1),
            (Role::Server, true, 20),
            (Role::Client, false, 20),
        ] {
            let mut t = Telemetry::new("node-a".into(), 4096, SystemTime::UNIX_EPOCH);
            let mut fx = Effects::default();
            for i in 0..20 {
                let mut o = crate::window::tests::obs(Outcome::AbortClose);
                (o.role, o.transport) = (role, Transport::Quic);
                o.quic_retry = retry;
                o.remote = format!("198.51.{i}.7:5000").parse().unwrap();
                let f = t.observe(o, &c, &owner(), SystemTime::UNIX_EPOCH, &mut fx);
                assert_eq!(f.unwrap().peer, format!("198.51.{i}.0/24"));
            }
            let b = t.close(SystemTime::UNIX_EPOCH, ProbeCounters::default());
            let sum = |n: fn(&_) -> u64| b.flows.iter().map(n).sum::<u64>();
            // One failure is the cap of a prefix in this policy.
            assert_eq!(sum(|f| f.prefix_capped_failure_count), prefixes, "{role:?}");
            assert_eq!(sum(|f| f.abort_close_count), 20);
            let fuse = if prefixes == 1 { 0 } else { 20 };
            assert_eq!(fx.outcomes.len(), fuse, "{role:?}");
        }
    }

    #[test]
    fn downgrade_events_for_blocked_and_quic() {
        let c = cluster();
        let mut t = Telemetry::new("node-a".into(), 4096, SystemTime::UNIX_EPOCH);
        let mut fx = Effects::default();
        let mut o = crate::window::tests::obs(Outcome::Blocked);
        o.named_group = 0x001d;
        o.group_class = 0;
        t.observe(o.clone(), &c, &owner(), SystemTime::UNIX_EPOCH, &mut fx);
        o.outcome = Outcome::Ok;
        o.transport = Transport::Quic;
        t.observe(o.clone(), &c, &owner(), SystemTime::UNIX_EPOCH, &mut fx);
        // A hybrid QUIC flow is no downgrade, and a host socket has no floor.
        o.named_group = 0x11ec;
        o.group_class = 2;
        t.observe(o.clone(), &c, &owner(), SystemTime::UNIX_EPOCH, &mut fx);
        o.group_class = 0;
        t.observe(o, &c, &Owner::Host, SystemTime::UNIX_EPOCH, &mut fx);
        let got: Vec<_> = fx
            .downgrades
            .iter()
            .map(|d| (d.layer, d.action, d.kem_level, d.previous_kem_level))
            .collect();
        assert_eq!(
            got,
            [("kernel", "SocketReset", 0, 3), ("quic", "Alert", 0, 3)]
        );
        assert_eq!(fx.downgrades[0].callee, "shop/web-epitaxy-canary");
        // The blocked socket is no handshake, the QUIC sources can be forged, and the host flow has
        // no policy.
        assert_eq!(fx.outcomes.len(), 0);
        let b = t.close(SystemTime::UNIX_EPOCH, ProbeCounters::default());
        let blocked: u64 = b.flows.iter().map(|f| f.guard_blocked_count).sum();
        assert_eq!(blocked, 1);
    }

    #[test]
    fn a_chain_goes_once_per_resend_interval() {
        let c = cluster();
        let t0 = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1000);
        let mut t = Telemetry::new("n".into(), 4096, t0);
        let chain = |fp: u8| {
            vec![proto::agility::v1::CertificateSummary {
                sha256_fingerprint: vec![fp; 32],
                ..Default::default()
            }]
        };
        let mut sent = Vec::new();
        for (at, fp) in [(0, 1), (1, 1), (59, 1), (59, 2), (60, 1)] {
            let mut o = crate::window::tests::obs(Outcome::Ok);
            o.server_chain = chain(fp);
            let f = t
                .observe(
                    o,
                    &c,
                    &owner(),
                    t0 + std::time::Duration::from_secs(at),
                    &mut Effects::default(),
                )
                .unwrap();
            sent.push(!f.obs.server_chain.is_empty());
        }
        assert_eq!(sent, [true, false, false, true, true]);
        // Not for a client, and not for a failed handshake.
        for (role, outcome) in [
            (Role::Client, Outcome::Ok),
            (Role::Server, Outcome::AbortClose),
        ] {
            let mut o = crate::window::tests::obs(outcome);
            o.role = role;
            o.server_chain = chain(3);
            let f = t
                .observe(o, &c, &owner(), t0, &mut Effects::default())
                .unwrap();
            assert!(f.obs.server_chain.is_empty());
        }
        let b = t.close(t0, ProbeCounters::default());
        assert!(b.flows.iter().any(|f| f.server_certificates.len() == 1));
    }

    /// A server can send another chain in each handshake.
    #[test]
    fn a_workload_with_many_chains_does_not_stop_the_batch_or_another_workload() {
        use prost::Message;
        let mut c = cluster();
        c.put_pod(Pod {
            uid: "u2".into(),
            namespace: "victim".into(),
            workload_kind: "Deployment",
            workload_name: "api".into(),
            ..Default::default()
        });
        let t0 = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1000);
        let mut t = Telemetry::new("n".into(), 4096, t0);
        let observe = |t: &mut Telemetry, uid: &str, suite: u16, serial: usize| {
            let mut o = crate::window::tests::obs(Outcome::Ok);
            o.cipher_suite = suite;
            o.server_chain = crate::window::tests::largest_chain(serial);
            t.observe(o, &c, &owner_of(uid), t0, &mut Effects::default());
        };
        let certified = |b: &CryptoTelemetryBatch, namespace: &str| {
            let flows = b.flows.iter().filter(|f| f.workload_namespace == namespace);
            flows.filter(|f| !f.server_certificates.is_empty()).count()
        };
        for i in 0..2_000 {
            observe(&mut t, "u1", i, i.into());
        }
        observe(&mut t, "u2", 0, 9_000);
        let b = t.close(t0, ProbeCounters::default());
        assert!(b.encoded_len() < cbom::grpc::MAX_MESSAGE_BYTES);
        assert_eq!(b.flows.len(), 2_001, "only chains are left out");
        assert_eq!(certified(&b, "victim"), 1);
        let first = certified(&b, "shop");
        assert!(first > 0);

        // The next window has the chain that was left out, and not the one that was sent.
        observe(&mut t, "u1", 0, 0);
        observe(&mut t, "u1", 1, 1_999);
        let b = t.close(t0, ProbeCounters::default());
        let sent = b.flows.iter().filter(|f| !f.server_certificates.is_empty());
        assert_eq!(sent.map(|f| f.cipher_suite).collect::<Vec<_>>(), [1]);

        // One flow carries one chain, so the second chain of a server goes later too.
        observe(&mut t, "u1", 7, 5_000);
        observe(&mut t, "u1", 7, 5_001);
        assert_eq!(certified(&t.close(t0, ProbeCounters::default()), "shop"), 1);
        observe(&mut t, "u1", 7, 5_001);
        assert_eq!(certified(&t.close(t0, ProbeCounters::default()), "shop"), 1);
    }

    #[test]
    fn unknown_pod_is_counted_not_reported() {
        let c = cluster();
        let mut t = Telemetry::new("n".into(), 4096, SystemTime::UNIX_EPOCH);
        let o = crate::window::tests::obs(Outcome::Ok);
        assert!(
            t.observe(
                o,
                &c,
                &owner_of("nope"),
                SystemTime::UNIX_EPOCH,
                &mut Effects::default()
            )
            .is_none()
        );
        assert_eq!((t.pod_unknown, t.lost), (1, 1));
        assert!(
            t.close(SystemTime::UNIX_EPOCH, ProbeCounters::default())
                .flows
                .is_empty()
        );
        // These cannot hide a caller of a server.
        for set in [
            |o: &mut Observation| o.role = Role::Client,
            |o: &mut Observation| o.transport = Transport::Ssh,
            |o: &mut Observation| o.local.set_port(HBONE_PORT),
        ] {
            let mut o = crate::window::tests::obs(Outcome::Ok);
            set(&mut o);
            let fx = &mut Effects::default();
            t.observe(o, &c, &owner_of("nope"), SystemTime::UNIX_EPOCH, fx);
        }
        assert_eq!((t.pod_unknown, t.lost), (3, 0));
    }
}
