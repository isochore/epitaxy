// SPDX-License-Identifier: Apache-2.0

//! The 1 s telemetry window: one
//! `FlowCryptoSummary` per aggregation key. Counters add up, group lists are unions.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use prost::Message;
use proto::agility::v1::{FlowCryptoSummary, TrafficCohort, Tunnel};

use crate::flow::{Observation, Outcome};
use crate::quota::Admitted;

/// Aggregation keys per window. A full window stays below the 8 MiB message limit of the engine.
pub const MAX_FLOW_KEYS: usize = 4_096;
/// Keys above this count are only for flows without a peer. A scan from many prefixes then loses
/// the peers, which are the only unbounded part of the key, and no count.
pub const MAX_PEER_KEYS: usize = MAX_FLOW_KEYS - 512;
/// Addresses of one peer prefix per window, which is every address of a /24. The addresses of one
/// IPv6 /48 have no other bound; the prefix stays when an address is above this one.
pub const MAX_PREFIX_ADDRESSES: usize = 256;
/// `offered_groups` and `key_share_groups` keep at most this many values.
pub const MAX_GROUPS: usize = 64;
/// Alert descriptions that one flow counts apart. The peer picks the value, so the others count
/// under [`UNKNOWN_ALERT`].
pub const MAX_ALERTS: usize = 8;
/// The key of an alert without a known description.
pub const UNKNOWN_ALERT: u32 = 255;
/// Encoded server chains of one window. The server picks its chain, so without a limit the chains
/// make the message too large for the engine and the flows are lost with them.
pub const MAX_CHAIN_BYTES: usize = 512 << 10;
/// The share of one workload in [`MAX_CHAIN_BYTES`]. It holds two of the largest chains.
pub const MAX_WORKLOAD_CHAIN_BYTES: usize = 32 << 10;

/// An observation with its attribution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Flow {
    pub obs: Observation,
    pub namespace: String,
    pub kind: &'static str,
    pub name: String,
    pub peer: String,
    /// The address of a peer that is not a pod of this node.
    pub address: Option<IpAddr>,
    pub cohort: TrafficCohort,
    pub tunnel: Tunnel,
    pub policy_namespace: String,
    pub policy_name: String,
    pub rollout_generation: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Key {
    namespace: String,
    kind: &'static str,
    name: String,
    peer: String,
    address: Option<IpAddr>,
    cohort: TrafficCohort,
    transport: i32,
    role: i32,
    tls_version: u16,
    cipher_suite: u16,
    named_group: u16,
    group_class: u8,
    tunnel: Tunnel,
    cert_sig_oid: String,
    policy_namespace: String,
    policy_name: String,
    rollout_generation: u64,
    ssh_kex: String,
    ssh_host_key_alg: String,
    quic_version: u32,
    /// Without it, the offer of one caller would hide another caller that offered none: behind the
    /// same address, or after both lost their peer.
    offers_pq: bool,
}

#[derive(Default)]
pub struct Window {
    flows: HashMap<Key, FlowCryptoSummary>,
    addresses: HashMap<String, HashSet<IpAddr>>,
    chain_bytes: usize,
    /// By namespace and name of the workload.
    workload_chain_bytes: HashMap<(String, String), usize>,
    /// Observations dropped in this window because [`MAX_FLOW_KEYS`] was reached.
    pub dropped: u64,
    /// Observations of this window that lost their peer.
    pub peers_folded: u64,
    /// Server chains that the byte limits kept out of this window. Their flows are in it.
    pub chains_left_out: u64,
}

fn union(into: &mut Vec<u32>, from: impl IntoIterator<Item = u16>) {
    for g in from {
        if into.len() >= MAX_GROUPS {
            return;
        }
        if !into.contains(&u32::from(g)) {
            into.push(g.into());
        }
    }
}

/// The 4 or 16 bytes of an address in network order.
pub fn octets(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => v6.octets().to_vec(),
    }
}

impl Window {
    /// Returns whether the window took the server chain of the flow.
    pub fn add(&mut self, f: &Flow, admitted: Admitted) -> bool {
        let o = &f.obs;
        let mut key = Key {
            namespace: f.namespace.clone(),
            kind: f.kind,
            name: f.name.clone(),
            peer: f.peer.clone(),
            address: f.address,
            cohort: f.cohort,
            transport: o.transport.into(),
            role: o.role.into(),
            tls_version: o.tls_version,
            cipher_suite: o.cipher_suite,
            named_group: o.named_group,
            group_class: o.group_class,
            tunnel: f.tunnel,
            cert_sig_oid: o.cert_sig_oid.clone(),
            policy_namespace: f.policy_namespace.clone(),
            policy_name: f.policy_name.clone(),
            rollout_generation: f.rollout_generation,
            ssh_kex: o.ssh_kex.clone(),
            ssh_host_key_alg: o.ssh_host_key_alg.clone(),
            quic_version: o.quic_version,
            offers_pq: o.offered_groups.iter().any(|g| registry::is_pq(*g)),
        };
        if !self.flows.contains_key(&key) {
            if self.flows.len() >= MAX_PEER_KEYS {
                self.peers_folded += 1;
                key.peer.clear();
                key.address = None;
            } else if let Some(ip) = key.address {
                let known = self.addresses.entry(key.peer.clone()).or_default();
                if known.len() < MAX_PREFIX_ADDRESSES {
                    known.insert(ip);
                } else if !known.contains(&ip) {
                    key.address = None;
                }
            }
        }
        if self.flows.len() >= MAX_FLOW_KEYS && !self.flows.contains_key(&key) {
            self.dropped += 1;
            return false;
        }
        let (peer, address) = (key.peer.clone(), key.address);
        let s = self.flows.entry(key).or_insert_with(|| FlowCryptoSummary {
            workload_namespace: f.namespace.clone(),
            workload_name: f.name.clone(),
            workload_kind: f.kind.into(),
            peer_identity: peer,
            peer_address: address.map_or_else(Vec::new, octets),
            cohort: f.cohort.into(),
            tls_version: o.tls_version.into(),
            cipher_suite: o.cipher_suite.into(),
            named_group: o.named_group.into(),
            cert_sig_oid: o.cert_sig_oid.clone(),
            transport: o.transport.into(),
            role: o.role.into(),
            group_class: o.group_class.into(),
            tunnel: f.tunnel.into(),
            policy_namespace: f.policy_namespace.clone(),
            policy_name: f.policy_name.clone(),
            rollout_generation: f.rollout_generation,
            ssh_kex: o.ssh_kex.clone(),
            ssh_host_key_alg: o.ssh_host_key_alg.clone(),
            quic_version: o.quic_version,
            ..Default::default()
        });
        let mut took_chain = false;
        if s.server_certificates.is_empty() && !o.server_chain.is_empty() {
            // The tag and the length of a certificate take at most 5 bytes.
            let size: usize = o.server_chain.iter().map(|c| c.encoded_len() + 5).sum();
            let workload = (f.namespace.clone(), f.name.clone());
            let used = self.workload_chain_bytes.entry(workload).or_default();
            took_chain = *used + size <= MAX_WORKLOAD_CHAIN_BYTES
                && self.chain_bytes + size <= MAX_CHAIN_BYTES;
            if took_chain {
                *used += size;
                self.chain_bytes += size;
                s.server_certificates.clone_from(&o.server_chain);
            } else {
                self.chains_left_out += 1;
            }
        }
        let n = |b: bool| u64::from(b);
        let handshake = o.outcome.is_handshake();
        s.handshake_success_count += n(o.outcome == Outcome::Ok);
        s.prefix_capped_handshake_count += n(admitted.handshake);
        s.prefix_capped_failure_count += n(admitted.failure);
        s.psk_resumed_count += n(handshake && o.psk_resumed);
        s.psk_ke_count += n(handshake && o.psk_ke);
        s.hello_retry_count += u64::from(o.hello_retries);
        s.quic_retry_count += n(o.quic_retry);
        s.post_sh_abort_count += n(o.outcome.is_failure() && o.post_sh);
        s.handshake_retrans_count += u64::from(o.retrans_segs);
        s.abort_client_alert_count += n(o.outcome == Outcome::AbortClientAlert);
        s.abort_server_alert_count += n(o.outcome == Outcome::AbortServerAlert);
        s.abort_close_count += n(o.outcome == Outcome::AbortClose);
        s.outcome_unknown_count += n(o.outcome == Outcome::Unknown && !o.head_lost);
        s.guard_blocked_count += n(o.outcome == Outcome::Blocked);
        s.capture_truncated_count += n(o.capture_truncated);
        if let Some(d) = o.alert_desc {
            let known = &mut s.alert_counts_by_desc;
            let full = known.len() >= MAX_ALERTS && !known.contains_key(&d.into());
            let d = if full { UNKNOWN_ALERT } else { d.into() };
            *known.entry(d).or_default() += 1;
        }
        s.downgrade_sentinel |= o.downgrade_sentinel;
        s.is_quic_listener |= o.quic_answered;
        if o.mss > 0 && (s.min_observed_mss_bytes == 0 || o.mss < s.min_observed_mss_bytes) {
            s.min_observed_mss_bytes = o.mss;
        }
        union(&mut s.offered_groups, o.offered_groups.iter().copied());
        union(&mut s.key_share_groups, o.key_share_groups.iter().copied());
        union(
            &mut s.caller_offered_groups,
            o.offered_groups
                .iter()
                .copied()
                .filter(|g| registry::group(*g).is_some_and(|g| g.class as u8 >= 1)),
        );
        took_chain
    }

    /// The summaries of the window; the window starts empty again.
    pub fn take(&mut self) -> Vec<FlowCryptoSummary> {
        self.dropped = 0;
        self.peers_folded = 0;
        self.chains_left_out = 0;
        self.addresses.clear();
        self.chain_bytes = 0;
        self.workload_chain_bytes.clear();
        self.flows.drain().map(|(_, v)| v).collect()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use proto::agility::v1::{CertificateSummary, Role, Transport};

    pub(crate) fn obs(outcome: Outcome) -> Observation {
        Observation {
            cgroup_id: 1,
            local: "10.0.0.5:443".parse().unwrap(),
            remote: "198.51.100.7:50000".parse().unwrap(),
            transport: Transport::TcpTls,
            role: Role::Server,
            outcome,
            post_sh: true,
            tls_version: 0x0304,
            cipher_suite: 0x1301,
            named_group: 0x11ec,
            group_class: 2,
            offered_groups: vec![0x11ec, 0x001d, 0x0017],
            key_share_groups: vec![0x11ec],
            psk_resumed: false,
            psk_ke: false,
            hello_retries: 0,
            quic_retry: false,
            quic_answered: false,
            alert_desc: None,
            retrans_segs: 1,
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

    fn flow(o: Observation) -> Flow {
        Flow {
            obs: o,
            namespace: "shop".into(),
            kind: "Deployment",
            name: "web".into(),
            peer: "198.51.100.0/24".into(),
            address: None,
            cohort: TrafficCohort::Canary,
            tunnel: Tunnel::None,
            policy_namespace: "shop".into(),
            policy_name: "web-pqc".into(),
            rollout_generation: 4,
        }
    }

    /// Both callers negotiated X25519, behind the same address.
    #[test]
    fn an_offer_does_not_hide_a_caller_without_one() {
        let mut w = Window::default();
        for offered in [vec![0x11ec, 0x001d], vec![0x001d]] {
            let mut o = obs(Outcome::Ok);
            (o.named_group, o.group_class, o.offered_groups) = (0x001d, 0, offered);
            w.add(&flow(o), Admitted::default());
        }
        let mut offers: Vec<_> = w.take().into_iter().map(|s| s.offered_groups).collect();
        offers.sort();
        assert_eq!(offers, [vec![0x001d], vec![0x11ec, 0x001d]]);
    }

    #[test]
    fn counters_add_and_lists_unite() {
        let mut w = Window::default();
        let yes = Admitted {
            handshake: true,
            failure: false,
        };
        w.add(&flow(obs(Outcome::Ok)), yes);
        let mut o = obs(Outcome::AbortServerAlert);
        o.alert_desc = Some(42);
        o.mss = 1360;
        o.offered_groups = vec![0x0200, 0x11ec];
        w.add(
            &flow(o),
            Admitted {
                handshake: true,
                failure: true,
            },
        );
        let mut o = obs(Outcome::Unknown);
        o.psk_resumed = true;
        o.mss = 0;
        w.add(&flow(o), Admitted::default());
        let mut other = obs(Outcome::Ok);
        other.named_group = 0x001d;
        other.group_class = 0;
        w.add(&flow(other), yes);

        let mut all = w.take();
        all.sort_by_key(|s| s.named_group);
        assert_eq!(all.len(), 2);
        let s = &all[1];
        assert_eq!(
            (
                s.handshake_success_count,
                s.prefix_capped_handshake_count,
                s.prefix_capped_failure_count
            ),
            (1, 2, 1)
        );
        assert_eq!(
            (
                s.abort_server_alert_count,
                s.post_sh_abort_count,
                s.outcome_unknown_count
            ),
            (1, 1, 1)
        );
        assert_eq!(
            s.psk_resumed_count, 0,
            "unknown outcomes are not handshakes"
        );
        assert_eq!(s.alert_counts_by_desc.get(&42), Some(&1));
        assert_eq!(s.min_observed_mss_bytes, 1360);
        assert_eq!(s.handshake_retrans_count, 3);
        assert_eq!(s.offered_groups, [0x11ec, 0x001d, 0x0017, 0x0200]);
        assert_eq!(
            s.caller_offered_groups,
            [0x11ec, 0x0200],
            "class 1 to 3 only"
        );
        assert_eq!(
            (
                s.policy_namespace.as_str(),
                s.policy_name.as_str(),
                s.rollout_generation
            ),
            ("shop", "web-pqc", 4)
        );
        assert_eq!(s.cohort, TrafficCohort::Canary as i32);
        assert!(w.take().is_empty());
    }

    #[test]
    fn full_window_keeps_every_count() {
        let mut w = Window::default();
        let n = MAX_FLOW_KEYS + 10;
        let yes = Admitted {
            handshake: true,
            failure: false,
        };
        for i in 0..n {
            let mut f = flow(obs(Outcome::Ok));
            f.peer = format!("p{i}");
            w.add(&f, yes);
        }
        assert_eq!((w.dropped, w.peers_folded), (0, (n - MAX_PEER_KEYS) as u64));
        let all = w.take();
        assert_eq!(all.len(), MAX_PEER_KEYS + 1);
        let sum: u64 = all.iter().map(|f| f.prefix_capped_handshake_count).sum();
        assert_eq!(sum, n as u64);
        let folded = all.iter().find(|f| f.peer_identity.is_empty()).unwrap();
        assert_eq!(folded.handshake_success_count, (n - MAX_PEER_KEYS) as u64);

        // Other parts of the key are bounded by the workloads of the node; the last bound drops.
        for i in 0..n {
            let mut f = flow(obs(Outcome::Ok));
            f.name = format!("w{i}");
            w.add(&f, yes);
        }
        assert_eq!(w.dropped, 10);
        assert_eq!(w.take().len(), MAX_FLOW_KEYS);
        let mut o = obs(Outcome::Ok);
        o.offered_groups = (0..500).collect();
        w.add(&flow(o), Admitted::default());
        assert_eq!(w.take()[0].offered_groups.len(), MAX_GROUPS);
    }

    #[test]
    fn a_prefix_keeps_a_bounded_number_of_addresses() {
        let mut w = Window::default();
        let n = MAX_PREFIX_ADDRESSES + 10;
        for i in (0..n).chain(0..n) {
            let mut f = flow(obs(Outcome::Ok));
            f.peer = "2001:db8:1::/48".into();
            f.address = Some(format!("2001:db8:1::{i:x}").parse().unwrap());
            w.add(&f, Admitted::default());
        }
        let all = w.take();
        assert_eq!(all.len(), MAX_PREFIX_ADDRESSES + 1);
        assert!(all.iter().all(|f| f.peer_identity == "2001:db8:1::/48"));
        let folded = all.iter().find(|f| f.peer_address.is_empty()).unwrap();
        assert_eq!(folded.handshake_success_count, 20);
        assert!(w.addresses.is_empty());
    }

    /// The largest chain that the parser gives.
    pub(crate) fn largest_chain(serial: usize) -> Vec<CertificateSummary> {
        use crate::flow::{MAX_CHAIN, MAX_NAME_BYTES, MAX_OID_BYTES};
        let year_9999 = Some(prost_types::Timestamp {
            seconds: 253_402_300_799,
            nanos: 0,
        });
        let c = CertificateSummary {
            signature_algorithm_oid: "1".repeat(MAX_OID_BYTES),
            public_key_algorithm_oid: "1".repeat(MAX_OID_BYTES),
            public_key_curve_oid: "1".repeat(MAX_OID_BYTES),
            public_key_bits: u32::MAX,
            not_before: year_9999,
            not_after: year_9999,
            subject: "s".repeat(MAX_NAME_BYTES),
            issuer: "i".repeat(MAX_NAME_BYTES),
            sha256_fingerprint: format!("{serial:032}").into_bytes(),
            is_ca: true,
            key_usage: 0x1ff,
            subject_alt_names: vec![
                format!("DNS:{}", "a".repeat(wire::x509::MAX_ALT_NAME_BYTES));
                wire::x509::MAX_ALT_NAMES
            ],
        };
        vec![c; MAX_CHAIN]
    }

    #[test]
    fn full_window_fits_one_message() {
        use crate::flow::{MAX_OID_BYTES, MAX_SSH_NAME};
        use proto::agility::v1::{CryptoTelemetryBatch, ProbeCounters};
        let pq = (0..=u16::MAX).filter(|g| registry::group(*g).is_some_and(|g| g.class as u8 >= 1));
        let groups: Vec<u16> = pq.chain(0xff00..=0xffff).collect();
        // More than a node can count in one window.
        let n = 1u64 << 34;
        // An SSH connection has no certificate and no groups.
        for ssh in [false, true] {
            let mut w = Window::default();
            for i in 0..MAX_FLOW_KEYS {
                let mut o = obs(Outcome::AbortClientAlert);
                (o.tls_version, o.cipher_suite, o.named_group) = (0xffff, 0xffff, 0xffff);
                (o.quic_version, o.mss) = (u32::MAX, u32::MAX);
                (o.downgrade_sentinel, o.quic_answered) = (true, true);
                if ssh {
                    o.ssh_kex = "k".repeat(MAX_SSH_NAME);
                    o.ssh_host_key_alg = "h".repeat(MAX_SSH_NAME);
                    (o.offered_groups, o.key_share_groups) = (vec![], vec![]);
                } else {
                    o.cert_sig_oid = "1".repeat(MAX_OID_BYTES);
                    o.offered_groups.clone_from(&groups);
                    o.key_share_groups.clone_from(&groups);
                    o.server_chain = largest_chain(i);
                }
                let mut f = flow(o);
                f.namespace = "n".repeat(63);
                f.kind = "StatefulSet";
                f.name = format!("{:0253}", i / 2);
                f.peer = format!("{i:0317}");
                f.address = Some(std::net::Ipv6Addr::from(u128::MAX).into());
                f.tunnel = Tunnel::Hbone;
                f.policy_namespace = "n".repeat(63);
                f.policy_name = "p".repeat(253);
                f.rollout_generation = u64::MAX;
                // The peer tells the first flows apart; without it, the generation does.
                f.rollout_generation -= i as u64 % 2;
                for desc in 240..=255 {
                    f.obs.alert_desc = Some(desc);
                    w.add(&f, Admitted::default());
                    f.obs.server_chain.clear();
                }
            }
            let mut flows = w.take();
            assert_eq!(flows.len(), MAX_FLOW_KEYS);
            let chains = flows.iter().filter(|f| !f.server_certificates.is_empty());
            assert_eq!(chains.count() > 0, !ssh);
            for s in &mut flows {
                assert_eq!(s.alert_counts_by_desc.values().sum::<u64>(), 16);
                s.alert_counts_by_desc.values_mut().for_each(|c| *c = n);
                for c in [
                    &mut s.handshake_success_count,
                    &mut s.prefix_capped_handshake_count,
                    &mut s.prefix_capped_failure_count,
                    &mut s.psk_resumed_count,
                    &mut s.psk_ke_count,
                    &mut s.hello_retry_count,
                    &mut s.quic_retry_count,
                    &mut s.post_sh_abort_count,
                    &mut s.handshake_retrans_count,
                    &mut s.abort_client_alert_count,
                    &mut s.abort_server_alert_count,
                    &mut s.abort_close_count,
                    &mut s.outcome_unknown_count,
                    &mut s.guard_blocked_count,
                    &mut s.capture_truncated_count,
                ] {
                    *c = n;
                }
            }
            let time = Some(prost_types::Timestamp {
                seconds: i64::MAX,
                nanos: 999_999_999,
            });
            let batch = CryptoTelemetryBatch {
                node_name: "n".repeat(253),
                window_start: time,
                window_end: time,
                flows,
                counters: Some(ProbeCounters {
                    lost_handshakes: u64::MAX,
                    ringbuf_dropped_events: u64::MAX,
                    capture_truncated: u64::MAX,
                    cursor_desync: u64::MAX,
                    missed_on_listener: u64::MAX,
                    quic_flows_evicted: u64::MAX,
                }),
                kernel_guard_self_test: 2,
                certificates: Vec::new(),
            };
            let size = batch.encoded_len();
            assert!(size < cbom::grpc::MAX_MESSAGE_BYTES, "ssh {ssh}: {size}");
        }
    }
}
