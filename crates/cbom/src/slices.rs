// SPDX-License-Identifier: Apache-2.0

//! Cohort slices: per policy, rollout generation and 1 s window, the sums
//! of the per-prefix capped counters of all nodes, and the canary chain handshakes from the
//! proxy access logs. Window W closes at its end plus 2 s; later flows are late.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use prost_types::Timestamp;
use proto::agility::v1::{
    CohortCounts, CohortSlice, FlowCryptoSummary, Role, TrafficCohort, Transport,
};

use crate::model::{Reject, Secs, is_pq, offers_pq};

/// Seconds after the window end before the window closes.
pub const GRACE: Secs = 2;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Key {
    start: Secs,
    namespace: String,
    name: String,
    generation: u64,
}

#[derive(Default)]
struct Acc {
    baseline: CohortCounts,
    canary: CohortCounts,
    proxy: u64,
    proxy_hybrid: u64,
    nodes: BTreeSet<String>,
}

pub struct Slices {
    open: BTreeMap<Key, Acc>,
    /// Windows that start before this second are closed.
    closed_before: Secs,
    max_open: usize,
}

fn add(c: &mut CohortCounts, f: &FlowCryptoSummary) {
    c.handshakes = c.handshakes.saturating_add(f.prefix_capped_handshake_count);
    c.failures = c.failures.saturating_add(f.prefix_capped_failure_count);
    c.unknown = c.unknown.saturating_add(f.outcome_unknown_count);
    c.post_sh_aborts = c.post_sh_aborts.saturating_add(f.post_sh_abort_count);
    if f.role() != Role::Server || f.transport() == Transport::Ssh {
        return;
    }
    // A psk_ke resumption runs no key exchange, so it shows nothing about the groups.
    let n = f.handshake_success_count.saturating_sub(f.psk_ke_count);
    if is_pq(f.named_group) {
        c.hybrid_negotiated = c.hybrid_negotiated.saturating_add(n);
    } else if !offers_pq(f) {
        return;
    }
    c.hybrid_offered = c.hybrid_offered.saturating_add(n);
}

/// The probe names the policy namespace; without it the policy is in the namespace of the
/// workload, which holds for every mode except DownstreamListenerWeighted.
pub fn policy_namespace(f: &FlowCryptoSummary) -> &str {
    if f.policy_namespace.is_empty() {
        &f.workload_namespace
    } else {
        &f.policy_namespace
    }
}

impl Slices {
    /// A new leader starts at the next window, because the earlier ones may hold counts of the
    /// previous leader.
    pub fn new(now: Secs, max_open: usize) -> Self {
        Self {
            open: BTreeMap::new(),
            closed_before: now + 1,
            max_open,
        }
    }

    /// True when the window that starts at `start` is closed.
    pub fn late(&self, start: Secs) -> bool {
        start < self.closed_before
    }

    fn acc(
        &mut self,
        start: Secs,
        namespace: &str,
        name: &str,
        generation: u64,
    ) -> Result<&mut Acc, Reject> {
        if self.late(start) {
            return Err("late");
        }
        let k = Key {
            start,
            namespace: namespace.into(),
            name: name.into(),
            generation,
        };
        if !self.open.contains_key(&k) && self.open.len() >= self.max_open {
            return Err("slice_limit");
        }
        Ok(self.open.entry(k).or_default())
    }

    /// Adds a probe flow of `node` in the window that starts at `start`. Flows of no policy
    /// do not count.
    pub fn add_flow(
        &mut self,
        node: &str,
        start: Secs,
        f: &FlowCryptoSummary,
    ) -> Result<(), Reject> {
        if f.policy_name.is_empty() {
            return Ok(());
        }
        let a = self.acc(
            start,
            policy_namespace(f),
            &f.policy_name,
            f.rollout_generation,
        )?;
        match f.cohort() {
            TrafficCohort::Canary => add(&mut a.canary, f),
            _ => add(&mut a.baseline, f),
        }
        if a.nodes.len() < 1024 {
            a.nodes.insert(node.to_owned());
        }
        Ok(())
    }

    /// Adds one handshake on an `epitaxy-canary-<policy>-<n>` filter chain. `hybrid` is true when it
    /// negotiated a hybrid or pure ML-KEM group.
    pub fn add_proxy(
        &mut self,
        start: Secs,
        namespace: &str,
        name: &str,
        generation: u64,
        hybrid: bool,
    ) -> Result<(), Reject> {
        let a = self.acc(start, namespace, name, generation)?;
        a.proxy += 1;
        a.proxy_hybrid += u64::from(hybrid);
        Ok(())
    }

    /// Closes the windows that ended at least [`GRACE`] seconds before `now`.
    pub fn close(&mut self, now: Secs) -> Vec<CohortSlice> {
        let cutoff = now.saturating_sub(GRACE);
        self.closed_before = self.closed_before.max(cutoff);
        let keep = self.open.split_off(&Key {
            start: self.closed_before,
            namespace: String::new(),
            name: String::new(),
            generation: 0,
        });
        let done = std::mem::replace(&mut self.open, keep);
        let ts = |s: Secs| Timestamp {
            seconds: i64::try_from(s).unwrap_or(i64::MAX),
            nanos: 0,
        };
        done.into_iter()
            .map(|(k, a)| CohortSlice {
                policy_namespace: k.namespace,
                policy_name: k.name,
                rollout_generation: k.generation,
                window_start: Some(ts(k.start)),
                window_end: Some(ts(k.start + 1)),
                baseline: Some(a.baseline),
                canary: Some(a.canary),
                reporting_nodes: u32::try_from(a.nodes.len()).unwrap_or(u32::MAX),
                proxy_canary_chain_handshakes: a.proxy,
                proxy_canary_chain_hybrid_handshakes: a.proxy_hybrid,
            })
            .collect()
    }
}

/// Connection IDs seen recently, to count each proxied connection once. Two
/// generations of at most `cap` entries: the older one drops when the newer one fills.
pub struct Dedupe {
    current: HashSet<String>,
    previous: HashSet<String>,
    cap: usize,
}

impl Dedupe {
    pub fn new(cap: usize) -> Self {
        Self {
            current: HashSet::new(),
            previous: HashSet::new(),
            cap,
        }
    }

    /// True the first time `id` arrives.
    pub fn first(&mut self, id: String) -> bool {
        if self.previous.contains(&id) || self.current.contains(&id) {
            return false;
        }
        if self.current.len() >= self.cap {
            self.previous = std::mem::take(&mut self.current);
        }
        self.current.insert(id);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flow(cohort: TrafficCohort, generation: u64, hs: u64, fail: u64) -> FlowCryptoSummary {
        FlowCryptoSummary {
            workload_namespace: "shop".into(),
            policy_name: "p".into(),
            rollout_generation: generation,
            cohort: cohort as i32,
            prefix_capped_handshake_count: hs,
            prefix_capped_failure_count: fail,
            outcome_unknown_count: 1,
            post_sh_abort_count: fail,
            ..Default::default()
        }
    }

    #[test]
    fn sums_nodes_per_window_and_generation() {
        let mut s = Slices::new(99, 16);
        s.add_flow("n1", 100, &flow(TrafficCohort::Canary, 4, 10, 1))
            .unwrap();
        s.add_flow("n2", 100, &flow(TrafficCohort::Canary, 4, 5, 2))
            .unwrap();
        s.add_flow("n2", 100, &flow(TrafficCohort::Baseline, 4, 50, 0))
            .unwrap();
        s.add_flow("n1", 100, &flow(TrafficCohort::Unspecified, 4, 7, 0))
            .unwrap();
        s.add_flow("n1", 100, &flow(TrafficCohort::Canary, 5, 3, 0))
            .unwrap();
        s.add_proxy(100, "shop", "p", 4, true).unwrap();
        s.add_proxy(100, "shop", "p", 4, false).unwrap();
        let mut none = flow(TrafficCohort::Canary, 4, 1, 0);
        none.policy_name.clear();
        s.add_flow("n1", 100, &none).unwrap();
        assert!(
            s.close(102).is_empty(),
            "the window stays open until its end plus 2 s"
        );
        let out = s.close(103);
        assert_eq!(out.len(), 2);
        let g4 = &out[0];
        assert_eq!(
            (
                g4.rollout_generation,
                g4.reporting_nodes,
                g4.proxy_canary_chain_handshakes,
                g4.proxy_canary_chain_hybrid_handshakes
            ),
            (4, 2, 2, 1)
        );
        assert_eq!(
            g4.canary,
            Some(CohortCounts {
                handshakes: 15,
                failures: 3,
                unknown: 2,
                post_sh_aborts: 3,
                ..Default::default()
            })
        );
        assert_eq!(
            g4.baseline.as_ref().unwrap().handshakes,
            57,
            "a flow without cohort is baseline"
        );
        assert_eq!(
            (
                g4.window_start.unwrap().seconds,
                g4.window_end.unwrap().seconds
            ),
            (100, 101)
        );
        assert_eq!(out[1].rollout_generation, 5);
        assert_eq!(
            s.add_flow("n1", 100, &flow(TrafficCohort::Canary, 4, 1, 0)),
            Err("late")
        );
        assert_eq!(
            s.add_flow("n1", 99, &flow(TrafficCohort::Canary, 4, 1, 0)),
            Err("late")
        );
        s.add_flow("n1", 101, &flow(TrafficCohort::Canary, 4, 1, 0))
            .unwrap();
    }

    #[test]
    fn hybrid_offer_and_negotiation() {
        let hs = |named_group: u32, offered: &[u32], ok: u64| FlowCryptoSummary {
            named_group,
            offered_groups: offered.to_vec(),
            handshake_success_count: ok,
            role: Role::Server.into(),
            transport: Transport::TcpTls.into(),
            ..flow(TrafficCohort::Canary, 4, ok, 0)
        };
        let mut s = Slices::new(99, 16);
        let mut resumed = hs(0, &[0x11ec], 4);
        resumed.psk_ke_count = 4;
        let mut upstream = hs(0x1d, &[0x11ec], 100);
        upstream.role = Role::Client.into();
        let mut ssh = hs(0, &[0x11ec], 100);
        ssh.transport = Transport::Ssh.into();
        for f in [
            hs(0x11ec, &[0x11ec, 0x1d], 7), // negotiated
            hs(0x1d, &[0x11ec, 0x1d], 3),   // the server ignored the offer
            hs(0x1d, &[0x1d, 0x17], 50),    // a caller without hybrid groups
            hs(0x1d, &[0x6399, 0x1d], 5),   // a pre-standard draft is no hybrid ML-KEM offer
            resumed,
            upstream,
            ssh,
        ] {
            s.add_flow("n1", 100, &f).unwrap();
        }
        let c = s.close(103)[0].canary.unwrap();
        assert_eq!((c.hybrid_offered, c.hybrid_negotiated), (10, 7));
    }

    #[test]
    fn new_leader_starts_at_the_next_window_and_bounds_open_slices() {
        let mut s = Slices::new(1000, 2);
        assert_eq!(s.add_proxy(1000, "a", "p", 1, false), Err("late"));
        s.add_proxy(1001, "a", "p", 1, false).unwrap();
        s.add_proxy(1001, "b", "p", 1, false).unwrap();
        assert_eq!(s.add_proxy(1001, "c", "p", 1, false), Err("slice_limit"));
        s.add_proxy(1001, "b", "p", 1, false).unwrap();
    }

    #[test]
    fn dedupe_is_bounded() {
        let mut d = Dedupe::new(2);
        assert!(d.first("a".into()));
        assert!(!d.first("a".into()));
        assert!(d.first("b".into()));
        assert!(d.first("c".into()));
        assert!(
            !d.first("a".into()),
            "the previous generation still holds a"
        );
        assert!(d.first("d".into()));
        assert!(d.first("e".into()));
        assert!(d.first("a".into()), "a left with its generation");
        assert!(d.current.len() + d.previous.len() <= 4);
    }
}
