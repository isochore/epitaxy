// SPDX-License-Identifier: Apache-2.0

//! The per-prefix quota against alert floods and masking floods: per node, per policy, per cohort
//! and per window. A prefix admits at most the handshake cap, a failure counts only
//! with its admitted handshake, and at most the alert cap of failures count. When a
//! table is full, new prefixes share one overflow bucket with the quota of one prefix.

use std::collections::HashMap;
use std::net::IpAddr;

/// Default of `--max-tracked-prefixes`.
pub const DEFAULT_MAX_TRACKED_PREFIXES: usize = 4_096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Prefix {
    V4([u8; 3]),
    V6([u8; 6]),
}

impl Prefix {
    /// The /24 or /48. An IPv4-mapped address counts as IPv4.
    pub fn of(ip: IpAddr) -> Self {
        match ip.to_canonical() {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                Prefix::V4([o[0], o[1], o[2]])
            }
            IpAddr::V6(v6) => {
                let o = v6.octets();
                Prefix::V6([o[0], o[1], o[2], o[3], o[4], o[5]])
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Caps {
    pub handshakes: u32,
    pub failures: u32,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Admitted {
    /// Counts in `prefix_capped_handshake_count`.
    pub handshake: bool,
    /// Counts in `prefix_capped_failure_count`.
    pub failure: bool,
}

#[derive(Default)]
struct Bucket {
    handshakes: u32,
    failures: u32,
}

#[derive(Default)]
struct Table {
    prefixes: HashMap<Prefix, Bucket>,
    overflow: Bucket,
}

/// The quota of one window. `K` identifies the policy and cohort.
pub struct Quota<K> {
    max_prefixes: usize,
    tables: HashMap<K, Table>,
    /// Handshakes that went to an overflow bucket in this window.
    pub overflowed: u64,
}

impl<K: std::hash::Hash + Eq> Quota<K> {
    pub fn new(max_prefixes: usize) -> Self {
        Self {
            max_prefixes,
            tables: HashMap::new(),
            overflowed: 0,
        }
    }

    /// Admits one handshake. Call it only for outcomes that are handshakes.
    pub fn admit(&mut self, key: K, ip: IpAddr, caps: Caps, failure: bool) -> Admitted {
        let t = self.tables.entry(key).or_default();
        let p = Prefix::of(ip);
        let b = if t.prefixes.contains_key(&p) || t.prefixes.len() < self.max_prefixes {
            t.prefixes.entry(p).or_default()
        } else {
            self.overflowed += 1;
            &mut t.overflow
        };
        if b.handshakes >= caps.handshakes {
            return Admitted::default();
        }
        b.handshakes += 1;
        let failure = failure && b.failures < caps.failures;
        b.failures += u32::from(failure);
        Admitted {
            handshake: true,
            failure,
        }
    }

    /// Starts the next window.
    pub fn reset(&mut self) {
        self.tables.clear();
        self.overflowed = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CAPS: Caps = Caps {
        handshakes: 50,
        failures: 5,
    };

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn run(q: &mut Quota<u8>, key: u8, addr: &str, n: usize, failure: bool) -> (usize, usize) {
        (0..n).fold((0, 0), |(h, f), _| {
            let a = q.admit(key, ip(addr), CAPS, failure);
            (h + usize::from(a.handshake), f + usize::from(a.failure))
        })
    }

    #[test]
    fn caps_per_prefix_and_failures_never_exceed_handshakes() {
        let mut q = Quota::new(DEFAULT_MAX_TRACKED_PREFIXES);
        // An alert flood from one /24: 5 failures count, out of 50 handshakes.
        assert_eq!(run(&mut q, 0, "192.0.2.1", 1000, true), (50, 5));
        // Same /24, another host: nothing more.
        assert_eq!(run(&mut q, 0, "192.0.2.99", 10, false), (0, 0));
        // IPv4-mapped addresses share the IPv4 prefix.
        assert_eq!(run(&mut q, 0, "::ffff:192.0.2.7", 10, false), (0, 0));
        // Another policy or cohort has its own table.
        assert_eq!(run(&mut q, 1, "192.0.2.1", 60, false), (50, 0));
        // /48 for IPv6.
        assert_eq!(run(&mut q, 0, "2001:db8:1:ffff::1", 40, false), (40, 0));
        assert_eq!(run(&mut q, 0, "2001:db8:1:0::2", 40, false), (10, 0));
        assert_eq!(run(&mut q, 0, "2001:db8:2::1", 1, true), (1, 1));
        // A failure that comes after the handshake cap does not count.
        let mut q = Quota::new(16);
        assert_eq!(run(&mut q, 0, "198.51.100.1", 50, false), (50, 0));
        assert_eq!(run(&mut q, 0, "198.51.100.1", 10, true), (0, 0));
        q.reset();
        assert_eq!(run(&mut q, 0, "198.51.100.1", 1, true), (1, 1));
    }

    #[test]
    fn masking_flood_does_not_dilute_other_prefixes() {
        // One prefix floods valid handshakes; failures of other prefixes still count fully.
        let mut q = Quota::new(DEFAULT_MAX_TRACKED_PREFIXES);
        assert_eq!(run(&mut q, 0, "203.0.113.5", 100_000, false), (50, 0));
        let mut fails = 0;
        for i in 0..20 {
            fails += run(&mut q, 0, &format!("10.{i}.0.1"), 3, true).1;
        }
        assert_eq!(fails, 60);
    }

    #[test]
    fn full_table_shares_one_overflow_bucket() {
        let mut q = Quota::new(4);
        for i in 0..4 {
            assert_eq!(run(&mut q, 0, &format!("10.0.{i}.1"), 1, false), (1, 0));
        }
        // Every new prefix after the fourth shares the quota of one prefix.
        let mut total = (0, 0);
        for i in 4..200 {
            let (h, f) = run(&mut q, 0, &format!("10.0.{i}.1"), 1, true);
            total = (total.0 + h, total.1 + f);
        }
        assert_eq!(total, (50, 5));
        assert_eq!(q.overflowed, 196);
        // Known prefixes keep their own buckets.
        assert_eq!(run(&mut q, 0, "10.0.0.1", 100, false), (49, 0));
    }
}
