// SPDX-License-Identifier: Apache-2.0

//! Local fuse: distinct failing canary prefixes in a sliding window,
//! with a minimum failure ratio. Successes count in the denominator and never clear the failure
//! set. Only post-ServerHello aborts count as failures.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::time::{Duration, Instant};

/// The fuse tracks at most this many failing prefixes.
pub const MAX_TRACKED_PREFIXES: usize = 1024;
/// At least this many distinct prefixes, whatever the policy says.
pub const MIN_DISTINCT_PREFIXES: usize = 3;
// ponytail: bounds memory at 16 MiB; per-interval buckets if a window must hold more outcomes.
const MAX_EVENTS: usize = 1 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Prefix {
    V4([u8; 3]),
    V6([u8; 6]),
}

impl Prefix {
    /// The /24 of an IPv4 address or the /48 of an IPv6 address. IPv4-mapped IPv6 addresses
    /// count as IPv4.
    pub fn from_ip(ip: IpAddr) -> Self {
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

/// `CanaryOutcome.remote_addr`: 4 or 16 bytes.
pub fn addr_from_bytes(b: &[u8]) -> Option<IpAddr> {
    match b.len() {
        4 => Some(IpAddr::from(<[u8; 4]>::try_from(b).ok()?)),
        16 => Some(IpAddr::from(<[u8; 16]>::try_from(b).ok()?)),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FuseStats {
    pub distinct_failed_prefixes: u32,
    pub failures: u64,
    pub attempts: u64,
}

pub struct Fuse {
    window: Duration,
    distinct_threshold: usize,
    min_fail_ratio: f64,
    failed: HashMap<Prefix, Instant>,
    events: VecDeque<(Instant, bool)>,
    failures: u64,
}

impl Fuse {
    pub fn new(window: Duration, distinct_threshold: usize, min_failure_ratio_bps: u32) -> Self {
        Self {
            window,
            distinct_threshold: distinct_threshold.max(MIN_DISTINCT_PREFIXES),
            min_fail_ratio: f64::from(min_failure_ratio_bps.min(10_000)) / 10_000.0,
            failed: HashMap::new(),
            events: VecDeque::new(),
            failures: 0,
        }
    }

    /// Records one canary outcome. Returns true when the fuse trips.
    pub fn record(&mut self, now: Instant, ip: IpAddr, post_sh_abort: bool) -> bool {
        let cutoff = now.checked_sub(self.window).unwrap_or(now);
        while self.events.front().is_some_and(|e| e.0 < cutoff) || self.events.len() >= MAX_EVENTS {
            if self.events.pop_front().is_some_and(|e| e.1) {
                self.failures -= 1;
            }
        }
        self.failed.retain(|_, t| *t >= cutoff);
        self.events.push_back((now, post_sh_abort));
        if post_sh_abort {
            self.failures += 1;
            let p = Prefix::from_ip(ip);
            if self.failed.len() < MAX_TRACKED_PREFIXES || self.failed.contains_key(&p) {
                self.failed.insert(p, now);
            }
        }
        self.failed.len() >= self.distinct_threshold
            && self.failures as f64 / self.events.len() as f64 >= self.min_fail_ratio
    }

    pub fn stats(&self) -> FuseStats {
        FuseStats {
            distinct_failed_prefixes: self.failed.len() as u32,
            failures: self.failures,
            attempts: self.events.len() as u64,
        }
    }

    pub fn window(&self) -> Duration {
        self.window
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: Duration = Duration::from_secs(1);

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn trips_on_distinct_prefixes_even_with_interleaved_successes() {
        let t0 = Instant::now();
        let mut f = Fuse::new(10 * S, 3, 2000);
        assert!(!f.record(t0, ip("10.0.1.1"), true));
        assert!(!f.record(t0, ip("10.0.1.2"), false));
        assert!(!f.record(t0, ip("10.0.2.1"), true));
        assert!(!f.record(t0, ip("10.0.9.9"), false));
        assert!(f.record(t0, ip("10.0.3.1"), true));
        assert_eq!(
            f.stats(),
            FuseStats {
                distinct_failed_prefixes: 3,
                failures: 3,
                attempts: 5
            }
        );
    }

    #[test]
    fn failures_in_one_prefix_count_once() {
        let t0 = Instant::now();
        let mut f = Fuse::new(10 * S, 3, 0);
        for host in 1..=200u8 {
            assert!(!f.record(t0, IpAddr::from([192, 0, 2, host]), true));
        }
        for host in 1..=200u8 {
            assert!(!f.record(
                t0,
                IpAddr::from([0x2001, 0xdb8, 7, 0, 0, 0, 0, u16::from(host)]),
                true
            ));
        }
        assert_eq!(f.stats().distinct_failed_prefixes, 2);
    }

    #[test]
    fn ipv4_mapped_addresses_share_the_ipv4_prefix() {
        assert_eq!(
            Prefix::from_ip(ip("::ffff:10.1.2.3")),
            Prefix::from_ip(ip("10.1.2.200"))
        );
        assert_ne!(
            Prefix::from_ip(ip("::ffff:10.1.2.3")),
            Prefix::from_ip(ip("::ffff:10.1.3.3"))
        );
        let t0 = Instant::now();
        let mut f = Fuse::new(10 * S, 3, 0);
        f.record(t0, ip("::ffff:10.1.2.3"), true);
        f.record(t0, ip("10.1.2.4"), true);
        assert!(!f.record(t0, ip("::ffff:10.1.3.3"), true));
        assert!(f.record(t0, ip("10.1.4.3"), true));
        assert_eq!(addr_from_bytes(&[10, 1, 2, 3]), Some(ip("10.1.2.3")));
        assert_eq!(addr_from_bytes(&[0; 5]), None);
    }

    #[test]
    fn failures_expire_with_the_window() {
        let t0 = Instant::now();
        let mut f = Fuse::new(10 * S, 3, 0);
        f.record(t0, ip("10.0.1.1"), true);
        f.record(t0 + 5 * S, ip("10.0.2.1"), true);
        // The first failure is 11 s old and no longer counts.
        assert!(!f.record(t0 + 11 * S, ip("10.0.3.1"), true));
        assert_eq!(
            f.stats(),
            FuseStats {
                distinct_failed_prefixes: 2,
                failures: 2,
                attempts: 2
            }
        );
        assert!(f.record(t0 + 12 * S, ip("10.0.4.1"), true));
    }

    #[test]
    fn successes_never_clear_but_dilute_below_the_minimum_ratio() {
        let t0 = Instant::now();
        let mut f = Fuse::new(10 * S, 3, 2000);
        for i in 0..100u8 {
            f.record(t0, IpAddr::from([172, 16, i, 1]), false);
        }
        // Three distinct failing prefixes, but 3 of 103 is below 20 percent.
        for i in 0..3u8 {
            assert!(!f.record(t0, IpAddr::from([10, i, 0, 1]), true));
        }
        assert_eq!(f.stats().distinct_failed_prefixes, 3);
        // When the successes age out, the same failures trip the fuse.
        for i in 3..6u8 {
            f.record(t0 + 9 * S, IpAddr::from([10, i, 0, 1]), true);
        }
        assert!(f.record(
            t0 + 10 * S + Duration::from_millis(1),
            IpAddr::from([10, 9, 0, 1]),
            true
        ));
    }

    #[test]
    fn at_least_three_prefixes_whatever_the_policy_says() {
        let t0 = Instant::now();
        let mut f = Fuse::new(10 * S, 1, 0);
        assert!(!f.record(t0, ip("10.0.1.1"), true));
        assert!(!f.record(t0, ip("10.0.2.1"), true));
        assert!(f.record(t0, ip("10.0.3.1"), true));
    }

    #[test]
    fn tracked_prefixes_are_bounded() {
        let t0 = Instant::now();
        let mut f = Fuse::new(10 * S, 5000, 0);
        for i in 0..2000u32 {
            f.record(
                t0,
                IpAddr::from((0x0a00_0000 | (i << 8)).to_be_bytes()),
                true,
            );
        }
        assert_eq!(
            f.stats().distinct_failed_prefixes as usize,
            MAX_TRACKED_PREFIXES
        );
    }
}
