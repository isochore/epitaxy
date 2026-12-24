// SPDX-License-Identifier: Apache-2.0

//! STEK drain. Envoy encrypts with the first key and decrypts with all
//! keys, so the drain removes draining keys per proxy pod. Over the drain, the share of proxies
//! that reject tickets of an old epoch grows linearly.
//!
//! The canary filter chain gets its own keys. With shared keys, a client that moves from the
//! baseline chain to the canary chain resumes with a baseline ticket and never meets the canary
//! certificate. Every node derives the same canary keys from the one ring of the operator.

use std::time::{Duration, SystemTime};

use aws_lc_rs::hkdf;
use proto::agility::v1::EpochStekRing;
use xxhash_rust::xxh64::xxh64;
use zeroize::Zeroizing;

/// The agent evaluates the drain at this interval.
pub const DRAIN_TICK: Duration = Duration::from_secs(10);
/// Envoy requires 80-byte keys.
pub const KEY_LEN: usize = 80;

/// `rejectBps(t) = min(10000, floor(10000 * (t - drain_start) / drain_duration))`.
pub fn reject_bps(now: SystemTime, drain_start: SystemTime, drain_duration: Duration) -> u32 {
    let elapsed = now.duration_since(drain_start).unwrap_or_default();
    if drain_duration.is_zero() {
        return if now >= drain_start { 10_000 } else { 0 };
    }
    (10_000 * elapsed.as_nanos() / drain_duration.as_nanos()).min(10_000) as u32
}

/// Pod `pod_uid` removes draining epoch `epoch` when `XXH64("<pod UID>/<epoch>", 0) % 10000 < rejectBps`.
pub fn removes(pod_uid: &str, epoch: u64, reject_bps: u32) -> bool {
    xxh64(format!("{pod_uid}/{epoch}").as_bytes(), 0) % 10_000 < u64::from(reject_bps)
}

const CANARY_LABEL: &[u8] = b"epitaxy stek canary v1";

struct KeyLen;

impl hkdf::KeyType for KeyLen {
    fn len(&self) -> usize {
        KEY_LEN
    }
}

/// The canary key of a ring key: HKDF-SHA256 with an empty salt and the info `CANARY_LABEL`.
pub fn canary_key(ring_key: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(vec![0; KEY_LEN]);
    hkdf::Salt::new(hkdf::HKDF_SHA256, &[])
        .extract(ring_key)
        .expand(&[CANARY_LABEL], KeyLen)
        .and_then(|okm| okm.fill(&mut out))
        .expect("80 bytes are within the HKDF-SHA256 output limit");
    out
}

/// The keys that pod `pod_uid` serves at `now`: the active key first, then the draining keys it
/// still accepts.
pub fn keys<'a>(ring: &'a EpochStekRing, pod_uid: &str, now: SystemTime) -> Vec<&'a [u8]> {
    let start = ring
        .drain_start
        .and_then(|t| SystemTime::try_from(t).ok())
        .unwrap_or(SystemTime::UNIX_EPOCH);
    let duration = ring
        .drain_duration
        .and_then(|d| Duration::try_from(d).ok())
        .unwrap_or_default();
    let bps = reject_bps(now, start, duration);
    ring.active
        .iter()
        .map(|k| k.key.as_slice())
        .chain(
            ring.draining
                .iter()
                .filter(|k| !removes(pod_uid, k.epoch, bps))
                .map(|k| k.key.as_slice()),
        )
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use proto::agility::v1::StekKey;

    #[test]
    fn reject_bps_is_linear_and_clamped() {
        let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        let d = Duration::from_secs(1200);
        assert_eq!(reject_bps(t0 - Duration::from_secs(5), t0, d), 0);
        assert_eq!(reject_bps(t0, t0, d), 0);
        assert_eq!(reject_bps(t0 + Duration::from_secs(300), t0, d), 2500);
        assert_eq!(reject_bps(t0 + Duration::from_millis(600_119), t0, d), 5000);
        assert_eq!(reject_bps(t0 + d, t0, d), 10_000);
        assert_eq!(reject_bps(t0 + 2 * d, t0, d), 10_000);
        assert_eq!(reject_bps(t0, t0, Duration::ZERO), 10_000);
    }

    #[test]
    fn share_of_rejecting_proxies_follows_the_drain() {
        let pods: Vec<String> = (0..20_000)
            .map(|i| format!("4f6b{i:04x}-a1b2-4c3d-8e9f-{i:012x}"))
            .collect();
        for epoch in [1u64, 7, 123_456] {
            let mut previous: Vec<bool> = Vec::new();
            for step in 0..=20u32 {
                let bps = step * 500;
                let rejecting: Vec<bool> = pods.iter().map(|p| removes(p, epoch, bps)).collect();
                let share = rejecting.iter().filter(|r| **r).count() as f64 / pods.len() as f64;
                assert!(
                    (share - f64::from(bps) / 10_000.0).abs() < 0.015,
                    "epoch {epoch} bps {bps}: share {share}"
                );
                // A pod that rejected stays rejecting: the drain never brings a key back.
                assert!(
                    previous
                        .iter()
                        .zip(&rejecting)
                        .all(|(was, now)| !*was || *now)
                );
                previous = rejecting;
            }
        }
    }

    #[test]
    fn active_key_first_and_drained_keys_removed() {
        let key = |epoch, b| StekKey {
            epoch,
            key: vec![b; KEY_LEN],
        };
        let now = SystemTime::now();
        let ring = EpochStekRing {
            active: Some(key(3, 3)),
            draining: vec![key(2, 2), key(1, 1)],
            drain_start: Some((now - Duration::from_secs(60)).into()),
            drain_duration: Some(Duration::from_secs(60).try_into().unwrap()),
        };
        assert_eq!(keys(&ring, "pod", now), vec![&[3; KEY_LEN][..]]);
        let ring = EpochStekRing {
            drain_start: Some(now.into()),
            ..ring
        };
        assert_eq!(
            keys(&ring, "pod", now),
            vec![&[3; KEY_LEN][..], &[2; KEY_LEN], &[1; KEY_LEN]]
        );
    }

    #[test]
    fn canary_keys_are_distinct_and_the_same_on_every_node() {
        let (a, b) = (canary_key(&[7; KEY_LEN]), canary_key(&[7; KEY_LEN]));
        assert_eq!((a.len(), &a), (KEY_LEN, &b));
        assert_ne!(&a[..], &[7; KEY_LEN][..]);
        assert_ne!(a, canary_key(&[8; KEY_LEN]));
    }
}
