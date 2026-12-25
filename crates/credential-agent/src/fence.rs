// SPDX-License-Identifier: Apache-2.0

//! Generation fence.
//!
//! One fence guards one policy. The fence owns the serving state `T` of the policy, so every
//! apply, trip and re-render runs in the same critical section. Apply does I/O (SDS pushes and
//! file swaps), so a single atomic word cannot protect it.

use std::fs::File;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FenceState {
    pub generation: u64,
    pub tripped_at: Option<u64>,
    pub digest: [u8; 32],
}

#[derive(Debug)]
pub enum FenceError {
    ZeroGeneration,
    Stale {
        current: u64,
    },
    Tripped {
        generation: u64,
    },
    Conflict,
    ApplyFailed(String),
    /// The state could not be written. The agent must stop, or a restart could accept a stale directive.
    Persist(io::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Advanced {
    Applied,
    Idempotent,
}

pub struct Fence<T> {
    inner: Mutex<(FenceState, T)>,
    /// UID of the policy that the generations belong to. Lock order: before `inner`.
    owner: Mutex<String>,
    path: PathBuf,
}

/// The JSON form in `/var/lib/epitaxy/agent/fence/<namespace>_<policy>.json`.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Persisted {
    policy_uid: String,
    generation: u64,
    tripped_generation: u64,
    payload_digest: String,
}

impl<T> Fence<T> {
    /// Restores the state persisted at `path`, or starts at generation 0 when the file does not
    /// exist.
    pub fn open(path: PathBuf, value: T) -> io::Result<Self> {
        let (owner, state) = match std::fs::read(&path) {
            Ok(b) => decode(&b)
                .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", path.display())))?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => Default::default(),
            Err(e) => return Err(e),
        };
        Ok(Self {
            inner: Mutex::new((state, value)),
            owner: Mutex::new(owner),
            path,
        })
    }

    pub fn owner(&self) -> MutexGuard<'_, String> {
        self.owner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Starts a new fence when the directive comes from another policy object. A deleted policy that
    /// is created again counts from generation 1, and a trip of the old one is not its trip. Returns
    /// true when the fence is new.
    pub fn adopt(&self, policy_uid: &str) -> io::Result<bool> {
        let mut owner = self.owner();
        if *owner == policy_uid {
            return Ok(false);
        }
        let mut g = self.lock();
        persist(&self.path, policy_uid, &FenceState::default())?;
        policy_uid.clone_into(&mut owner);
        g.0 = FenceState::default();
        Ok(true)
    }

    fn lock(&self) -> MutexGuard<'_, (FenceState, T)> {
        // A panic under the lock leaves the state of the last completed step, which stays valid.
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn state(&self) -> FenceState {
        self.lock().0
    }

    /// Runs `f` in the critical section, for re-renders that must not interleave with a trip.
    pub fn with<R>(&self, f: impl FnOnce(&FenceState, &mut T) -> R) -> R {
        let mut g = self.lock();
        let (st, v) = &mut *g;
        f(st, v)
    }

    /// `apply` runs under the lock, so a trip cannot land between the check and the apply.
    pub fn advance(
        &self,
        generation: u64,
        digest: [u8; 32],
        ack_trip: Option<u64>,
        apply: impl FnOnce(&FenceState, &mut T) -> Result<(), String>,
    ) -> Result<Advanced, FenceError> {
        if generation == 0 {
            return Err(FenceError::ZeroGeneration);
        }
        let owner = self.owner();
        let mut g = self.lock();
        let (st, v) = &mut *g;
        if generation < st.generation {
            return Err(FenceError::Stale {
                current: st.generation,
            });
        }
        if generation == st.generation {
            return if st.digest == digest {
                Ok(Advanced::Idempotent)
            } else {
                Err(FenceError::Conflict)
            };
        }
        if let Some(t) = st.tripped_at
            && ack_trip.is_none_or(|a| a < t)
        {
            return Err(FenceError::Tripped { generation: t });
        }
        let next = FenceState {
            generation,
            tripped_at: None,
            digest,
        };
        apply(&next, v).map_err(FenceError::ApplyFailed)?;
        *st = next;
        persist(&self.path, &owner, st).map_err(FenceError::Persist)?;
        Ok(Advanced::Applied)
    }

    /// Trips the fence for the generation of the evidence. Returns true when this call tripped
    /// it. `fallback` runs under the lock and sees the tripped state.
    pub fn trip(
        &self,
        evidence_generation: u64,
        fallback: impl FnOnce(&FenceState, &mut T),
    ) -> Result<bool, FenceError> {
        let owner = self.owner();
        let mut g = self.lock();
        let (st, v) = &mut *g;
        if evidence_generation == 0 || st.generation != evidence_generation {
            return Err(FenceError::Stale {
                current: st.generation,
            });
        }
        if st.tripped_at.is_some() {
            return Ok(false);
        }
        st.tripped_at = Some(evidence_generation);
        fallback(st, v);
        persist(&self.path, &owner, st).map_err(FenceError::Persist)?;
        Ok(true)
    }
}

fn decode(b: &[u8]) -> io::Result<(String, FenceState)> {
    let p: Persisted = serde_json::from_slice(b)?;
    let mut digest = [0; 32];
    let hex = p.payload_digest.as_bytes();
    if hex.len() != 64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "payloadDigest is not 32 bytes of hex",
        ));
    }
    for (i, d) in digest.iter_mut().enumerate() {
        let s = std::str::from_utf8(&hex[2 * i..2 * i + 2])
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        *d =
            u8::from_str_radix(s, 16).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    }
    let tripped_at = (p.tripped_generation != 0).then_some(p.tripped_generation);
    if tripped_at.is_some_and(|t| t != p.generation) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "trippedGeneration differs from generation",
        ));
    }
    let state = FenceState {
        generation: p.generation,
        tripped_at,
        digest,
    };
    Ok((p.policy_uid, state))
}

/// Writes a temporary file, syncs it, renames it over `path` and syncs the directory, so a crash
/// leaves either the old or the new state.
fn persist(path: &Path, owner: &str, st: &FenceState) -> io::Result<()> {
    let body = serde_json::to_vec(&Persisted {
        policy_uid: owner.to_owned(),
        generation: st.generation,
        tripped_generation: st.tripped_at.unwrap_or(0),
        payload_digest: st.digest.iter().map(|b| format!("{b:02x}")).collect(),
    })?;
    write_atomic(path, &body)
}

/// Crash-safe replacement of a small file.
pub fn write_atomic(path: &Path, body: &[u8]) -> io::Result<()> {
    let dir = path
        .parent()
        .ok_or_else(|| io::Error::other("path has no parent"))?;
    let tmp = path.with_extension("tmp");
    let mut f = File::create(&tmp)?;
    f.write_all(body)?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)?;
    File::open(dir)?.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    fn fence(dir: &Path) -> Fence<Vec<u64>> {
        Fence::open(dir.join("ns_p.json"), Vec::new()).unwrap()
    }

    fn ok(_: &FenceState, applied: &mut Vec<u64>) -> Result<(), String> {
        applied.push(0);
        Ok(())
    }

    #[test]
    fn generation_zero_is_reserved() {
        let dir = tempfile::tempdir().unwrap();
        let f = fence(dir.path());
        assert!(matches!(
            f.advance(0, [0; 32], None, ok),
            Err(FenceError::ZeroGeneration)
        ));
        assert!(matches!(
            f.trip(0, |_, _| panic!("no fallback")),
            Err(FenceError::Stale { current: 0 })
        ));
        assert!(!dir.path().join("ns_p.json").exists());
    }

    #[test]
    fn equal_generation_is_idempotent_only_with_equal_digest() {
        let dir = tempfile::tempdir().unwrap();
        let f = fence(dir.path());
        assert_eq!(f.advance(42, [1; 32], None, ok).unwrap(), Advanced::Applied);
        assert_eq!(
            f.advance(42, [1; 32], None, |_, _| panic!("no apply"))
                .unwrap(),
            Advanced::Idempotent
        );
        assert!(matches!(
            f.advance(42, [2; 32], None, |_, _| panic!("no apply")),
            Err(FenceError::Conflict)
        ));
        assert!(matches!(
            f.advance(41, [1; 32], None, |_, _| panic!("no apply")),
            Err(FenceError::Stale { current: 42 })
        ));
        assert_eq!(f.with(|_, v| v.len()), 1);
    }

    #[test]
    fn trip_binds_to_its_evidence_and_needs_an_acknowledgement_that_covers_it() {
        let dir = tempfile::tempdir().unwrap();
        let f = fence(dir.path());
        f.advance(42, [1; 32], None, ok).unwrap();
        assert!(matches!(
            f.trip(41, |_, _| panic!("no fallback")),
            Err(FenceError::Stale { current: 42 })
        ));
        let mut seen = None;
        assert!(f.trip(42, |st, _| seen = Some(st.tripped_at)).unwrap());
        assert_eq!(seen, Some(Some(42)));
        assert!(!f.trip(42, |_, _| panic!("fallback runs once")).unwrap());

        // A stale directive after the trip, and newer directives without the acknowledgement.
        assert!(matches!(
            f.advance(41, [9; 32], Some(42), ok),
            Err(FenceError::Stale { current: 42 })
        ));
        for ack in [None, Some(41)] {
            assert!(matches!(
                f.advance(43, [3; 32], ack, ok),
                Err(FenceError::Tripped { generation: 42 })
            ));
        }
        assert_eq!(
            f.advance(43, [3; 32], Some(42), ok).unwrap(),
            Advanced::Applied
        );
        assert_eq!(
            f.state(),
            FenceState {
                generation: 43,
                tripped_at: None,
                digest: [3; 32]
            }
        );

        // One incident can trip nodes at different generations. The acknowledgement names the
        // rollback generation, so it covers them all, and it covers no later trip.
        assert!(f.trip(43, |_, _| {}).unwrap());
        f.advance(46, [4; 32], Some(45), ok).unwrap();
        assert!(f.trip(46, |_, _| {}).unwrap());
        assert!(matches!(
            f.advance(47, [5; 32], Some(45), ok),
            Err(FenceError::Tripped { generation: 46 })
        ));
    }

    #[test]
    fn another_policy_object_starts_a_new_fence() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("shop_web.json");
        let f = Fence::open(path.clone(), ()).unwrap();
        assert!(f.adopt("uid-1").unwrap());
        f.advance(7, [1; 32], None, |_, _| Ok(())).unwrap();
        assert!(f.trip(7, |_, _| {}).unwrap());

        // The same policy stays behind its trip, also after a restart.
        let f = Fence::open(path.clone(), ()).unwrap();
        assert!(!f.adopt("uid-1").unwrap());
        assert!(matches!(
            f.advance(8, [2; 32], None, |_, _| Ok(())),
            Err(FenceError::Tripped { generation: 7 })
        ));

        // A policy that was deleted and created again counts from 1 and never tripped.
        assert!(f.adopt("uid-2").unwrap());
        f.advance(1, [3; 32], None, |_, _| Ok(())).unwrap();
        let st = Fence::open(path, ()).unwrap();
        assert_eq!((st.owner().as_str(), st.state().generation), ("uid-2", 1));
        assert_eq!(st.state().tripped_at, None);
    }

    #[test]
    fn restart_restores_a_persisted_trip() {
        let dir = tempfile::tempdir().unwrap();
        {
            let f = fence(dir.path());
            f.advance(42, [1; 32], None, ok).unwrap();
            f.trip(42, |_, _| {}).unwrap();
        }
        let f = fence(dir.path());
        assert_eq!(
            f.state(),
            FenceState {
                generation: 42,
                tripped_at: Some(42),
                digest: [1; 32]
            }
        );
        assert!(matches!(
            f.advance(43, [3; 32], None, ok),
            Err(FenceError::Tripped { generation: 42 })
        ));
        assert_eq!(
            f.advance(42, [1; 32], None, ok).unwrap(),
            Advanced::Idempotent
        );
        assert_eq!(
            std::fs::read_dir(dir.path()).unwrap().count(),
            1,
            "no temporary file stays"
        );
    }

    #[test]
    fn a_trip_waits_for_an_apply_in_progress() {
        let dir = tempfile::tempdir().unwrap();
        let f = Arc::new(fence(dir.path()));
        f.advance(42, [1; 32], None, ok).unwrap();
        let applying = Arc::new(std::sync::Barrier::new(2));
        let done = Arc::new(AtomicBool::new(false));
        let t = {
            let (f, applying, done) = (f.clone(), applying.clone(), done.clone());
            std::thread::spawn(move || {
                f.advance(43, [3; 32], None, |_, _| {
                    applying.wait();
                    std::thread::sleep(std::time::Duration::from_millis(50));
                    done.store(true, Ordering::SeqCst);
                    Ok(())
                })
            })
        };
        applying.wait();
        // The evidence of generation 42 arrives while 43 applies. It must not trip 43.
        let r = f.trip(42, |_, _| panic!("evidence of 42 must not trip 43"));
        assert!(done.load(Ordering::SeqCst), "trip ran inside the apply");
        assert!(matches!(r, Err(FenceError::Stale { current: 43 })));
        assert_eq!(t.join().unwrap().unwrap(), Advanced::Applied);
        assert_eq!(f.state().tripped_at, None);
    }

    #[test]
    fn apply_failure_keeps_the_state() {
        let dir = tempfile::tempdir().unwrap();
        let f = fence(dir.path());
        f.advance(42, [1; 32], None, ok).unwrap();
        assert!(
            matches!(f.advance(43, [3; 32], None, |_, _| Err("disk".into())), Err(FenceError::ApplyFailed(e)) if e == "disk")
        );
        assert_eq!(f.state().generation, 42);
    }

    #[test]
    fn persist_failure_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        let f: Fence<()> = Fence::open(dir.path().join("gone").join("ns_p.json"), ()).unwrap();
        assert!(matches!(
            f.advance(1, [0; 32], None, |_, _| Ok(())),
            Err(FenceError::Persist(_))
        ));
    }

    #[test]
    fn corrupt_state_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("ns_p.json");
        for body in [
            &b"{"[..],
            br#"{"generation":4,"trippedGeneration":3,"payloadDigest":""}"#,
        ] {
            std::fs::write(&p, body).unwrap();
            assert!(Fence::open(p.clone(), ()).is_err());
        }
    }
}
