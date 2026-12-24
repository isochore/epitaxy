// SPDX-License-Identifier: Apache-2.0

//! PreFlight check `CredentialReload`: rotate the classical slot of an
//! `EpitaxyCsiEphemeral` volume and watch for the first open of the new `tls.crt`.

use std::time::{Duration, SystemTime};

use crate::agent::{Agent, Volume};

/// The check fails when no process opens the new `tls.crt` within this time.
pub const WINDOW: Duration = Duration::from_secs(300);

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Report {
    pub rotated_at: Option<SystemTime>,
    pub opened_at: Option<SystemTime>,
}

pub async fn run(agent: &Agent, v: &Volume, generation: u64) -> Report {
    match watch(agent, v, WINDOW).await {
        Ok(r) => {
            tracing::info!(volume = %v.spec.volume_id, generation, reloaded = r.opened_at.is_some(), "CredentialReload");
            r
        }
        Err(e) => {
            tracing::warn!(volume = %v.spec.volume_id, generation, error = %e, "CredentialReload");
            Report::default()
        }
    }
}

/// A filesystem mark sees opens through every mount of the volume, also the bind mounts in the
/// containers. The mark exists before the rotation, so the first open cannot be missed.
#[cfg(target_os = "linux")]
pub async fn watch(agent: &Agent, v: &Volume, window: Duration) -> Result<Report, String> {
    use nix::sys::fanotify::{EventFFlags, Fanotify, InitFlags, MarkFlags, MaskFlags};
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::MetadataExt;
    use tokio::io::unix::AsyncFd;

    let fan = Fanotify::init(
        InitFlags::FAN_CLASS_NOTIF | InitFlags::FAN_CLOEXEC | InitFlags::FAN_NONBLOCK,
        // The kernel opens the file of each event during the read. A pod can hold a lease on it, and
        // without O_NONBLOCK the read would wait for the lease.
        EventFFlags::O_RDONLY
            | EventFFlags::O_CLOEXEC
            | EventFFlags::O_LARGEFILE
            | EventFFlags::O_NONBLOCK,
    )
    .map_err(|e| format!("fanotify_init: {e}"))?;
    fan.mark(
        MarkFlags::FAN_MARK_ADD | MarkFlags::FAN_MARK_FILESYSTEM,
        MaskFlags::FAN_OPEN,
        nix::fcntl::AT_FDCWD,
        Some(&v.spec.target),
    )
    .map_err(|e| format!("fanotify_mark {}: {e}", v.spec.target.display()))?;
    agent
        .rotate(v, proto::agility::v1::CredentialSlot::Classical)
        .await?;
    let rotated_at = SystemTime::now();
    let wanted: Vec<(u64, u64)> = ["tls.crt", "classical/tls.crt"]
        .iter()
        .filter_map(|p| crate::files::identity(&v.spec.target, p).ok())
        .collect();
    let own = std::process::id() as i32;
    // SAFETY: `Fanotify` owns its descriptor, and nothing closes or replaces it while `AsyncFd`
    // owns the value.
    #[allow(unsafe_code)]
    let fd = unsafe { AsyncFd::register_with_interest(fan, tokio::io::Interest::READABLE) }
        .map_err(|e| e.to_string())?;
    let deadline = tokio::time::Instant::now() + window;
    loop {
        let Ok(guard) = tokio::time::timeout_at(deadline, fd.readable()).await else {
            return Ok(Report {
                rotated_at: Some(rotated_at),
                opened_at: None,
            });
        };
        let mut guard = guard.map_err(|e| e.to_string())?;
        match guard.get_inner().read_events() {
            Ok(events) => {
                for e in events.iter().filter(|e| e.pid() != own) {
                    let Some(efd) = e.fd() else { continue };
                    let Ok(m) = std::fs::metadata(format!("/proc/self/fd/{}", efd.as_raw_fd()))
                    else {
                        continue;
                    };
                    if wanted.contains(&(m.dev(), m.ino())) {
                        return Ok(Report {
                            rotated_at: Some(rotated_at),
                            opened_at: Some(SystemTime::now()),
                        });
                    }
                }
            }
            Err(nix::errno::Errno::EAGAIN) => guard.clear_ready(),
            Err(e) => return Err(format!("read fanotify events: {e}")),
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub async fn watch(_: &Agent, _: &Volume, _: Duration) -> Result<Report, String> {
    Err("fanotify needs Linux".into())
}
