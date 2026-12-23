// SPDX-License-Identifier: Apache-2.0

//! The kubelet atomic writer pattern for `ValenceCsiEphemeral` volumes.
//!
//! The writer fills a new directory `..<timestamp>`, points the symlink `..data_tmp` to it and
//! renames that symlink over `..data`. Top-level names are symlinks into `..data`. A reader that
//! resolves `..data` once sees one complete payload, never a mix of two.

use std::collections::BTreeSet;
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use zeroize::Zeroizing;

const DATA: &str = "..data";
const DATA_TMP: &str = "..data_tmp";

pub struct File {
    /// Relative path, for example `tls.crt` or `classical/tls.key`.
    pub path: String,
    pub data: Zeroizing<Vec<u8>>,
    pub mode: u32,
}

/// Owner group of the payload, the `fsGroup` of the pod. Without it, files keep group 0.
#[derive(Clone, Copy, Debug, Default)]
pub struct Ownership {
    pub gid: Option<u32>,
}

/// Replaces the payload in `dir`. Returns false when the payload is unchanged.
pub fn write(dir: &Path, files: &[File], owner: Ownership) -> io::Result<bool> {
    for f in files {
        let p = Path::new(&f.path);
        if f.path.starts_with("..") || !p.components().all(|c| matches!(c, Component::Normal(_))) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid payload path {:?}", f.path),
            ));
        }
    }
    if unchanged(dir, files) {
        return Ok(false);
    }
    let ts = new_name();
    let staged = dir.join(&ts);
    std::fs::create_dir(&staged)?;
    let result = stage(&staged, files, owner).and_then(|()| swap(dir, &ts, files));
    if result.is_err() {
        let _ = std::fs::remove_dir_all(&staged);
    }
    result.map(|()| true)
}

/// The directory that `..data` points to, if the volume has a payload.
pub fn current(dir: &Path) -> Option<PathBuf> {
    std::fs::read_link(dir.join(DATA)).ok().map(|t| dir.join(t))
}

fn new_name() -> String {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let t = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    format!(
        "..{}.{:09}.{}",
        t.as_secs(),
        t.subsec_nanos(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    )
}

fn unchanged(dir: &Path, files: &[File]) -> bool {
    let Some(cur) = current(dir) else {
        return false;
    };
    let mut existing = BTreeSet::new();
    if walk(&cur, Path::new(""), &mut existing).is_err() {
        return false;
    }
    existing == files.iter().map(|f| PathBuf::from(&f.path)).collect()
        && files.iter().all(|f| {
            let p = cur.join(&f.path);
            std::fs::metadata(&p).is_ok_and(|m| m.permissions().mode() & 0o7777 == f.mode)
                && std::fs::read(&p)
                    .map(Zeroizing::new)
                    .is_ok_and(|b| *b == *f.data)
        })
}

fn walk(root: &Path, rel: &Path, out: &mut BTreeSet<PathBuf>) -> io::Result<()> {
    for e in std::fs::read_dir(root.join(rel))? {
        let e = e?;
        let p = rel.join(e.file_name());
        if e.file_type()?.is_dir() {
            walk(root, &p, out)?;
        } else {
            out.insert(p);
        }
    }
    Ok(())
}

fn stage(staged: &Path, files: &[File], owner: Ownership) -> io::Result<()> {
    let dir_mode = if owner.gid.is_some() { 0o750 } else { 0o755 };
    for f in files {
        let p = staged.join(&f.path);
        let parent = p.parent().unwrap_or(staged);
        if !parent.exists() {
            std::fs::create_dir_all(parent)?;
        }
        let mut out = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&p)?;
        out.write_all(&f.data)?;
        if let Some(gid) = owner.gid {
            std::os::unix::fs::fchown(&out, Some(0), Some(gid))?;
        }
        out.set_permissions(std::fs::Permissions::from_mode(f.mode))?;
    }
    let mut dirs = BTreeSet::new();
    for f in files {
        let mut p = Path::new(&f.path).parent();
        while let Some(d) = p.filter(|d| !d.as_os_str().is_empty()) {
            dirs.insert(staged.join(d));
            p = d.parent();
        }
    }
    dirs.insert(staged.to_owned());
    for d in dirs {
        if let Some(gid) = owner.gid {
            std::os::unix::fs::chown(&d, Some(0), Some(gid))?;
        }
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(dir_mode))?;
    }
    Ok(())
}

fn swap(dir: &Path, ts: &str, files: &[File]) -> io::Result<()> {
    let tmp = dir.join(DATA_TMP);
    match std::fs::remove_file(&tmp) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    std::os::unix::fs::symlink(ts, &tmp)?;
    std::fs::rename(&tmp, dir.join(DATA))?;

    let top: BTreeSet<String> = files
        .iter()
        .filter_map(|f| Path::new(&f.path).components().next())
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    for name in &top {
        let link = dir.join(name);
        if link.symlink_metadata().is_err() {
            std::os::unix::fs::symlink(Path::new(DATA).join(name), &link)?;
        }
    }
    for e in std::fs::read_dir(dir)? {
        let e = e?;
        let name = e.file_name().to_string_lossy().into_owned();
        let stale_link =
            !name.starts_with("..") && e.file_type()?.is_symlink() && !top.contains(&name);
        let stale_dir =
            name.starts_with("..") && name != DATA && name != ts && e.file_type()?.is_dir();
        if stale_link {
            std::fs::remove_file(e.path())?;
        } else if stale_dir {
            std::fs::remove_dir_all(e.path())?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn payload(i: u32, pqc: bool) -> Vec<File> {
        let f = |path: &str, data: String, mode| File {
            path: path.into(),
            data: Zeroizing::new(data.into_bytes()),
            mode,
        };
        let mut v = vec![
            f("tls.crt", format!("cert-{i}"), 0o444),
            f("tls.key", format!("key-{i}"), 0o440),
            f("ca.crt", format!("ca-{i}"), 0o444),
            f("classical/tls.crt", format!("cert-{i}"), 0o444),
            f("classical/tls.key", format!("key-{i}"), 0o440),
        ];
        if pqc {
            v.push(f("pqc/tls.crt", format!("pqc-{i}"), 0o444));
        }
        v
    }

    #[test]
    fn layout_and_modes() {
        let dir = tempfile::tempdir().unwrap();
        assert!(write(dir.path(), &payload(1, true), Ownership::default()).unwrap());
        assert_eq!(
            std::fs::read_to_string(dir.path().join("tls.crt")).unwrap(),
            "cert-1"
        );
        assert_eq!(
            std::fs::read_to_string(dir.path().join("pqc/tls.crt")).unwrap(),
            "pqc-1"
        );
        assert_eq!(
            std::fs::read_link(dir.path().join("tls.key")).unwrap(),
            Path::new("..data/tls.key")
        );
        assert_eq!(
            std::fs::read_link(dir.path().join("classical")).unwrap(),
            Path::new("..data/classical")
        );
        let mode = |p: &str| {
            std::fs::metadata(dir.path().join(p))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777
        };
        assert_eq!(
            (mode("tls.crt"), mode("tls.key"), mode("classical")),
            (0o444, 0o440, 0o755)
        );

        // The same payload does not swap. A payload without pqc/ removes the link.
        let before = current(dir.path());
        assert!(!write(dir.path(), &payload(1, true), Ownership::default()).unwrap());
        assert_eq!(current(dir.path()), before);
        assert!(write(dir.path(), &payload(2, false), Ownership::default()).unwrap());
        assert!(dir.path().join("pqc").symlink_metadata().is_err());
        let names: BTreeSet<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        let ts = current(dir.path())
            .unwrap()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert_eq!(
            names,
            [
                "..data",
                "ca.crt",
                "classical",
                "tls.crt",
                "tls.key",
                ts.as_str()
            ]
            .map(String::from)
            .into()
        );
    }

    #[test]
    fn hostile_paths_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        for p in [
            "../x",
            "/etc/x",
            "a/../../x",
            "..data",
            "..2024/tls.crt",
            "",
        ] {
            let f = File {
                path: p.into(),
                data: Zeroizing::new(vec![1]),
                mode: 0o444,
            };
            assert!(
                write(dir.path(), &[f], Ownership::default()).is_err(),
                "{p}"
            );
        }
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    // macOS can fail a lookup through a symlink that a rename replaces with EINVAL. The agent and
    // its volumes run on Linux.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_concurrent_reader_never_sees_a_mixed_payload() {
        use std::sync::Arc;
        use std::sync::atomic::AtomicBool;
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), &payload(0, false), Ownership::default()).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let reader = {
            let (dir, stop) = (dir.path().to_owned(), stop.clone());
            std::thread::spawn(move || {
                let (mut reads, mut last) = (0u64, 0u32);
                while !stop.load(Ordering::Relaxed) {
                    // A runtime that resolves ..data once and reads both files from that directory.
                    let Ok(target) = std::fs::read_link(dir.join(DATA)) else {
                        continue;
                    };
                    let read = |n: &str| std::fs::read_to_string(dir.join(&target).join(n));
                    let (Ok(crt), Ok(key)) = (read("tls.crt"), read("tls.key")) else {
                        continue;
                    };
                    let i: u32 = crt
                        .strip_prefix("cert-")
                        .expect("complete file")
                        .parse()
                        .unwrap();
                    assert_eq!(key, format!("key-{i}"), "mixed payload");
                    assert!(i >= last, "payload went back from {last} to {i}");
                    // A runtime that opens the top-level name sees a complete file. As with the
                    // kubelet, the open fails if the old directory goes away during the lookup.
                    let Ok(top) = std::fs::read_to_string(dir.join("tls.crt")) else {
                        continue;
                    };
                    assert!(top.strip_prefix("cert-").unwrap().parse::<u32>().unwrap() >= i);
                    last = i;
                    reads += 1;
                }
                reads
            })
        };
        for i in 1..=300 {
            write(dir.path(), &payload(i, i % 2 == 0), Ownership::default()).unwrap();
        }
        stop.store(true, Ordering::Relaxed);
        assert!(reader.join().unwrap() > 0);
    }
}
