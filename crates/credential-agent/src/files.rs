// SPDX-License-Identifier: Apache-2.0

//! The kubelet atomic writer pattern for `ValenceCsiEphemeral` volumes.
//!
//! The writer fills a new directory `..<timestamp>`, points the symlink `..data_tmp` to it and
//! renames that symlink over `..data`. Top-level names are symlinks into `..data`. A reader that
//! resolves `..data` once sees one complete payload, never a mix of two.
//!
//! A pod can change its volume, and the agent writes as root in the mount namespace of the node.
//! The writer therefore works on directory descriptors and follows no link in the volume, and it
//! never reads the volume. A pod that damages its volume keeps the damage until the next payload.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{CStr, CString};
use std::future::Future;
use std::io::{self, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nix::dir::Dir;
use nix::errno::Errno;
use nix::fcntl::{AT_FDCWD, OFlag, openat, renameat};
use nix::sys::stat::{Mode, fchmod, mkdirat};
use nix::unistd::{Gid, Uid, UnlinkatFlags, fchown, symlinkat, unlinkat};
use tokio::sync::{oneshot, watch};
use zeroize::Zeroizing;

const DATA: &str = "..data";
const DATA_TMP: &str = "..data_tmp";
/// A payload is a directory with files and directories of files.
const PAYLOAD_DEPTH: u8 = 2;
/// Entries of one directory that a cleanup looks at. [`crate::mount::INODES`] bounds a volume, and
/// this bounds a listing that a pod extends during the read.
const MAX_ENTRIES: usize = 1024;
/// Pause before the next attempt after a failed change in a volume.
pub const RETRY: Duration = Duration::from_secs(10);

#[derive(PartialEq)]
pub struct File {
    /// `<name>` or `<directory>/<name>`, for example `tls.crt` or `classical/tls.key`.
    pub path: String,
    pub data: Zeroizing<Vec<u8>>,
    pub mode: u32,
}

impl File {
    fn split(&self) -> io::Result<(Option<&str>, &str)> {
        let (dir, name) = match self.path.split_once('/') {
            Some((d, n)) => (Some(d), n),
            None => (None, self.path.as_str()),
        };
        let valid = |s: &str| !s.is_empty() && !s.starts_with('.') && !s.contains(['/', '\0']);
        if valid(name) && dir.is_none_or(valid) {
            Ok((dir, name))
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid payload path {:?}", self.path),
            ))
        }
    }
}

/// Runs `f` on a thread of its own. A process with a delegation on a directory (`F_SETDELEG`, Linux
/// 6.19) delays each change in it for `fs.lease-break-time`, also through a read-only mount. A pod
/// must not stop a runtime worker with it, or fill the blocking pool that all volumes share.
pub async fn on_thread<T: Send + 'static>(
    f: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> io::Result<T> {
    let (tx, rx) = oneshot::channel();
    std::thread::Builder::new()
        .name("volume".into())
        .spawn(move || tx.send(f()))?;
    rx.await
        .map_err(|_| io::Error::other("the volume thread panicked"))?
}

/// The files of one volume. Every write runs outside the callers, and the last payload wins.
pub struct Writer {
    wanted: watch::Sender<(u64, Arc<Vec<File>>)>,
    written: watch::Receiver<(u64, Result<(), String>)>,
}

impl Writer {
    /// `gid` is the `fsGroup` of the pod. Without it, files keep group 0. The future does the
    /// writes, and it opens `dir` only while it is polled: after its end, `dir` can be unmounted.
    pub fn new(
        dir: PathBuf,
        gid: Option<u32>,
    ) -> (Self, impl Future<Output = ()> + Send + 'static) {
        let (wanted, mut rx) = watch::channel((0, Arc::<Vec<File>>::default()));
        let (tx, written) = watch::channel((0, Ok(())));
        let run = async move {
            let mut failed = false;
            loop {
                tokio::select! {
                    changed = rx.changed() => if changed.is_err() {
                        return;
                    },
                    () = tokio::time::sleep(RETRY), if failed => {}
                }
                let (version, files) = rx.borrow_and_update().clone();
                let result = match open_dir(AT_FDCWD, dir.as_path()) {
                    Ok(root) => on_thread(move || write(&root, &files, gid)).await,
                    Err(e) => Err(e),
                }
                .map_err(|e| format!("write files to {}: {e}", dir.display()));
                if let Err(error) = &result {
                    tracing::error!(%error, retry_in = ?RETRY, "write a payload");
                }
                failed = result.is_err();
                tx.send_modify(|w| *w = (version, result));
            }
        };
        (Self { wanted, written }, run)
    }

    /// Replaces the payload. Returns false when it is the last one.
    pub fn publish(&self, files: Vec<File>) -> bool {
        self.wanted.send_if_modified(|(version, current)| {
            if **current == files {
                return false;
            }
            *version += 1;
            *current = Arc::new(files);
            true
        })
    }

    /// Waits for the first attempt to write the payload that is the last one now.
    pub async fn settled(&self) -> Result<(), String> {
        let version = self.wanted.borrow().0;
        let mut rx = self.written.clone();
        match rx.wait_for(|(v, _)| *v >= version).await {
            Ok(w) => w.1.clone(),
            Err(_) => Err("the volume stops".into()),
        }
    }
}

/// Opens a directory. In a volume, `name` is one component, so no link can lead elsewhere. The open
/// of a FIFO fails and does not wait.
fn open_dir<P: ?Sized + nix::NixPath>(at: impl AsFd, name: &P) -> io::Result<OwnedFd> {
    let flags = OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
    Ok(openat(at, name, flags, Mode::empty())?)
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

/// Replaces the payload in `root`.
fn write(root: &OwnedFd, files: &[File], gid: Option<u32>) -> io::Result<()> {
    let mut top = BTreeSet::new();
    for f in files {
        let (dir, name) = f.split()?;
        top.insert(dir.unwrap_or(name));
    }
    let ts = new_name();
    mkdirat(root, ts.as_str(), Mode::S_IRWXU)?;
    let result = open_dir(root, ts.as_str())
        .and_then(|staged| stage(&staged, files, gid))
        .and_then(|()| swap(root, &ts));
    if result.is_err() {
        let _ = remove(root, &CString::new(ts)?, PAYLOAD_DEPTH);
        return result;
    }
    // First, because the links can need the space of the old payload.
    clean(root, &ts, &top);
    for name in &top {
        match symlinkat(Path::new(DATA).join(name).as_path(), root, *name) {
            Ok(()) | Err(Errno::EEXIST) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

fn stage(staged: &OwnedFd, files: &[File], gid: Option<u32>) -> io::Result<()> {
    let set = |fd: &OwnedFd, mode: u32| -> io::Result<()> {
        if let Some(gid) = gid {
            fchown(fd, Some(Uid::from_raw(0)), Some(Gid::from_raw(gid)))?;
        }
        Ok(fchmod(fd, Mode::from_bits_truncate(mode as _))?)
    };
    let mut dirs: BTreeMap<&str, OwnedFd> = BTreeMap::new();
    for f in files {
        let (dir, name) = f.split()?;
        if let Some(d) = dir
            && !dirs.contains_key(d)
        {
            mkdirat(staged, d, Mode::S_IRWXU)?;
            dirs.insert(d, open_dir(staged, d)?);
        }
        let parent = dir.and_then(|d| dirs.get(d)).unwrap_or(staged);
        let flags =
            OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
        let fd = openat(parent, name, flags, Mode::S_IRUSR | Mode::S_IWUSR)?;
        let mut out = std::fs::File::from(fd);
        out.write_all(&f.data)?;
        set(&out.into(), f.mode)?;
    }
    let mode = if gid.is_some() { 0o750 } else { 0o755 };
    for d in dirs.values().chain([staged]) {
        set(d, mode)?;
    }
    Ok(())
}

fn swap(root: &OwnedFd, ts: &str) -> io::Result<()> {
    remove(root, &CString::new(DATA_TMP)?, PAYLOAD_DEPTH)?;
    symlinkat(ts, root, DATA_TMP)?;
    Ok(renameat(root, DATA_TMP, root, DATA)?)
}

/// Removes the old payloads, and the links of names that the payload does not have. The payload is
/// in place, so what a pod protects from the removal stays and uses up the volume of that pod.
fn clean(root: &OwnedFd, ts: &str, top: &BTreeSet<&str>) {
    for name in entries(root).unwrap_or_default() {
        let n = name.to_string_lossy();
        if n.starts_with("..") {
            if n != DATA && n != ts {
                let _ = remove(root, &name, PAYLOAD_DEPTH);
            }
        } else if !top.contains(&*n) && nix::fcntl::readlinkat(root, name.as_c_str()).is_ok() {
            let _ = remove(root, &name, 0);
        }
    }
}

fn entries(dir: impl AsFd) -> io::Result<Vec<CString>> {
    let mut d = Dir::from_fd(open_dir(dir, ".")?)?;
    Ok(d.iter()
        .filter_map(|e| e.ok().map(|e| e.file_name().to_owned()))
        .filter(|n| ![c".", c".."].contains(&n.as_c_str()))
        .take(MAX_ENTRIES)
        .collect())
}

/// Removes `name`, a directory with at most `depth` levels included. A pod can move directories
/// into the one that the agent reads, so without a limit the recursion could be endless.
fn remove(dir: impl AsFd, name: &CStr, depth: u8) -> io::Result<()> {
    let dir = dir.as_fd();
    match unlinkat(dir, name, UnlinkatFlags::NoRemoveDir) {
        Ok(()) | Err(Errno::ENOENT) => return Ok(()),
        // macOS has EPERM for a directory.
        Err(Errno::EISDIR | Errno::EPERM) if depth > 0 => {}
        Err(e) => return Err(e.into()),
    }
    let d = open_dir(dir, name)?;
    for n in entries(&d)? {
        remove(&d, &n, depth - 1)?;
    }
    Ok(unlinkat(dir, name, UnlinkatFlags::RemoveDir)?)
}

/// Device and inode of a file of the payload in `dir`.
#[cfg(target_os = "linux")]
pub fn identity(dir: &Path, path: &str) -> io::Result<(u64, u64)> {
    use nix::fcntl::{AtFlags, readlinkat};
    let mut at = open_dir(AT_FDCWD, dir)?;
    let data = readlinkat(&at, DATA)?;
    if data == "." || data == ".." || data.as_encoded_bytes().contains(&b'/') {
        return Err(io::Error::other("..data is not a link of the agent"));
    }
    at = open_dir(&at, data.as_os_str())?;
    let mut name = path;
    if let Some((d, n)) = path.split_once('/') {
        at = open_dir(&at, d)?;
        name = n;
    }
    let st = nix::sys::stat::fstatat(&at, name, AtFlags::AT_SYMLINK_NOFOLLOW)?;
    Ok((st.st_dev, st.st_ino))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

    fn put(dir: &Path, files: &[File]) -> io::Result<()> {
        write(&open_dir(AT_FDCWD, dir)?, files, None)
    }

    fn current(dir: &Path) -> PathBuf {
        dir.join(std::fs::read_link(dir.join(DATA)).unwrap())
    }

    fn read(p: PathBuf) -> String {
        std::fs::read_to_string(p).unwrap()
    }

    fn mkfifo(p: &Path) {
        nix::unistd::mkfifo(p, Mode::from_bits_truncate(0o444)).unwrap();
    }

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
        put(dir.path(), &payload(1, true)).unwrap();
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
        let mode = |p: &str| dir.path().join(p).metadata().unwrap().mode() & 0o7777;
        assert_eq!(
            (mode("tls.crt"), mode("tls.key"), mode("classical")),
            (0o444, 0o440, 0o755)
        );

        // A payload without pqc/ removes the link.
        put(dir.path(), &payload(2, false)).unwrap();
        assert!(dir.path().join("pqc").symlink_metadata().is_err());
        let names: BTreeSet<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        let ts = current(dir.path())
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
            "a/b/c",
            "a/",
            "",
        ] {
            let f = File {
                path: p.into(),
                data: Zeroizing::new(vec![1]),
                mode: 0o444,
            };
            assert!(put(dir.path(), &[f]).is_err(), "{p}");
        }
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[tokio::test]
    async fn the_writer_swaps_only_for_another_payload_and_waits_for_no_fifo() {
        let dir = tempfile::tempdir().unwrap();
        let (w, run) = Writer::new(dir.path().to_owned(), None);
        tokio::spawn(run);
        let settled = || async {
            tokio::time::timeout(Duration::from_secs(10), w.settled())
                .await
                .expect("the writer is blocked")
        };
        settled().await.unwrap();
        assert!(w.publish(payload(1, true)));
        settled().await.unwrap();
        let first = current(dir.path());

        // The pod puts FIFOs in place of everything that the agent could open.
        for p in ["..data/tls.crt", "..data/classical/tls.key", "tls.crt"] {
            std::fs::remove_file(dir.path().join(p)).unwrap();
            mkfifo(&dir.path().join(p));
        }
        mkfifo(&dir.path().join(DATA_TMP));
        assert!(!w.publish(payload(1, true)));
        settled().await.unwrap();
        assert_eq!(current(dir.path()), first);

        assert!(w.publish(payload(2, true)));
        settled().await.unwrap();
        assert_eq!(read(current(dir.path()).join("tls.crt")), "cert-2");
        assert!(!first.exists());

        // A payload that cannot be written gives an error, and the next one works again.
        std::fs::remove_file(dir.path().join(DATA)).unwrap();
        std::fs::create_dir(dir.path().join(DATA)).unwrap();
        w.publish(payload(3, true));
        settled().await.unwrap_err();
        std::fs::remove_dir(dir.path().join(DATA)).unwrap();
        w.publish(payload(4, true));
        settled().await.unwrap();
        assert_eq!(read(current(dir.path()).join("tls.crt")), "cert-4");
    }

    /// A directory outside the volume, which the writer must not change.
    fn victim(root: &Path) -> PathBuf {
        let v = root.join("victim");
        std::fs::create_dir(&v).unwrap();
        std::fs::set_permissions(&v, std::fs::Permissions::from_mode(0o700)).unwrap();
        v
    }

    fn assert_untouched(victim: &Path) {
        assert_eq!(std::fs::read_dir(victim).unwrap().count(), 0);
        assert_eq!(victim.metadata().unwrap().mode() & 0o7777, 0o700);
    }

    #[test]
    fn a_link_in_place_of_a_payload_directory_is_not_followed() {
        let root = tempfile::tempdir().unwrap();
        let victim = victim(root.path());
        let staged = root.path().join("staged");
        std::fs::create_dir(&staged).unwrap();
        symlink(&victim, staged.join("classical")).unwrap();
        let fd = open_dir(AT_FDCWD, staged.as_path()).unwrap();
        stage(&fd, &payload(1, false), None).unwrap_err();
        open_dir(&fd, "classical").unwrap_err();
        assert_untouched(&victim);
    }

    /// A pod replaces the new directory with a link as soon as it sees it.
    #[test]
    fn a_concurrent_swap_of_the_new_directory_leads_nowhere() {
        use std::sync::atomic::AtomicBool;
        let root = tempfile::tempdir().unwrap();
        let victim = victim(root.path());
        let vol = root.path().join("vol");
        std::fs::create_dir(&vol).unwrap();
        let stop = AtomicBool::new(false);
        let swaps = std::thread::scope(|s| {
            let pod = s.spawn(|| {
                let mut swaps = 0;
                while !stop.load(Ordering::Relaxed) {
                    for e in std::fs::read_dir(&vol).unwrap().flatten() {
                        let is_new = e.file_name().to_string_lossy().starts_with("..1")
                            && e.file_type().is_ok_and(|t| t.is_dir());
                        if is_new && std::fs::rename(e.path(), vol.join("moved")).is_ok() {
                            let _ = symlink(&victim, e.path());
                            swaps += 1;
                            let _ = std::fs::remove_dir_all(vol.join("moved"));
                        }
                    }
                }
                swaps
            });
            for i in 0..300 {
                let _ = put(&vol, &payload(i, true));
            }
            stop.store(true, Ordering::Relaxed);
            pod.join().unwrap()
        });
        assert!(swaps > 0, "the pod never won");
        assert_untouched(&victim);
    }

    /// A pod can nest directories without a limit. The writer leaves them and does not fail.
    #[test]
    fn a_deep_tree_does_not_stop_the_writer() {
        let dir = tempfile::tempdir().unwrap();
        put(dir.path(), &payload(1, true)).unwrap();
        let old = current(dir.path());
        std::fs::create_dir_all(dir.path().join("..deep/1/2/3/4")).unwrap();
        put(dir.path(), &payload(2, true)).unwrap();
        assert_eq!(read(dir.path().join("tls.crt")), "cert-2");
        assert!(!old.exists() && dir.path().join("..deep/1/2/3/4").exists());
    }

    // macOS can fail a lookup through a symlink that a rename replaces with EINVAL. The agent and
    // its volumes run on Linux.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_concurrent_reader_never_sees_a_mixed_payload() {
        use std::sync::Arc;
        use std::sync::atomic::AtomicBool;
        let dir = tempfile::tempdir().unwrap();
        put(dir.path(), &payload(0, false)).unwrap();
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
            put(dir.path(), &payload(i, i % 2 == 0)).unwrap();
        }
        stop.store(true, Ordering::Relaxed);
        assert!(reader.join().unwrap() > 0);
    }
}
