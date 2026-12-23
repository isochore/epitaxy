// SPDX-License-Identifier: Apache-2.0

//! cgroup id to pod and container. The kernel reports the cgroup of each socket by id,
//! which is the inode number of its cgroup v2 directory. The cache walks the tree under
//! the host root and follows it with inotify on Linux. Paths of both kubelet cgroup
//! drivers parse, with or without the QoS level and below a kubelet cgroup root such as
//! `kubelet.slice` in kind:
//!
//! - systemd: `kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod<uid>.slice/cri-containerd-<id>.scope`
//! - cgroupfs: `kubepods/burstable/pod<uid>/<id>`

use std::collections::{HashMap, HashSet};
use std::fs;
use std::os::unix::fs::{DirEntryExt, MetadataExt};
use std::path::{Component, Path, PathBuf};
#[cfg(target_os = "linux")]
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// Depth bound of a walk below the root.
pub const MAX_DEPTH: usize = 10;
/// A cache miss walks the tree at most this often.
pub const MIN_WALK_INTERVAL: Duration = Duration::from_secs(1);
/// Host cgroups that the cache knows. The ids of further ones stay unknown.
pub const MAX_HOST_IDS: usize = 65_536;
/// A removed cgroup keeps its owner this long, for sockets that outlive it.
pub const GONE_GRACE: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CgroupOwner {
    pub pod_uid: String,
    /// Empty for the pod-level cgroup.
    pub container_id: String,
}

pub fn lock(cache: &Mutex<CgroupCache>) -> MutexGuard<'_, CgroupCache> {
    cache.lock().unwrap_or_else(|e| e.into_inner())
}

/// The answer for a cgroup id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Owner {
    Pod(CgroupOwner),
    /// A cgroup outside the kubepods tree.
    Host,
    /// The cgroup is gone, or it is new and the next walk is not due yet. A wrong owner is
    /// worse than none, so the caller drops and counts the observation.
    Unknown,
}

/// What a directory of the kubepods tree is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Node {
    /// `kubepods` or a QoS directory below it: new pods appear here.
    Pods,
    Pod(CgroupOwner),
    Other,
}

fn pod_uid(name: &str) -> Option<String> {
    let raw = if let Some(slice) = name.strip_suffix(".slice") {
        &slice[slice.rfind("-pod")? + 4..]
    } else {
        name.strip_prefix("pod")?
    };
    let uid = raw.replace('_', "-");
    let ok =
        (32..=36).contains(&uid.len()) && uid.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-');
    ok.then_some(uid)
}

fn container_id(name: &str) -> String {
    let n = name.strip_suffix(".scope").unwrap_or(name);
    for p in ["cri-containerd-", "crio-", "docker-", "cri-dockerd-"] {
        if let Some(id) = n.strip_prefix(p) {
            return id.to_owned();
        }
    }
    n.to_owned()
}

/// Classifies a path relative to the cgroup root.
pub fn classify(rel: &Path) -> Node {
    let parts: Vec<&str> = rel
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => s.to_str(),
            _ => None,
        })
        .collect();
    let Some(k) = parts.iter().position(|p| p.contains("kubepods")) else {
        return Node::Other;
    };
    for (i, p) in parts.iter().enumerate().skip(k) {
        if let Some(uid) = pod_uid(p) {
            return Node::Pod(CgroupOwner {
                pod_uid: uid,
                container_id: parts
                    .get(i + 1)
                    .map(|c| container_id(c))
                    .unwrap_or_default(),
            });
        }
        if !p.contains("kubepods") && !matches!(*p, "burstable" | "besteffort") {
            return Node::Other;
        }
    }
    Node::Pods
}

struct Entry {
    owner: CgroupOwner,
    path: PathBuf,
    gone: Option<Instant>,
}

pub struct CgroupCache {
    root: PathBuf,
    by_id: HashMap<u64, Entry>,
    host: HashSet<u64>,
    last_walk: Option<Instant>,
    /// Pod and QoS directories of the last walks that the watcher does not follow yet.
    to_watch: Vec<PathBuf>,
    /// Changes when the set of pod cgroups changes.
    pub generation: u64,
}

impl CgroupCache {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            by_id: HashMap::new(),
            host: HashSet::new(),
            last_walk: None,
            to_watch: Vec::new(),
            generation: 0,
        }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The owner of cgroup `id`. A miss walks the tree, at most once per
    /// [`MIN_WALK_INTERVAL`]. The kernel never reuses an id, so host ids stay valid.
    pub fn lookup(&mut self, id: u64, now: Instant) -> Owner {
        if !self.known(id)
            && self
                .last_walk
                .is_none_or(|t| now.duration_since(t) >= MIN_WALK_INTERVAL)
        {
            self.walk(now);
        }
        match self.by_id.get(&id) {
            Some(e) => Owner::Pod(e.owner.clone()),
            None if self.host.contains(&id) => Owner::Host,
            None => Owner::Unknown,
        }
    }

    fn known(&self, id: u64) -> bool {
        self.by_id.contains_key(&id) || self.host.contains(&id)
    }

    /// The live pod cgroups.
    pub fn pod_cgroups(&self) -> impl Iterator<Item = (u64, &CgroupOwner)> {
        self.by_id
            .iter()
            .filter(|(_, e)| e.gone.is_none())
            .map(|(id, e)| (*id, &e.owner))
    }

    /// The live cgroups of containers with their directories, except the container of cgroup
    /// `own`. A container can have cgroups below its own.
    pub fn containers(&self, own: u64) -> Vec<(CgroupOwner, PathBuf)> {
        let own = self.by_id.get(&own).map(|e| &e.owner);
        self.by_id
            .values()
            .filter(|e| e.gone.is_none() && !e.owner.container_id.is_empty())
            .filter(|e| own != Some(&e.owner))
            .map(|e| (e.owner.clone(), e.path.clone()))
            .collect()
    }

    /// Walks the tree. Entries whose directory is gone start their grace period.
    pub fn walk(&mut self, now: Instant) {
        self.last_walk = Some(now);
        self.host.clear();
        self.host
            .extend(fs::metadata(&self.root).ok().map(|m| m.ino()));
        let mut seen = HashSet::new();
        let mut stack = vec![(self.root.clone(), 0usize)];
        while let Some((dir, depth)) = stack.pop() {
            let Ok(rd) = fs::read_dir(&dir) else { continue };
            for e in rd.flatten() {
                if !e.file_type().is_ok_and(|t| t.is_dir()) {
                    continue;
                }
                let path = e.path();
                match self.add(&path) {
                    Some((id, Node::Pod(o))) => {
                        seen.insert(id);
                        if o.container_id.is_empty() {
                            self.to_watch.push(path.clone());
                        }
                    }
                    _ => {
                        if matches!(self.classify(&path), Node::Pods) {
                            self.to_watch.push(path.clone());
                        }
                        if self.host.len() < MAX_HOST_IDS {
                            self.host.insert(e.ino());
                        }
                    }
                }
                if depth + 1 < MAX_DEPTH {
                    stack.push((path, depth + 1));
                }
            }
        }
        for (id, e) in &mut self.by_id {
            if e.gone.is_none() && !seen.contains(id) {
                e.gone = Some(now);
                self.generation += 1;
            }
        }
    }

    fn classify(&self, path: &Path) -> Node {
        path.strip_prefix(&self.root).map_or(Node::Other, classify)
    }

    /// Adds the pod cgroup at `path`. Returns its id and kind, or `None` when the path
    /// is not a pod cgroup.
    pub fn add(&mut self, path: &Path) -> Option<(u64, Node)> {
        let node = self.classify(path);
        let Node::Pod(owner) = &node else { return None };
        let id = fs::metadata(path).ok()?.ino();
        let e = Entry {
            owner: owner.clone(),
            path: path.to_owned(),
            gone: None,
        };
        let prev = self.by_id.insert(id, e);
        if prev.is_none_or(|p| p.gone.is_some() || p.owner != *owner) {
            self.generation += 1;
        }
        self.host.remove(&id);
        Some((id, node))
    }

    /// Marks the cgroups at and below `path` as removed.
    pub fn remove(&mut self, path: &Path, now: Instant) {
        for e in self.by_id.values_mut() {
            if e.gone.is_none() && e.path.starts_with(path) {
                e.gone = Some(now);
                self.generation += 1;
            }
        }
    }

    /// Forgets removed cgroups after [`GONE_GRACE`].
    pub fn expire(&mut self, now: Instant) {
        self.by_id
            .retain(|_, e| e.gone.is_none_or(|t| now.duration_since(t) < GONE_GRACE));
    }
}

/// Follows the kubepods tree with inotify. A container can start, connect and exit within one
/// round of the sensor loop, so this runs in its own thread and reads the id of a new cgroup at
/// once, while the directory still exists.
#[cfg(target_os = "linux")]
pub struct Watcher {
    fd: nix::sys::inotify::Inotify,
    dirs: HashMap<nix::sys::inotify::WatchDescriptor, PathBuf>,
}

#[cfg(target_os = "linux")]
impl Watcher {
    /// Inotify watches of one probe. The kubelet creates one directory per pod and one
    /// per QoS level, so this covers the pod limit of a node many times.
    pub const MAX_WATCHES: usize = 8_192;

    fn new() -> nix::Result<Self> {
        use nix::sys::inotify::{InitFlags, Inotify};
        Ok(Self {
            fd: Inotify::init(InitFlags::IN_NONBLOCK | InitFlags::IN_CLOEXEC)?,
            dirs: HashMap::new(),
        })
    }

    /// Returns true for a new watch.
    fn watch(&mut self, dir: &Path) -> bool {
        use nix::sys::inotify::AddWatchFlags as F;
        if self.dirs.len() >= Self::MAX_WATCHES || self.dirs.values().any(|d| d == dir) {
            return false;
        }
        let flags = F::IN_CREATE | F::IN_DELETE | F::IN_ONLYDIR | F::IN_DELETE_SELF;
        match self.fd.add_watch(dir, flags) {
            Ok(wd) => {
                self.dirs.insert(wd, dir.to_owned());
                true
            }
            Err(e) => {
                tracing::debug!(dir = %dir.display(), error = %e, "inotify watch");
                false
            }
        }
    }

    /// Starts the thread. It ends when `stop` turns true.
    pub fn follow(cache: Arc<Mutex<CgroupCache>>, stop: Arc<AtomicBool>) -> nix::Result<()> {
        use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
        use std::os::fd::AsFd;
        let mut w = Self::new()?;
        w.poll(&mut lock(&cache), Instant::now());
        std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                let mut fds = [PollFd::new(w.fd.as_fd(), PollFlags::POLLIN)];
                // The timeout picks up directories that a walk of the sensor found.
                let _ = poll(&mut fds, PollTimeout::from(200u16));
                w.poll(&mut lock(&cache), Instant::now());
            }
        });
        Ok(())
    }

    /// Watches the directories that walks found, then applies the pending events.
    fn poll(&mut self, cache: &mut CgroupCache, now: Instant) {
        self.apply(cache, now);
        let found = std::mem::take(&mut cache.to_watch);
        if found.iter().filter(|dir| self.watch(dir)).count() > 0 {
            // What appeared between the walk and the watch.
            cache.walk(now);
        }
    }

    fn apply(&mut self, cache: &mut CgroupCache, now: Instant) {
        use nix::sys::inotify::AddWatchFlags as F;
        loop {
            let events = match self.fd.read_events() {
                Ok(ev) => ev,
                Err(nix::errno::Errno::EAGAIN) => return,
                Err(e) => {
                    tracing::warn!(error = %e, "read inotify events");
                    return;
                }
            };
            for ev in events {
                if ev.mask.contains(F::IN_Q_OVERFLOW) {
                    cache.walk(now);
                    continue;
                }
                if ev.mask.intersects(F::IN_DELETE_SELF | F::IN_IGNORED) {
                    self.dirs.remove(&ev.wd);
                    continue;
                }
                let (Some(dir), Some(name)) = (self.dirs.get(&ev.wd), ev.name.as_ref()) else {
                    continue;
                };
                let path = dir.join(name);
                if ev.mask.contains(F::IN_DELETE) {
                    cache.remove(&path, now);
                    continue;
                }
                match cache.add(&path) {
                    Some((_, Node::Pod(o))) if o.container_id.is_empty() => {
                        self.watch(&path);
                        // Containers created before the watch existed.
                        if let Ok(rd) = fs::read_dir(&path) {
                            for e in rd.flatten() {
                                cache.add(&e.path());
                            }
                        }
                    }
                    Some(_) => {}
                    None if matches!(cache.classify(&path), Node::Pods) => {
                        self.watch(&path);
                        cache.walk(now);
                    }
                    None => {}
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const UID: &str = "8d5f6c1e-2b3a-4c5d-9e8f-0a1b2c3d4e5f";

    fn owner(c: &str) -> Node {
        Node::Pod(CgroupOwner {
            pod_uid: UID.into(),
            container_id: c.into(),
        })
    }

    #[test]
    fn both_drivers_with_and_without_qos() {
        let u = UID.replace('-', "_");
        for (path, want) in [
            (
                format!(
                    "kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod{u}.slice/cri-containerd-abc123.scope"
                ),
                owner("abc123"),
            ),
            (
                format!("kubepods.slice/kubepods-pod{u}.slice/crio-def.scope"),
                owner("def"),
            ),
            (
                format!(
                    "kubelet.slice/kubelet-kubepods.slice/kubelet-kubepods-besteffort.slice/kubelet-kubepods-besteffort-pod{u}.slice/cri-containerd-9f.scope"
                ),
                owner("9f"),
            ),
            (
                format!("kubepods/burstable/pod{UID}/0123abcd"),
                owner("0123abcd"),
            ),
            (format!("kubepods/pod{UID}/0123abcd"), owner("0123abcd")),
            (format!("kubepods/pod{UID}"), owner("")),
            (
                format!("kubepods/pod{UID}/0123abcd/nested"),
                owner("0123abcd"),
            ),
            ("kubepods.slice/kubepods-burstable.slice".into(), Node::Pods),
            ("kubepods".into(), Node::Pods),
            ("kubepods/besteffort".into(), Node::Pods),
            ("system.slice/containerd.service".into(), Node::Other),
            (format!("system.slice/pod{UID}"), Node::Other),
            ("kubepods/burstable/podnot-a-uid/x".into(), Node::Other),
        ] {
            assert_eq!(classify(Path::new(&path)), want, "{path}");
        }
        // Static pods have a 32-digit hash as UID.
        let hash = "0123456789abcdef0123456789abcdef";
        assert!(
            matches!(classify(Path::new(&format!("kubepods/pod{hash}/c"))), Node::Pod(o) if o.pod_uid == hash)
        );
    }

    #[test]
    fn cache_walks_on_a_miss_and_keeps_removed_owners() {
        let dir = tempfile::tempdir().unwrap();
        let pod = dir.path().join(format!("kubepods/besteffort/pod{UID}"));
        let ctr = pod.join("c1");
        fs::create_dir_all(&ctr).unwrap();
        fs::create_dir_all(dir.path().join("system.slice")).unwrap();
        let id = |p: &Path| fs::metadata(p).unwrap().ino();
        let t0 = Instant::now();
        let mut c = CgroupCache::new(dir.path());
        assert!(matches!(c.lookup(id(&ctr), t0), Owner::Pod(o) if o.container_id == "c1"));
        assert_eq!(
            c.lookup(id(&dir.path().join("system.slice")), t0),
            Owner::Host
        );
        assert_eq!(c.lookup(id(dir.path()), t0), Owner::Host, "the root cgroup");
        assert!(
            c.to_watch.contains(&pod)
                && c.to_watch.contains(&dir.path().join("kubepods/besteffort"))
        );

        // A new cgroup before the next walk is unknown, never the host; then the walk finds it.
        let ctr2 = pod.join("c2");
        fs::create_dir(&ctr2).unwrap();
        assert_eq!(c.lookup(id(&ctr2), t0), Owner::Unknown);
        assert!(matches!(
            c.lookup(id(&ctr2), t0 + MIN_WALK_INTERVAL),
            Owner::Pod(_)
        ));
        assert_eq!(
            c.lookup(u64::MAX, t0 + 2 * MIN_WALK_INTERVAL),
            Owner::Unknown
        );

        let ctr_id = id(&ctr);
        c.remove(&pod, t0);
        assert_eq!(c.pod_cgroups().count(), 0);
        assert!(
            matches!(c.lookup(ctr_id, t0), Owner::Pod(_)),
            "owner stays for late sockets"
        );
        c.expire(t0 + GONE_GRACE);
        assert!(c.by_id.is_empty());
    }
}
