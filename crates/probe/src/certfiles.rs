// SPDX-License-Identifier: Apache-2.0

//! Certificate files in the volumes of running containers, for deep discovery.
//!
//! The volumes can also hold private keys and tokens. The scan opens only files with the name of
//! a certificate, wipes the bytes after the parse and keeps the certificate facts. The content
//! and the layout of a container are hostile input:
//!
//! - `openat2` resolves each path below the container root, and each file below its volume.
//! - A file is opened with `O_PATH` first and read only when that descriptor is a regular file,
//!   so a FIFO, a device or a swapped link has no effect.
//! - The number of entries, files and bytes is bounded, and a file system that a container can
//!   serve itself (FUSE) or that can hang (NFS) is left out.

use crate::flow::{MAX_CHAIN, certificate, oids_fit};
use crate::inventory::Chain;

/// Volumes of one container.
pub const MAX_MOUNTS: usize = 32;
/// Directory entries of one container.
pub const MAX_ENTRIES: usize = 256;
/// Files that one scan of a container reads.
pub const MAX_FILES: usize = 64;
/// Directory levels below a mount.
pub const MAX_DEPTH: usize = 4;
/// A chain with four ML-DSA-87 certificates in PEM has about 45 KiB. Trust bundles are larger.
pub const MAX_FILE_BYTES: u64 = 128 << 10;
/// Chains of one container.
pub const MAX_CHAINS: usize = 16;

/// The name without its extension, in lowercase, when it is the name of a certificate.
fn cert_stem(name: &str) -> Option<String> {
    let name = name.to_ascii_lowercase();
    let (stem, ext) = name.rsplit_once('.').unwrap_or((&name, ""));
    let is_cert = matches!(ext, "crt" | "cer" | "cert" | "pem" | "der")
        || ext.is_empty() && (stem.contains("cert") || stem.contains("chain"));
    (is_cert && !name.contains("key") && !name.contains("token")).then(|| stem.to_owned())
}

/// The name of a trust anchor file, which says nothing about the certificate of the pod.
fn is_trust(stem: &str) -> bool {
    let part = |p: &str| {
        matches!(
            p,
            "ca" | "cas" | "cacert" | "cacerts" | "root" | "roots" | "trust"
        )
    };
    stem.split(['-', '_', '.']).any(part) || stem.contains("bundle") && !stem.contains("credential")
}

/// Whether a private key with the usual name for this certificate is next to it.
fn has_key(stem: &str, siblings: &[String]) -> bool {
    let base = ["-cert", "_cert", "-crt", ".cert", ".crt"]
        .iter()
        .find_map(|s| stem.strip_suffix(s))
        .unwrap_or(stem);
    let generic = ["cert", "crt", "certificate", "fullchain", "tls", "server"].contains(&base);
    siblings.iter().any(|s| {
        let s = s.to_ascii_lowercase();
        s.strip_prefix(base)
            .is_some_and(|r| [".key", "-key.pem", "_key.pem", ".key.pem", ".pem.key"].contains(&r))
            || generic && ["key.pem", "privkey.pem", "private.key", "key"].contains(&s.as_str())
    })
}

/// The chain in the content of a certificate file when it is the pod's own: its first
/// certificate is a leaf. A file that starts with a CA certificate is a trust anchor, unless its
/// private key is there too: `openssl req -x509` makes a server certificate with CA:TRUE.
fn own_chain(content: &[u8], paired: bool) -> Option<Chain> {
    let certs = if content.first() == Some(&0x30) {
        vec![wire::x509::CertSummary::from_der(content)]
    } else {
        wire::x509::from_pem(content)
    };
    let chain: Vec<_> = certs
        .into_iter()
        .map_while(|c| c.ok().filter(oids_fit))
        .take(MAX_CHAIN)
        .collect();
    let has_key = || {
        const MARK: &[u8] = b"PRIVATE KEY-----";
        paired || content.windows(MARK.len()).any(|w| w == MARK)
    };
    (!chain.first()?.is_ca || has_key()).then(|| chain.iter().map(certificate).collect())
}

/// What the scans met since the last [`Scanner::take_stats`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    pub read: u64,
    pub too_large: u64,
    /// The file belongs to another user and is not readable for others.
    pub denied: u64,
    /// A bound of the scan was reached.
    pub limit: u64,
    /// The volume is on a file system that the scan leaves out.
    pub filesystem: u64,
    /// A link that leaves its volume, or not a regular file.
    pub refused: u64,
}

#[cfg(target_os = "linux")]
pub use linux::*;

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use nix::errno::Errno;
    use nix::fcntl::{OFlag, OpenHow, ResolveFlag, openat2};
    use nix::sys::statfs::{self, FsType, fstatfs};
    use std::collections::{HashMap, HashSet};
    use std::fs::{self, File, Metadata};
    use std::io::{self, Read};
    use std::os::fd::{AsFd, AsRawFd};
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    use std::path::{Path, PathBuf};
    use zeroize::Zeroizing;

    /// Identifies the content of a file. The kernel sets the change time, so a process cannot
    /// hide a change.
    pub type FileId = (u64, u64, i64, i64, i64, i64);

    pub fn file_id(m: &Metadata) -> FileId {
        let (mtime, ctime) = ((m.mtime(), m.mtime_nsec()), (m.ctime(), m.ctime_nsec()));
        (m.ino(), m.size(), mtime.0, mtime.1, ctime.0, ctime.1)
    }

    fn is_local(f: &File) -> bool {
        const LOCAL: [FsType; 7] = [
            statfs::TMPFS_MAGIC,
            statfs::EXT4_SUPER_MAGIC,
            statfs::XFS_SUPER_MAGIC,
            statfs::BTRFS_SUPER_MAGIC,
            statfs::OVERLAYFS_SUPER_MAGIC,
            FsType(0xE0F5_E1E2), // EROFS
            FsType(0xF2F5_2010), // F2FS
        ];
        fstatfs(f).is_ok_and(|s| LOCAL.contains(&s.filesystem_type()))
    }

    /// Opens `path` as a handle without access to the content.
    fn handle(dir: impl AsFd, path: &Path, resolve: ResolveFlag) -> nix::Result<File> {
        let how = OpenHow::new()
            .flags(OFlag::O_PATH | OFlag::O_CLOEXEC)
            .resolve(resolve | ResolveFlag::RESOLVE_NO_MAGICLINKS);
        openat2(dir, path, how).map(File::from)
    }

    /// Opens the file behind a handle. The link in `/proc/self/fd` leads to the same inode,
    /// whatever its path is now.
    fn reopen(handle: &File) -> io::Result<File> {
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
            .open(format!("/proc/self/fd/{}", handle.as_raw_fd()))
    }

    /// The root directory of a process, from its mount namespace.
    pub struct Root(File);

    impl Root {
        /// `None` when a file system that the scan leaves out is the root.
        pub fn of(pid: i32) -> io::Result<Option<Self>> {
            let root = fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_PATH | libc::O_DIRECTORY)
                .open(format!("/proc/{pid}/root"))?;
            Ok(is_local(&root).then_some(Self(root)))
        }

        /// Opens a regular file of the container for reading, with every link inside the root.
        pub fn open(&self, path: &Path) -> io::Result<File> {
            let h = handle(&self.0, path, ResolveFlag::RESOLVE_IN_ROOT)?;
            if !h.metadata()?.is_file() || !is_local(&h) {
                return Err(io::Error::from(Errno::EINVAL));
            }
            reopen(&h)
        }
    }

    struct Cached {
        id: FileId,
        paired: bool,
        chain: Option<Chain>,
    }

    #[derive(Default)]
    pub struct Scanner {
        /// By container id and path. An unchanged file is not read again.
        cache: HashMap<String, HashMap<PathBuf, Cached>>,
        stats: Stats,
    }

    /// The state of one scan of a container.
    struct Walk<'a> {
        old: HashMap<PathBuf, Cached>,
        new: HashMap<PathBuf, Cached>,
        stats: &'a mut Stats,
        entries: usize,
    }

    impl Scanner {
        /// The certificate chains in the volumes at `mounts` of the container of process `pid`.
        pub fn scan(&mut self, container: &str, root: &Root, mounts: &[String]) -> Vec<Chain> {
            let mut w = Walk {
                old: self.cache.remove(container).unwrap_or_default(),
                new: HashMap::new(),
                stats: &mut self.stats,
                entries: 0,
            };
            for m in mounts.iter().take(MAX_MOUNTS) {
                w.mount(root, Path::new(m));
            }
            let mut seen = HashSet::new();
            let chains = w
                .new
                .values()
                .filter_map(|c| c.chain.clone())
                .filter(|c| seen.insert(c[0].sha256_fingerprint.clone()))
                .take(MAX_CHAINS)
                .collect();
            self.cache.insert(container.to_owned(), w.new);
            chains
        }

        pub fn retain_containers(&mut self, live: &HashSet<String>) {
            self.cache.retain(|c, _| live.contains(c));
        }

        pub fn take_stats(&mut self) -> Stats {
            std::mem::take(&mut self.stats)
        }
    }

    impl Walk<'_> {
        /// Opens a path and counts a failure. A path that does not exist is normal.
        fn handle(&mut self, dir: &File, path: &Path, resolve: ResolveFlag) -> Option<File> {
            match handle(dir, path, resolve) {
                Ok(f) => return Some(f),
                Err(Errno::ENOENT | Errno::ENOTDIR) => {}
                Err(Errno::EACCES | Errno::EPERM) => self.stats.denied += 1,
                Err(_) => self.stats.refused += 1,
            }
            None
        }

        fn mount(&mut self, root: &Root, path: &Path) {
            let Some(volume) = self.handle(&root.0, path, ResolveFlag::RESOLVE_IN_ROOT) else {
                return;
            };
            if !is_local(&volume) {
                self.stats.filesystem += 1;
                return;
            }
            let Ok(meta) = volume.metadata() else { return };
            if !meta.is_dir() {
                // A subPath mount of one file.
                let name = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or_default();
                self.file(&volume, &meta, path.to_owned(), name, &[]);
                return;
            }
            let mut dirs = vec![(PathBuf::new(), 0)];
            let mut visited = HashSet::from([(meta.dev(), meta.ino())]);
            while let Some((dir, depth)) = dirs.pop() {
                for (rel, h, meta, names) in self.list(&volume, &dir) {
                    let name = rel.file_name().and_then(|n| n.to_str()).unwrap_or_default();
                    if !meta.is_dir() {
                        self.file(&h, &meta, path.join(&rel), name, &names);
                    } else if depth + 1 < MAX_DEPTH && visited.insert((meta.dev(), meta.ino())) {
                        dirs.push((rel, depth + 1));
                    }
                }
            }
        }

        /// The directories and the certificate files in a directory of a volume, each with the
        /// names next to it.
        #[allow(clippy::type_complexity)]
        fn list(
            &mut self,
            volume: &File,
            dir: &Path,
        ) -> Vec<(PathBuf, File, Metadata, std::rc::Rc<Vec<String>>)> {
            const BELOW: ResolveFlag =
                ResolveFlag::RESOLVE_BENEATH.union(ResolveFlag::RESOLVE_NO_XDEV);
            let here = if dir.as_os_str().is_empty() {
                Path::new(".")
            } else {
                dir
            };
            let Some(h) = self.handle(volume, here, BELOW) else {
                return Vec::new();
            };
            let entries = match fs::read_dir(format!("/proc/self/fd/{}", h.as_raw_fd())) {
                Ok(e) => e,
                Err(_) => {
                    self.stats.denied += 1;
                    return Vec::new();
                }
            };
            let mut names = Vec::new();
            for e in entries {
                if self.entries == MAX_ENTRIES {
                    self.stats.limit += 1;
                    break;
                }
                self.entries += 1;
                // The kubelet keeps the content of a volume in directories with this prefix and
                // links to it, so the content is found once, through the links.
                let name = e.ok().and_then(|e| e.file_name().into_string().ok());
                names.extend(name.filter(|n| !n.starts_with("..")));
            }
            let names = std::rc::Rc::new(names);
            let mut out = Vec::new();
            for n in names.iter() {
                let rel = dir.join(n);
                // Without the name of a certificate, only a directory is of interest.
                let Some(h) = self.handle(volume, &rel, BELOW) else {
                    continue;
                };
                match h.metadata() {
                    Ok(m) if m.is_dir() || cert_stem(n).is_some() => {
                        out.push((rel, h, m, names.clone()));
                    }
                    _ => {}
                }
            }
            out
        }

        fn file(&mut self, h: &File, meta: &Metadata, path: PathBuf, name: &str, names: &[String]) {
            let Some(stem) = cert_stem(name).filter(|s| !is_trust(s)) else {
                return;
            };
            if !meta.is_file() {
                self.stats.refused += 1;
                return;
            }
            let paired = has_key(&stem, names);
            let id = file_id(meta);
            if let Some(c) = self.old.remove(&path)
                && (c.id, c.paired) == (id, paired)
            {
                self.new.insert(path, c);
                return;
            }
            if self.new.len() >= MAX_FILES {
                self.stats.limit += 1;
                return;
            }
            let chain = match read(h, meta.size()) {
                Ok(Some(content)) => {
                    self.stats.read += 1;
                    own_chain(&content, paired)
                }
                Ok(None) => {
                    self.stats.too_large += 1;
                    None
                }
                Err(_) => {
                    self.stats.denied += 1;
                    None
                }
            };
            self.new.insert(path, Cached { id, paired, chain });
        }
    }

    /// The content of a file, or `None` when it is larger than [`MAX_FILE_BYTES`]. The buffer
    /// never grows, because a reallocation would leave a copy, and it is wiped after use.
    fn read(h: &File, size: u64) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
        if size > MAX_FILE_BYTES {
            return Ok(None);
        }
        let mut f = reopen(h)?;
        let mut buf = Zeroizing::new(vec![0; MAX_FILE_BYTES as usize + 1]);
        let mut n = 0;
        while n < buf.len() {
            match f.read(&mut buf[n..]) {
                Ok(0) => break,
                Ok(k) => n += k,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        if n == buf.len() {
            return Ok(None);
        }
        // Truncation keeps the capacity, and the wipe covers the capacity.
        buf.truncate(n);
        Ok(Some(buf))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_certificate_names_are_opened() {
        for n in [
            "tls.crt",
            "svid.pem",
            "a.CER",
            "cert",
            "fullchain",
            "x.der",
            "site.pem",
        ] {
            assert!(cert_stem(n).is_some(), "{n}");
        }
        for n in [
            "tls.key",
            "key.pem",
            "server-key.pem",
            "privkey.pem",
            "token",
            "token.pem",
            "password",
            "namespace",
            ".dockerconfigjson",
            "keystore.p12",
            "ssh-privatekey",
            "",
        ] {
            assert!(cert_stem(n).is_none(), "{n}");
        }
    }

    #[test]
    fn trust_anchors_and_keys_by_name() {
        for s in [
            "ca",
            "ca-bundle",
            "root-ca",
            "trust-bundle",
            "root",
            "ca-certificates",
        ] {
            assert!(is_trust(s), "{s}");
        }
        for s in [
            "tls",
            "cert",
            "fullchain",
            "credentialbundle",
            "scan",
            "car",
        ] {
            assert!(!is_trust(s), "{s}");
        }
        let names = |n: &[&str]| -> Vec<String> { n.iter().map(|s| (*s).into()).collect() };
        assert!(has_key("tls", &names(&["ca.crt", "tls.crt", "tls.key"])));
        assert!(has_key(
            "fullchain",
            &names(&["fullchain.pem", "privkey.pem"])
        ));
        assert!(has_key(
            "web-cert",
            &names(&["web-cert.pem", "web-key.pem"])
        ));
        assert!(!has_key("web", &names(&["web.crt", "api.key"])));
        assert!(!has_key("inter", &names(&["inter.pem", "key.pem"])));
    }

    #[test]
    fn a_chain_starts_with_a_leaf_or_has_its_key() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../wire/testdata/certs/");
        let pem = std::fs::read(format!("{dir}ecdsa-chain.pem")).unwrap();
        let chain = own_chain(&pem, false).unwrap();
        assert!(chain.len() > 1 && !chain[0].is_ca);
        // The issuers alone are a trust bundle.
        let end = b"-----END CERTIFICATE-----\n";
        let at = pem.windows(end.len()).position(|w| w == end).unwrap() + end.len();
        let ca = &pem[at..];
        assert!(own_chain(ca, false).is_none());
        assert!(own_chain(ca, true).is_some());
        let combined = [ca, b"-----BEGIN PRIVATE KEY-----\n"].concat();
        assert!(own_chain(&combined, false).is_some());
        assert!(own_chain(b"-----BEGIN PRIVATE KEY-----\nAAAA\n", true).is_none());
        assert!(own_chain(b"\x30\x82", true).is_none());
        assert!(own_chain(b"", true).is_none());
    }
}
