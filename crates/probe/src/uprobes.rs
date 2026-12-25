// SPDX-License-Identifier: Apache-2.0

//! Attaches the programs of `bpf/uprobe.bpf.c` to the TLS libraries of pod processes.
//!
//! | Library | How it is found | What is read |
//! | :--- | :--- | :--- |
//! | OpenSSL, shared | exported functions of libcrypto | own chain, server chain |
//! | OpenSSL, static | exported functions or symbol table of the executable | server chain |
//! | Go `crypto/tls` | function table, also of a stripped binary | own chain, server chain |
//! | rustls | symbol table | server chain |
//! | BoringSSL | text markers | nothing: its functions have no public names |
//!
//! A uprobe belongs to a file, not to a process: all processes that run the same image layer
//! share it, also those that start later. The map `procs` limits the programs to the processes
//! of pods. The probe is only at function entries (and at the return of one C function), so it
//! never splits an instruction, and the kernel removes it when this process ends.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Read};
use std::mem::MaybeUninit;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

use libbpf_rs::skel::{OpenSkel, SkelBuilder};
use libbpf_rs::{
    Link, MapCore, MapFlags, ProgramAttachType, ProgramMut, RingBuffer, RingBufferBuilder,
    UprobeMultiOpts,
};

use crate::certfiles::{FileId, Root, file_id};
use crate::elf::Elf;
use crate::inventory::Kind;
use crate::skel_uprobe::types::{ep_cert, ep_cert_counter, ep_cert_kind, ep_proc};
use crate::skel_uprobe::{EpitaxyUprobeSkel, EpitaxyUprobeSkelBuilder};
use crate::{Context, Error, Result};

/// Entries of the kernel map `procs`.
pub const MAX_PROCS: usize = 8_192;
/// A process with more mappings than fit here is not searched further.
const MAX_MAPS_BYTES: u64 = 4 << 20;
/// A process can load a library after its start. The mappings are read again after this time,
/// and then after twice the time, up to [`MAPS_MAX`].
const MAPS_MIN: Duration = Duration::from_secs(5);
const MAPS_MAX: Duration = Duration::from_secs(300);
/// Binaries that one round reads for the first time. The others wait for the next round, so a
/// pod that starts many large binaries does not stop the loop.
const MAX_NEW_BINARIES: usize = 8;
/// Paths of libcrypto of one process. With its executable they are fewer than
/// [`MAX_NEW_BINARIES`], so one process does not use a whole round.
const MAX_CRYPTO_PATHS: usize = 4;
/// Verifiers of one rustls executable.
const MAX_FUNCTIONS: usize = 16;
const GO_OWN: &str = "crypto/tls.selectSignatureScheme";
const GO_PEER: &str = "crypto/tls.(*Conn).verifyServerCertificate";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Library {
    OpenSsl,
    BoringSsl,
    Rustls,
    Go,
}

impl Library {
    pub fn name(self) -> &'static str {
        match self {
            Self::OpenSsl => "openssl",
            Self::BoringSsl => "boringssl",
            Self::Rustls => "rustls",
            Self::Go => "go",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Attached,
    /// The library is in the file, and its functions have no name or an unknown layout.
    NotInstrumentable,
    /// The kernel has no link that attaches with the capabilities of deep discovery.
    KernelTooOld,
    /// The kernel refused the uprobe.
    Failed,
}

impl State {
    pub fn name(self) -> &'static str {
        match self {
            Self::Attached => "attached",
            Self::NotInstrumentable => "not_instrumentable",
            Self::KernelTooOld => "kernel_too_old",
            Self::Failed => "failed",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Hook {
    OpensslD2i,
    OpensslPurpose,
    OpensslI2d,
    OpensslI2dReturn,
    GoOwn,
    GoPeer,
    RustlsPeer,
}

/// A library in a file and where to attach.
type Finding = (Library, State, Vec<(Hook, u64)>);
type Classify = fn(&File) -> io::Result<Vec<Finding>>;

/// What an executable links statically.
fn classify_executable(file: &File) -> io::Result<Vec<Finding>> {
    let elf = Elf::open(file)?;
    match elf.go() {
        Ok(Some(table)) => {
            return Ok(match elf.go_functions(&table, &[GO_OWN, GO_PEER]) {
                Ok(f) => {
                    let hooks: Vec<_> = [Hook::GoOwn, Hook::GoPeer]
                        .into_iter()
                        .zip(f)
                        .filter_map(|(h, o)| Some((h, o?)))
                        .collect();
                    // A Go program without crypto/tls has none of the functions.
                    if hooks.is_empty() {
                        vec![]
                    } else {
                        vec![(Library::Go, State::Attached, hooks)]
                    }
                }
                Err(_) => vec![(Library::Go, State::NotInstrumentable, vec![])],
            });
        }
        Ok(None) => {}
        Err(_) => return Ok(vec![(Library::Go, State::NotInstrumentable, vec![])]),
    }
    let rustls_verifier = |n: &[u8]| {
        let has = |p: &[u8]| n.windows(p.len()).any(|w| w == p);
        // The length prefix of the mangled name excludes longer names.
        has(b"18verify_server_cert") && has(b"ServerCertVerifier")
    };
    let mut names = elf.functions(".dynsym", |n| openssl_hook(n).is_some())?;
    let symbols = elf.functions(".symtab", |n| {
        openssl_hook(n).is_some() || rustls_verifier(n)
    })?;
    if names.is_empty() {
        names.extend(
            symbols
                .iter()
                .filter(|(n, _)| openssl_hook(n.as_bytes()).is_some())
                .cloned(),
        );
    }
    // These paths of the libssl part are in the error records and panic messages.
    let [openssl, boringssl, rustls] = elf.rodata_contains([
        b"ssl/statem/statem_lib.c",
        b"/ssl/tls13_both.cc",
        b"/src/tls13/key_schedule.rs",
    ])?;
    let mut out = Vec::new();
    if boringssl {
        out.push((Library::BoringSsl, State::NotInstrumentable, vec![]));
    }
    // The callers of a static library are not known, so only the server chain is certain.
    let peer: Vec<_> = names
        .iter()
        .filter_map(|(n, o)| Some((openssl_hook(n.as_bytes())?, *o)))
        .filter(|(h, _)| matches!(h, Hook::OpensslD2i | Hook::OpensslPurpose))
        .collect();
    if openssl && !boringssl {
        out.push(match peer.len() {
            2 => (Library::OpenSsl, State::Attached, peer),
            _ => (Library::OpenSsl, State::NotInstrumentable, vec![]),
        });
    }
    let verifiers: Vec<_> = symbols
        .iter()
        .filter(|(n, _)| rustls_verifier(n.as_bytes()))
        .take(MAX_FUNCTIONS)
        .map(|(_, o)| (Hook::RustlsPeer, *o))
        .collect();
    if !verifiers.is_empty() {
        out.push((Library::Rustls, State::Attached, verifiers));
    } else if rustls {
        out.push((Library::Rustls, State::NotInstrumentable, vec![]));
    }
    Ok(out)
}

fn openssl_hook(name: &[u8]) -> Option<Hook> {
    match name {
        b"d2i_X509" => Some(Hook::OpensslD2i),
        b"X509_STORE_CTX_set_default" => Some(Hook::OpensslPurpose),
        b"i2d_X509" => Some(Hook::OpensslI2d),
        _ => None,
    }
}

/// The exported functions of a shared libcrypto.
fn classify_libcrypto(file: &File) -> io::Result<Vec<Finding>> {
    const BORINGSSL: &[u8] = b"CRYPTO_BUFFER_new";
    let names =
        Elf::open(file)?.functions(".dynsym", |n| openssl_hook(n).is_some() || n == BORINGSSL)?;
    if names.iter().any(|(n, _)| n.as_bytes() == BORINGSSL) {
        return Ok(vec![(Library::BoringSsl, State::NotInstrumentable, vec![])]);
    }
    let mut hooks: Vec<_> = names
        .iter()
        .filter_map(|(n, o)| Some((openssl_hook(n.as_bytes())?, *o)))
        .collect();
    if hooks.len() != 3 {
        return Ok(vec![(Library::OpenSsl, State::NotInstrumentable, vec![])]);
    }
    let at_return = hooks
        .iter()
        .find(|(h, _)| *h == Hook::OpensslI2d)
        .map(|(_, o)| (Hook::OpensslI2dReturn, *o));
    hooks.extend(at_return);
    Ok(vec![(Library::OpenSsl, State::Attached, hooks)])
}

/// One record of the kernel programs.
#[derive(Debug)]
pub enum Record {
    Certificate {
        cgroup_id: u64,
        task: u64,
        kind: Kind,
        index: u8,
        der: Vec<u8>,
    },
    /// The pending chain of the thread came from a server.
    Server { cgroup_id: u64, task: u64 },
}

fn parse(b: &[u8]) -> Option<Record> {
    let word = |at: usize| Some(u64::from_ne_bytes(b.get(at..at + 8)?.try_into().ok()?));
    let (cgroup_id, task) = (word(0)?, word(8)?);
    let len = u32::from_ne_bytes(b.get(16..20)?.try_into().ok()?) as usize;
    let kind = match ep_cert_kind(u32::from(*b.get(20)?)) {
        ep_cert_kind::EP_CERT_OWN => Kind::Own,
        ep_cert_kind::EP_CERT_PEER => Kind::Peer,
        ep_cert_kind::EP_CERT_PENDING => Kind::Pending,
        ep_cert_kind::EP_CERT_SERVER => return Some(Record::Server { cgroup_id, task }),
        _ => return None,
    };
    Some(Record::Certificate {
        cgroup_id,
        task,
        kind,
        index: *b.get(21)?,
        der: b.get(HEADER..HEADER.checked_add(len)?)?.to_vec(),
    })
}

const HEADER: usize = size_of::<ep_cert>();
const _: () = assert!(HEADER == 24 && size_of::<ep_proc>() == 16);

#[derive(Default)]
struct Binary {
    findings: Vec<(Library, State)>,
    links: Vec<(Hook, Link)>,
    users: usize,
}

/// A process with its start time and executable, because a PID is reused and `exec` keeps it.
struct Proc {
    identity: (u64, u64, u64),
    files: HashSet<FileId>,
    maps_at: Instant,
    maps_every: Duration,
}

pub struct Uprobes {
    // The links in `binaries` go before the object that owns their programs.
    binaries: HashMap<FileId, Binary>,
    procs: HashMap<i32, Proc>,
    ring: RingBuffer<'static>,
    records: Receiver<Option<Record>>,
    skel: EpitaxyUprobeSkel<'static>,
    new_binaries: usize,
    /// The kernel has uprobe_multi links (Linux 6.6). The older way, `perf_event_open`, needs
    /// CAP_SYS_ADMIN in the current stable releases, and deep discovery never has it.
    supported: bool,
    /// Records that do not parse, and processes above [`MAX_PROCS`].
    pub invalid: u64,
    pub over_limit: u64,
}

impl Uprobes {
    pub fn load() -> Result<Self> {
        if !Path::new("/sys/kernel/btf/vmlinux").exists() {
            return Err(Error::MissingFeature("BTF (/sys/kernel/btf/vmlinux)"));
        }
        let pidns = fs::metadata("/proc/self/ns/pid")
            .ctx(|| "stat /proc/self/ns/pid".into())?
            .ino();
        // As for the sensor, the object lives until the process exits.
        let storage = Box::leak(Box::new(MaybeUninit::uninit()));
        let mut open = EpitaxyUprobeSkelBuilder::default()
            .open(storage)
            .ctx(|| "open the uprobe BPF object".into())?;
        let rodata = open
            .maps
            .rodata_data
            .as_deref_mut()
            .ok_or(Error::MissingFeature("BPF global data"))?;
        rodata.ep_pidns = pidns as u32;
        for mut p in open.open_object_mut().progs_mut() {
            p.set_attach_type(ProgramAttachType::TraceUprobeMulti);
        }
        let skel = open.load().map_err(crate::kernel::load_error)?;
        let supported = crate::kernel::uprobe_multi_supported(&skel.progs.epitaxy_go_own);
        if !supported {
            tracing::warn!("the uprobes need Linux 6.6; deep discovery scans only the volumes");
        }
        let (tx, records) = channel();
        let mut b = RingBufferBuilder::new();
        b.add(&skel.maps.certs, move |data: &[u8]| {
            // The receiver lives as long as the ring buffer, so a send cannot fail.
            let _ = tx.send(parse(data));
            0
        })
        .ctx(|| "add ring buffer".into())?;
        let ring = b.build().ctx(|| "build ring buffer".into())?;
        Ok(Self {
            binaries: HashMap::new(),
            procs: HashMap::new(),
            ring,
            records,
            skel,
            new_binaries: 0,
            supported,
            invalid: 0,
            over_limit: 0,
        })
    }

    /// Waits up to `timeout` for records.
    pub fn poll(&mut self, timeout: Duration, out: &mut Vec<Record>) -> Result<()> {
        match self.ring.poll(timeout) {
            Err(e) if e.kind() != libbpf_rs::ErrorKind::Interrupted => {
                return Err(e).ctx(|| "poll the certificate ring buffer".into());
            }
            _ => {}
        }
        for r in self.records.try_iter() {
            match r {
                Some(r) => out.push(r),
                None => self.invalid += 1,
            }
        }
        Ok(())
    }

    /// The kernel counters, by name.
    pub fn counters(&self) -> Result<[(&'static str, u64); 4]> {
        let sum = |c: ep_cert_counter| -> Result<u64> {
            let v = self
                .skel
                .maps
                .cert_counters
                .lookup_percpu(&c.0.to_ne_bytes(), MapFlags::ANY)
                .ctx(|| "cert_counters".into())?
                .unwrap_or_default();
            Ok(v.iter()
                .filter_map(|b| Some(u64::from_ne_bytes(b.get(..8)?.try_into().ok()?)))
                .sum())
        };
        Ok([
            ("uprobe_ring", sum(ep_cert_counter::EP_CERT_CNT_RB_DROP)?),
            ("uprobe_invalid", sum(ep_cert_counter::EP_CERT_CNT_INVALID)?),
            (
                "uprobe_too_long",
                sum(ep_cert_counter::EP_CERT_CNT_TOO_LONG)?,
            ),
            (
                "uprobe_rate",
                sum(ep_cert_counter::EP_CERT_CNT_RATE_LIMITED)?,
            ),
        ])
    }

    /// The files with a TLS library that pod processes use now.
    pub fn libraries(&self) -> BTreeMap<(&'static str, &'static str), u64> {
        let mut out = BTreeMap::new();
        for (l, s) in self.binaries.values().flat_map(|b| &b.findings) {
            *out.entry((l.name(), s.name())).or_default() += 1;
        }
        out
    }

    /// Follows the processes `pids`, which are all processes of pods. Files that no process
    /// uses lose their uprobes.
    pub fn track(&mut self, pids: &HashSet<i32>, now: Instant) {
        self.new_binaries = 0;
        let gone: Vec<i32> = self
            .procs
            .keys()
            .filter(|p| !pids.contains(p))
            .copied()
            .collect();
        for pid in gone {
            self.forget(pid);
        }
        for &pid in pids {
            let Ok(identity) = identity(pid) else {
                // The process ended after the list was read.
                self.forget(pid);
                continue;
            };
            let known = self.procs.get(&pid).filter(|p| p.identity == identity);
            if known.is_some_and(|p| now < p.maps_at) || self.new_binaries >= MAX_NEW_BINARIES {
                continue;
            }
            let every = known.map_or(MAPS_MIN, |p| (p.maps_every * 2).min(MAPS_MAX));
            if known.is_none() {
                self.forget(pid);
                if self.procs.len() >= MAX_PROCS {
                    self.over_limit += 1;
                    continue;
                }
            }
            let (files, complete) = self.inspect(pid);
            // The new users come first, so a file that stays keeps its uprobes.
            for f in &files {
                if let Some(b) = self.binaries.get_mut(f) {
                    b.users += 1;
                }
            }
            let p = Proc {
                identity,
                files,
                maps_at: if complete { now + every } else { now },
                maps_every: every,
            };
            if let Some(old) = self.procs.insert(pid, p) {
                self.release(&old.files);
            }
        }
    }

    fn forget(&mut self, pid: i32) {
        if let Some(p) = self.procs.remove(&pid) {
            // An entry that is not there is the normal case for a process without a library.
            let _ = self.skel.maps.procs.delete(&pid.to_ne_bytes());
            self.release(&p.files);
        }
    }

    fn release(&mut self, files: &HashSet<FileId>) {
        for f in files {
            if let Some(b) = self.binaries.get_mut(f) {
                b.users = b.users.saturating_sub(1);
            }
        }
        self.binaries.retain(|_, b| b.users > 0);
    }

    /// Finds the libraries of a process, tells the kernel programs and attaches them. The result
    /// is not complete when [`MAX_NEW_BINARIES`] left out a file.
    fn inspect(&mut self, pid: i32) -> (HashSet<FileId>, bool) {
        let (mut files, mut complete) = (HashSet::new(), true);
        let mut candidates: Vec<(File, Classify)> = Vec::new();
        // The link leads to the executable that runs, whatever its path has now.
        if let Ok(f) = File::open(format!("/proc/{pid}/exe")) {
            candidates.push((f, classify_executable));
        }
        let maps = libraries(pid).unwrap_or_default();
        if maps.ssl.1 > 0
            && let Ok(Some(root)) = Root::of(pid)
        {
            for path in &maps.crypto {
                match root.open(path) {
                    Ok(f) => candidates.push((f, classify_libcrypto)),
                    // A library that an upgrade deleted has no path any more.
                    Err(e) => {
                        tracing::debug!(pid, path = %path.display(), error = %e, "open libcrypto")
                    }
                }
            }
        }
        for (file, classify) in candidates {
            let Ok(meta) = file.metadata() else { continue };
            let id = file_id(&meta);
            if !self.binaries.contains_key(&id) {
                if self.new_binaries >= MAX_NEW_BINARIES {
                    complete = false;
                    continue;
                }
                self.new_binaries += 1;
                let findings = classify(&file).unwrap_or_else(|e| {
                    tracing::debug!(pid, error = %e, "read a binary of a pod");
                    Vec::new()
                });
                let b = self.attach(pid, &file, findings);
                self.binaries.insert(id, b);
            }
            files.insert(id);
        }
        let used = files.iter().filter_map(|f| self.binaries.get(f));
        if used.clone().any(|b| !b.links.is_empty()) {
            let range = [maps.ssl.0.to_ne_bytes(), maps.ssl.1.to_ne_bytes()].concat();
            let key = pid.to_ne_bytes();
            if let Err(e) = self.skel.maps.procs.update(&key, &range, MapFlags::ANY) {
                tracing::warn!(pid, error = %e, "add a process to the uprobe filter");
            }
        }
        if has_shadow_stack(pid) {
            // Older kernels replace the return address only on the normal stack, and the
            // process would end with a control protection fault.
            for f in &files {
                if let Some(b) = self.binaries.get_mut(f) {
                    b.links.retain(|(h, _)| *h != Hook::OpensslI2dReturn);
                }
            }
        }
        (files, complete)
    }

    fn attach(&self, pid: i32, file: &File, findings: Vec<Finding>) -> Binary {
        let path = format!("/proc/self/fd/{}", file.as_raw_fd());
        let mut b = Binary::default();
        for (library, mut state, mut hooks) in findings {
            let mut links = Vec::new();
            if state == State::Attached && !self.supported {
                state = State::KernelTooOld;
                hooks.clear();
            }
            for (hook, offset) in hooks {
                if hook == Hook::OpensslI2dReturn && has_shadow_stack(pid) {
                    continue;
                }
                match self.link(hook, &path, offset as usize) {
                    Ok(l) => links.push((hook, l)),
                    Err(e) => {
                        tracing::warn!(
                            pid,
                            library = library.name(),
                            ?hook,
                            error = format!("{e:#}"),
                            "attach a uprobe"
                        );
                        state = State::Failed;
                    }
                }
            }
            if state == State::Attached {
                b.links.append(&mut links);
            }
            tracing::info!(
                pid,
                library = library.name(),
                state = state.name(),
                "TLS library of a pod"
            );
            b.findings.push((library, state));
        }
        b
    }

    /// Attaches to all processes that run the file, those that start later included.
    fn link(&self, hook: Hook, path: &str, offset: usize) -> libbpf_rs::Result<Link> {
        let opts = UprobeMultiOpts {
            offsets: vec![offset],
            retprobe: hook == Hook::OpensslI2dReturn,
            ..Default::default()
        };
        self.program(hook)
            .attach_uprobe_multi_with_opts(-1, path, "", opts)
    }

    fn program(&self, hook: Hook) -> &ProgramMut<'static> {
        let p = &self.skel.progs;
        match hook {
            Hook::OpensslD2i => &p.epitaxy_ossl_d2i,
            Hook::OpensslPurpose => &p.epitaxy_ossl_purpose,
            Hook::OpensslI2d => &p.epitaxy_ossl_i2d,
            Hook::OpensslI2dReturn => &p.epitaxy_ossl_i2d_ret,
            Hook::GoOwn => &p.epitaxy_go_own,
            Hook::GoPeer => &p.epitaxy_go_peer,
            Hook::RustlsPeer => &p.epitaxy_rustls_peer,
        }
    }
}

fn identity(pid: i32) -> io::Result<(u64, u64, u64)> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat"))?;
    // The process sets its name, which can hold spaces and parentheses.
    let start = stat
        .rsplit_once(')')
        .and_then(|(_, rest)| rest.split_ascii_whitespace().nth(19)?.parse().ok())
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))?;
    let exe = fs::metadata(format!("/proc/{pid}/exe"))?;
    Ok((start, exe.dev(), exe.ino()))
}

fn has_shadow_stack(pid: i32) -> bool {
    fs::read_to_string(format!("/proc/{pid}/status")).is_ok_and(|s| {
        s.lines()
            .any(|l| l.starts_with("x86_Thread_features:") && l.contains("shstk"))
    })
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Mapped {
    /// Start and end of the text of libssl.
    ssl: (u64, u64),
    crypto: Vec<PathBuf>,
}

fn libraries(pid: i32) -> io::Result<Mapped> {
    let mut text = Vec::new();
    File::open(format!("/proc/{pid}/maps"))?
        .take(MAX_MAPS_BYTES)
        .read_to_end(&mut text)?;
    Ok(parse_maps(&String::from_utf8_lossy(&text)))
}

fn parse_maps(text: &str) -> Mapped {
    let mut m = Mapped::default();
    for line in text.lines() {
        // address perms offset dev inode path
        let Some(at) = line.find('/') else { continue };
        let (head, path) = line.split_at(at);
        let mut head = head.split_ascii_whitespace();
        let (Some(range), Some(perms)) = (head.next(), head.next()) else {
            continue;
        };
        if !perms.contains('x') {
            continue;
        }
        let name = path.rsplit('/').next().unwrap_or_default();
        if name.starts_with("libssl") {
            let hex = |s: &str| u64::from_str_radix(s, 16).ok();
            if let Some((Some(a), Some(b))) = range.split_once('-').map(|(a, b)| (hex(a), hex(b))) {
                m.ssl = match m.ssl {
                    (0, 0) => (a, b),
                    (x, y) => (x.min(a), y.max(b)),
                };
            }
        } else if name.starts_with("libcrypto")
            && m.crypto.len() < MAX_CRYPTO_PATHS
            && !m.crypto.iter().any(|p| p == Path::new(path))
        {
            m.crypto.push(path.into());
        }
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_of_a_shared_openssl() {
        let m = parse_maps(
            "aaaa0000-aaab0000 r-xp 00000000 fd:01 12 /usr/sbin/nginx\n\
             ffff1000-ffff2000 r-xp 00000000 fd:01 13 /usr/lib/libcrypto.so.3\n\
             ffff2000-ffff3000 rw-p 00000000 fd:01 13 /usr/lib/libcrypto.so.3\n\
             ffff5000-ffff6000 r-xp 00000000 fd:01 14 /usr/lib/libssl.so.3\n\
             ffff6000-ffff7000 r--p 00000000 fd:01 14 /usr/lib/libssl.so.3\n\
             ffff8000-ffff9000 r-xp 00000000 00:00 0 [vdso]\n\
             bad line with /libssl.so\n",
        );
        assert_eq!(m.ssl, (0xffff_5000, 0xffff_6000));
        assert_eq!(m.crypto, [PathBuf::from("/usr/lib/libcrypto.so.3")]);
        assert_eq!(parse_maps(""), Mapped::default());
    }

    #[test]
    fn a_process_has_a_limited_number_of_libraries() {
        let mut maps: String = (0..20_000)
            .map(|i| format!("1000-2000 r-xp 00000000 fd:01 {i} /tmp/{i}/libcrypto.so\n"))
            .collect();
        maps += "5000-6000 r-xp 00000000 fd:01 14 /usr/lib/libssl.so.3\n";
        let m = parse_maps(&maps);
        assert_eq!(m.crypto.len(), MAX_CRYPTO_PATHS);
        assert_eq!(m.ssl, (0x5000, 0x6000));
    }

    #[test]
    fn records_are_checked() {
        let mut b = vec![0u8; HEADER + 8];
        b[16] = 8;
        b[20] = ep_cert_kind::EP_CERT_OWN.0 as u8;
        assert!(matches!(parse(&b), Some(Record::Certificate { der, .. }) if der.len() == 8));
        b[16] = 9;
        assert!(parse(&b).is_none(), "longer than the record");
        b[20] = 9;
        assert!(parse(&b).is_none());
        assert!(parse(&b[..20]).is_none());
    }
}
