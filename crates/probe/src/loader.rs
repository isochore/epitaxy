// SPDX-License-Identifier: Apache-2.0

//! The kernel half of the sensor.
//!
//! [`Probe::load`] checks the kernel features, loads `bpf/sensor.bpf.c`,
//! pins its maps and links under a bpffs directory and attaches the three
//! programs to a cgroup v2 directory. A restart swaps the programs of the
//! pinned links and keeps the pinned maps while the ABI version is the same.
//!
//! [`Probe::events`] reads the three ring buffers as typed [`Event`] values.
//! [`Probe::counters`] sums the per-CPU counters. The map setters manage the
//! `cgroup_skip` and `strict_cgroups` maps. The probe fills `group_class`
//! from `registry` at load.

pub use crate::events::{Event, EventError, Events};
use crate::kernel;
pub use crate::kernel::GUARD_SELF_TEST_TIMEOUT;

/// The ABI types of `bpf/abi.h`, generated from the object BTF.
pub mod abi {
    pub use crate::skel::types::{
        ep_abi, epitaxy_capture_chunk as CaptureChunk, epitaxy_chunk_flag as ChunkFlag,
        epitaxy_close as Close, epitaxy_conn as Conn, epitaxy_conn_state as ConnState,
        epitaxy_conn_summary as ConnSummary, epitaxy_counter as Counter, epitaxy_dir as Dir,
        epitaxy_event_kind as EventKind, epitaxy_flag as Flag, epitaxy_outcome as Outcome,
        epitaxy_quic_dgram as QuicDatagram, epitaxy_quic_key as QuicKey,
        epitaxy_quic_pkt as QuicPkt, epitaxy_quic_start as QuicStart, epitaxy_role as Role,
        epitaxy_strict as Strict, epitaxy_transport as Transport,
    };

    /// `EPITAXY_ABI_VERSION`. Pinned maps are reused only when it is unchanged.
    pub const VERSION: u16 = ep_abi::EP_ABI_VERSION.0 as u16;
    pub const COUNTERS: usize = Counter::EPITAXY_CNT_MAX.0 as usize;

    const _: () = assert!(size_of::<crate::skel::types::epitaxy_hdr>() == 8);
    const _: () = assert!(size_of::<crate::skel::types::epitaxy_dir_cursor>() == 36);
    const _: () = assert!(size_of::<crate::skel::types::epitaxy_sh_parser>() == 52);
    const _: () = assert!(size_of::<Conn>() == 176);
    const _: () = assert!(size_of::<ConnSummary>() == 112);
    const _: () = assert!(size_of::<CaptureChunk>() == 2080);
    const _: () = assert!(size_of::<QuicKey>() == 32);
    const _: () = assert!(size_of::<crate::skel::types::epitaxy_quic_flow>() == 40);
    const _: () = assert!(size_of::<QuicDatagram>() == 1616);
    const _: () = assert!(size_of::<Strict>() == 8);

    mod sealed {
        pub trait Sealed {}
    }

    /// The ABI structs: repr(C), integers and byte arrays only, with explicit padding.
    pub trait Pod: Copy + sealed::Sealed {}

    macro_rules! pod {
        ($($t:ty),*) => { $(impl sealed::Sealed for $t {} impl Pod for $t {})* };
    }
    pod!(
        Conn,
        ConnSummary,
        CaptureChunk,
        QuicDatagram,
        QuicKey,
        Strict
    );

    pub fn bytes<T: Pod>(v: &T) -> &[u8] {
        // SAFETY: T is a Pod ABI struct without implicit padding, so all its bytes are initialized.
        #[allow(unsafe_code)]
        unsafe {
            std::slice::from_raw_parts((v as *const T).cast::<u8>(), size_of::<T>())
        }
    }

    pub fn from_bytes<T: Pod>(b: &[u8]) -> Option<T> {
        if b.len() < size_of::<T>() {
            return None;
        }
        // SAFETY: the length is checked, and every bit pattern is a valid Pod value.
        #[allow(unsafe_code)]
        Some(unsafe { std::ptr::read_unaligned(b.as_ptr().cast::<T>()) })
    }
}

use crate::skel::{EpitaxySkel, EpitaxySkelBuilder};
use libbpf_rs::skel::{OpenSkel, SkelBuilder};
use libbpf_rs::{Link, MapCore, MapFlags, query::LinkTypeInfo};
use std::fs::{self, File};
use std::mem::MaybeUninit;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::{fmt, io};

/// Where the probe attaches and pins.
#[derive(Debug, Clone)]
pub struct Options {
    /// cgroup v2 directory for the three programs. In the DaemonSet this is the
    /// host root from the hostPath mount.
    pub cgroup: PathBuf,
    /// bpffs directory for `links/` and `maps/abi-<version>/`.
    pub pin_root: PathBuf,
    /// Write the cgroup of this process into `cgroup_skip`.
    pub skip_own_cgroup: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            cgroup: "/host/sys/fs/cgroup".into(),
            pin_root: "/sys/fs/bpf/epitaxy".into(),
            skip_own_cgroup: true,
        }
    }
}

#[derive(Debug)]
pub enum Error {
    /// The kernel lacks a feature that the sensor needs. The value names it.
    MissingFeature(&'static str),
    /// An ancestor cgroup has an exclusive attachment of the program type.
    AttachConflict {
        program: &'static str,
        source: libbpf_rs::Error,
    },
    /// The kernel guard self-test failed (`KernelGuardUnsupported`).
    KernelGuardUnsupported(String),
    Bpf {
        context: String,
        source: libbpf_rs::Error,
    },
    Io {
        context: String,
        source: io::Error,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingFeature(name) => write!(f, "kernel feature missing: {name}"),
            Self::AttachConflict { program, source } => {
                write!(f, "AttachConflict: attach {program}: {source}")
            }
            Self::KernelGuardUnsupported(why) => write!(f, "KernelGuardUnsupported: {why}"),
            Self::Bpf { context, source } => write!(f, "{context}: {source}"),
            Self::Io { context, source } => write!(f, "{context}: {source}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::AttachConflict { source, .. } | Self::Bpf { source, .. } => Some(source),
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

pub(crate) trait Context<T> {
    fn ctx(self, context: impl FnOnce() -> String) -> Result<T>;
}

impl<T> Context<T> for libbpf_rs::Result<T> {
    fn ctx(self, context: impl FnOnce() -> String) -> Result<T> {
        self.map_err(|source| Error::Bpf {
            context: context(),
            source,
        })
    }
}

impl<T> Context<T> for io::Result<T> {
    fn ctx(self, context: impl FnOnce() -> String) -> Result<T> {
        self.map_err(|source| Error::Io {
            context: context(),
            source,
        })
    }
}

/// A snapshot of the `counters` map, summed over all CPUs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Counters(pub [u64; abi::COUNTERS]);

impl Counters {
    pub fn get(&self, c: abi::Counter) -> u64 {
        self.0[c.0 as usize]
    }
}

/// `verified_insns` of one program. The kernel reports it from Linux 5.16.
#[derive(Debug, Clone)]
pub struct VerifiedInsns {
    pub program: &'static str,
    pub verified_insns: u32,
}

const PROGRAMS: [&str; 3] = [
    "epitaxy_skb_ingress",
    "epitaxy_skb_egress",
    "epitaxy_sockops",
];

pub struct Probe {
    skel: EpitaxySkel<'static>,
    links: Vec<Link>,
    pin_root: PathBuf,
}

impl Probe {
    pub fn load(opts: &Options) -> Result<Self> {
        kernel::check_features()?;
        let cgroup =
            File::open(&opts.cgroup).ctx(|| format!("open cgroup {}", opts.cgroup.display()))?;
        let cgroup_id = cgroup
            .metadata()
            .ctx(|| format!("stat cgroup {}", opts.cgroup.display()))?
            .ino();
        let maps_dir = opts
            .pin_root
            .join("maps")
            .join(format!("abi-{}", abi::VERSION));
        fs::create_dir_all(&maps_dir).ctx(|| format!("create {}", maps_dir.display()))?;
        fs::create_dir_all(opts.pin_root.join("links"))
            .ctx(|| format!("create {}/links", opts.pin_root.display()))?;

        // The skeleton borrows its object storage for its whole life; a probe lives
        // until the process exits.
        let storage = Box::leak(Box::new(MaybeUninit::uninit()));
        let mut open = EpitaxySkelBuilder::default()
            .open(storage)
            .ctx(|| "open BPF object".into())?;
        for mut map in open.open_object_mut().maps_mut() {
            let path = maps_dir.join(map.name());
            map.set_pin_path(&path)
                .ctx(|| format!("pin path {}", path.display()))?;
        }
        let skel = open.load().map_err(kernel::load_error)?;
        kernel::remove_other_abis(&opts.pin_root.join("maps"), &maps_dir)?;

        let mut probe = Self {
            skel,
            links: Vec::new(),
            pin_root: opts.pin_root.clone(),
        };
        probe.fill_group_class()?;
        // The map is pinned: entries of earlier probe pods would fill it over restarts.
        for id in probe.map_keys(&probe.skel.maps.cgroup_skip) {
            probe.set_cgroup_skip(id, false)?;
        }
        if opts.skip_own_cgroup {
            probe.set_cgroup_skip(kernel::own_cgroup_id()?, true)?;
        }
        for name in PROGRAMS {
            let link = probe.attach(name, cgroup.as_raw_fd(), cgroup_id)?;
            probe.links.push(link);
        }
        Ok(probe)
    }

    fn program(&self, name: &str) -> &libbpf_rs::ProgramMut<'static> {
        let progs = &self.skel.progs;
        match name {
            "epitaxy_skb_ingress" => &progs.epitaxy_skb_ingress,
            "epitaxy_skb_egress" => &progs.epitaxy_skb_egress,
            _ => &progs.epitaxy_sockops,
        }
    }

    /// Swaps the program of a pinned link, or attaches a new link and pins it.
    fn attach(&self, name: &'static str, cgroup_fd: i32, cgroup_id: u64) -> Result<Link> {
        let path = self.pin_root.join("links").join(name);
        let prog = self.program(name);
        if path.exists() {
            let mut link =
                Link::open(&path).ctx(|| format!("open pinned link {}", path.display()))?;
            let info = link
                .info()
                .ctx(|| format!("link info {}", path.display()))?;
            if matches!(info.info, LinkTypeInfo::Cgroup(ref c) if c.cgroup_id == cgroup_id) {
                link.update_prog(prog)
                    .ctx(|| format!("update link {}", path.display()))?;
                return Ok(link);
            }
            // The pin belongs to another cgroup; the new link replaces it.
            link.unpin().ctx(|| format!("unpin {}", path.display()))?;
        }
        let mut link = prog.attach_cgroup(cgroup_fd).map_err(|source| {
            if source.kind() == libbpf_rs::ErrorKind::PermissionDenied {
                Error::AttachConflict {
                    program: name,
                    source,
                }
            } else {
                Error::Bpf {
                    context: format!("attach {name}"),
                    source,
                }
            }
        })?;
        link.pin(&path).ctx(|| format!("pin {}", path.display()))?;
        Ok(link)
    }

    fn fill_group_class(&self) -> Result<()> {
        for g in registry::groups() {
            self.skel
                .maps
                .group_class
                .update(&g.codepoint.to_ne_bytes(), &[g.class as u8], MapFlags::ANY)
                .ctx(|| format!("group_class {:#06x}", g.codepoint))?;
        }
        Ok(())
    }

    /// Adds or removes a cgroup in `cgroup_skip`. The programs create no state
    /// for sockets in these cgroups.
    pub fn set_cgroup_skip(&self, cgroup_id: u64, skip: bool) -> Result<()> {
        let map = &self.skel.maps.cgroup_skip;
        let key = cgroup_id.to_ne_bytes();
        if skip {
            map.update(&key, &[1], MapFlags::ANY)
        } else {
            map.delete(&key).or_else(not_found_ok)
        }
        .ctx(|| format!("cgroup_skip {cgroup_id}"))
    }

    /// Sets or clears the kernel guard floor of a cgroup (`strict_cgroups`).
    /// The value applies to connections that start after the call.
    pub fn set_strict(&self, cgroup_id: u64, strict: Option<abi::Strict>) -> Result<()> {
        let map = &self.skel.maps.strict_cgroups;
        let key = cgroup_id.to_ne_bytes();
        match strict {
            Some(s) => {
                let mut v = [0u8; 8];
                v[..2].copy_from_slice(&s.min_tls_version.to_ne_bytes());
                v[2] = s.min_class;
                map.update(&key, &v, MapFlags::ANY)
            }
            None => map.delete(&key).or_else(not_found_ok),
        }
        .ctx(|| format!("strict_cgroups {cgroup_id}"))
    }

    /// The cgroup ids in `strict_cgroups`. The map is pinned, so it holds the entries
    /// of an earlier probe after a restart.
    pub fn strict_cgroups(&self) -> Vec<u64> {
        self.map_keys(&self.skel.maps.strict_cgroups)
    }

    fn map_keys(&self, map: &dyn MapCore) -> Vec<u64> {
        map.keys()
            .filter_map(|k| Some(u64::from_ne_bytes(k.get(..8)?.try_into().ok()?)))
            .collect()
    }

    pub fn counters(&self) -> Result<Counters> {
        let mut sum = [0u64; abi::COUNTERS];
        for (i, total) in sum.iter_mut().enumerate() {
            let per_cpu = self
                .skel
                .maps
                .counters
                .lookup_percpu(&(i as u32).to_ne_bytes(), MapFlags::ANY)
                .ctx(|| format!("counters[{i}]"))?
                .unwrap_or_default();
            *total = per_cpu
                .iter()
                .filter_map(|v| {
                    v.get(..8)
                        .map(|b| u64::from_ne_bytes(b.try_into().unwrap_or([0; 8])))
                })
                .sum();
        }
        Ok(Counters(sum))
    }

    /// A reader for the `events`, `capture` and `quic` ring buffers.
    pub fn events(&self) -> Result<Events> {
        let m = &self.skel.maps;
        Events::new(&m.events, &m.capture, &m.quic)
    }

    pub fn verified_insns(&self) -> Result<Vec<VerifiedInsns>> {
        PROGRAMS
            .iter()
            .map(|&program| {
                let verified_insns = kernel::verified_insns(self.program(program))?;
                Ok(VerifiedInsns {
                    program,
                    verified_insns,
                })
            })
            .collect()
    }

    /// The kernel guard self-test on a loopback connection: a blocked server
    /// socket must abort with ETIMEDOUT after its first retransmission.
    pub fn guard_self_test(&self) -> Result<std::time::Duration> {
        kernel::guard_self_test(&self.skel.maps.conn_store)
    }

    /// Detaches the programs: removes the link and map pins under the pin root.
    /// Without this call the hooks and maps outlive the process.
    pub fn unpin(mut self) -> Result<()> {
        for link in &mut self.links {
            link.unpin().ctx(|| "unpin link".into())?;
        }
        let root = self.pin_root.clone();
        drop(self);
        detach(&root)
    }

    /// The pin root of this probe.
    pub fn pin_root(&self) -> &Path {
        &self.pin_root
    }
}

fn not_found_ok(e: libbpf_rs::Error) -> libbpf_rs::Result<()> {
    if e.kind() == libbpf_rs::ErrorKind::NotFound {
        Ok(())
    } else {
        Err(e)
    }
}

/// Removes the pins of a probe that does not run any more, which detaches its programs. It needs
/// root and no capability. Other files in `pin_root` stay, because it can be a shared directory.
pub fn detach(pin_root: &Path) -> Result<()> {
    for dir in ["links", "maps"] {
        remove_dir_if_exists(&pin_root.join(dir))?;
    }
    let _ = fs::remove_dir(pin_root);
    Ok(())
}

pub(crate) fn remove_dir_if_exists(path: &Path) -> Result<()> {
    match fs::remove_dir_all(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => {
            Err(e).ctx(|| format!("remove {}", path.display()))
        }
        _ => Ok(()),
    }
}
