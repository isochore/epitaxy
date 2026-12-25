// SPDX-License-Identifier: Apache-2.0

//! Kernel feature probes, program info and the kernel guard self-test.

use crate::abi;
use crate::skel::types::__sk_buff;
use crate::{Context, Error, Result};
use libbpf_rs::libbpf_sys as sys;
use libbpf_rs::{MapCore, MapFlags, MapType, ProgramType};
use std::io::{Read, Write};
use std::mem::{self, offset_of};
use std::net::{TcpListener, TcpStream};
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::{Duration, Instant};
use std::{fs, ptr};

/// A blocked server socket aborts after one RTO plus the 1 ms user timeout.
/// Loopback RTOs start at 200 ms, so 5 s leaves room for a loaded node.
pub const GUARD_SELF_TEST_TIMEOUT: Duration = Duration::from_secs(5);

pub(crate) fn check_features() -> Result<()> {
    if !Path::new("/sys/kernel/btf/vmlinux").exists() {
        return Err(Error::MissingFeature("BTF (/sys/kernel/btf/vmlinux)"));
    }
    for (map, name) in [
        (MapType::SkStorage, "BPF_MAP_TYPE_SK_STORAGE"),
        (MapType::RingBuf, "BPF_MAP_TYPE_RINGBUF"),
        (MapType::LruHash, "BPF_MAP_TYPE_LRU_HASH"),
    ] {
        if !map.is_supported().unwrap_or(false) {
            return Err(Error::MissingFeature(name));
        }
    }
    for (prog, helper, name) in [
        (
            ProgramType::CgroupSkb,
            sys::BPF_FUNC_sk_storage_get,
            "bpf_sk_storage_get in cgroup_skb",
        ),
        (
            ProgramType::CgroupSkb,
            sys::BPF_FUNC_get_socket_cookie,
            "bpf_get_socket_cookie in cgroup_skb",
        ),
        (
            ProgramType::CgroupSkb,
            sys::BPF_FUNC_ringbuf_reserve,
            "bpf_ringbuf_reserve in cgroup_skb",
        ),
        (
            ProgramType::SockOps,
            sys::BPF_FUNC_sk_storage_get,
            "bpf_sk_storage_get in sock_ops",
        ),
        (
            ProgramType::SockOps,
            sys::BPF_FUNC_get_socket_cookie,
            "bpf_get_socket_cookie in sock_ops",
        ),
        (
            ProgramType::SockOps,
            sys::BPF_FUNC_sock_ops_cb_flags_set,
            "bpf_sock_ops_cb_flags_set",
        ),
        (
            ProgramType::SockOps,
            sys::BPF_FUNC_setsockopt,
            "bpf_setsockopt in sock_ops",
        ),
    ] {
        if !prog.is_helper_supported(helper).unwrap_or(false) {
            return Err(Error::MissingFeature(name));
        }
    }
    if !gso_size_supported() {
        return Err(Error::MissingFeature("__sk_buff.gso_size"));
    }
    if !cgroup_link_supported() {
        return Err(Error::MissingFeature("cgroup bpf_link"));
    }
    Ok(())
}

/// Loads `r0 = skb->gso_size; r0 = 1; exit`. Kernels without the field reject the access.
fn gso_size_supported() -> bool {
    let insn = |code: u8, dst: u8, src: u8, off: i16, imm: i32| sys::bpf_insn {
        code,
        _bitfield_1: sys::bpf_insn::new_bitfield_1(dst, src),
        off,
        imm,
    };
    let off = offset_of!(__sk_buff, gso_size) as i16;
    let insns = [
        insn(0x61, 0, 1, off, 0),
        insn(0xb7, 0, 0, 0, 1),
        insn(0x95, 0, 0, 0, 0),
    ];
    // SAFETY: the instruction array outlives the call, and libbpf reads exactly
    // insns.len() entries. NULL options select the defaults.
    #[allow(unsafe_code)]
    let fd = unsafe {
        sys::bpf_prog_load(
            sys::BPF_PROG_TYPE_CGROUP_SKB,
            ptr::null(),
            c"GPL".as_ptr(),
            insns.as_ptr(),
            insns.len() as _,
            ptr::null_mut(),
        )
    };
    if fd < 0 {
        return false;
    }
    // SAFETY: fd is a new descriptor that nothing else owns.
    #[allow(unsafe_code)]
    unsafe {
        libc::close(fd)
    };
    true
}

/// BPF_LINK_CREATE with a bad program fd fails with EBADF when the kernel knows
/// the command, and with EINVAL when it does not.
fn cgroup_link_supported() -> bool {
    // SAFETY: plain syscall wrapper; NULL options select the defaults.
    #[allow(unsafe_code)]
    let ret = unsafe { sys::bpf_link_create(-1, -1, sys::BPF_CGROUP_INET_INGRESS, ptr::null()) };
    ret == -libc::EBADF
}

/// Attaches `prog` to a directory. A kernel with uprobe_multi links finds that it is no regular
/// file (EBADF), and a kernel without them does not know the attach type (EINVAL).
pub(crate) fn uprobe_multi_supported(prog: &libbpf_rs::Program<'_>) -> bool {
    let offset = 0;
    let mut opts = sys::bpf_link_create_opts {
        sz: size_of::<sys::bpf_link_create_opts>() as _,
        ..Default::default()
    };
    opts.__bindgen_anon_1.uprobe_multi = sys::bpf_link_create_opts__bindgen_ty_1__bindgen_ty_3 {
        cnt: 1,
        path: c"/".as_ptr(),
        offsets: &offset,
        ..Default::default()
    };
    // SAFETY: the program descriptor is open, and opts and what it points to outlive the call.
    #[allow(unsafe_code)]
    let ret = unsafe {
        sys::bpf_link_create(
            prog.as_fd().as_raw_fd(),
            -1,
            sys::BPF_TRACE_UPROBE_MULTI,
            &opts,
        )
    };
    ret == -libc::EBADF
}

pub(crate) fn load_error(source: libbpf_rs::Error) -> Error {
    Error::Bpf {
        context: "load BPF object (libbpf writes the verifier log to stderr)".into(),
        source,
    }
}

pub(crate) fn remove_other_abis(maps_root: &Path, keep: &Path) -> Result<()> {
    for entry in fs::read_dir(maps_root).ctx(|| format!("read {}", maps_root.display()))? {
        let path = entry
            .ctx(|| format!("read {}", maps_root.display()))?
            .path();
        if path != keep {
            crate::remove_dir_if_exists(&path)?;
        }
    }
    Ok(())
}

/// The cgroup v2 id of this process: the inode of its cgroup directory. In a
/// container with a private cgroup namespace, /sys/fs/cgroup is the namespace root.
pub(crate) fn own_cgroup_id() -> Result<u64> {
    let text = fs::read_to_string("/proc/self/cgroup").ctx(|| "read /proc/self/cgroup".into())?;
    let rel = text
        .lines()
        .find_map(|l| l.strip_prefix("0::"))
        .ok_or(Error::MissingFeature("cgroup v2"))?;
    let dir = Path::new("/sys/fs/cgroup").join(rel.trim_start_matches('/'));
    Ok(fs::metadata(&dir)
        .ctx(|| format!("stat {}", dir.display()))?
        .ino())
}

pub(crate) fn verified_insns(prog: &libbpf_rs::Program<'_>) -> Result<u32> {
    // SAFETY: bpf_prog_info is a plain C struct; all zero is its empty value.
    #[allow(unsafe_code)]
    let mut info: sys::bpf_prog_info = unsafe { mem::zeroed() };
    let mut len = mem::size_of::<sys::bpf_prog_info>() as u32;
    // SAFETY: info and len are valid for writes, and len gives the buffer size.
    #[allow(unsafe_code)]
    let ret =
        unsafe { sys::bpf_prog_get_info_by_fd(prog.as_fd().as_raw_fd(), &mut info, &mut len) };
    if ret != 0 {
        return Err(Error::Io {
            context: "bpf_prog_get_info_by_fd".into(),
            source: std::io::Error::from_raw_os_error(-ret),
        });
    }
    Ok(info.verified_insns)
}

pub(crate) fn guard_self_test(conn_store: &dyn MapCore) -> Result<Duration> {
    let fail = |why: String| Error::KernelGuardUnsupported(why);
    let listener = TcpListener::bind("127.0.0.1:0").ctx(|| "self-test listen".into())?;
    let addr = listener.local_addr().ctx(|| "self-test listen".into())?;
    let _client = TcpStream::connect(addr).ctx(|| "self-test connect".into())?;
    let (mut server, _) = listener.accept().ctx(|| "self-test accept".into())?;

    let conn = abi::Conn {
        transport: abi::Transport::EPITAXY_TR_TCP_TLS.0 as u8,
        role: abi::Role::EPITAXY_ROLE_SERVER.0 as u8,
        state: abi::ConnState::EPITAXY_ST_BLOCKED.0 as u8,
        outcome: abi::Outcome::EPITAXY_OUT_BLOCKED.0 as u8,
        ..Default::default()
    };
    conn_store
        .update(
            &server.as_raw_fd().to_ne_bytes(),
            abi::bytes(&conn),
            MapFlags::ANY,
        )
        .ctx(|| "self-test socket storage".into())?;

    let start = Instant::now();
    server.write_all(b"x").ctx(|| "self-test write".into())?;
    server
        .set_read_timeout(Some(GUARD_SELF_TEST_TIMEOUT))
        .ctx(|| "self-test timeout".into())?;
    let mut buf = [0u8; 1];
    match server.read(&mut buf) {
        Err(e) if e.raw_os_error() == Some(libc::ETIMEDOUT) => Ok(start.elapsed()),
        Err(e) => Err(fail(format!("blocked socket did not abort: {e}"))),
        Ok(n) => Err(fail(format!("blocked socket read {n} bytes"))),
    }
}
