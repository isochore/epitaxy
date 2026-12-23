// SPDX-License-Identifier: Apache-2.0

//! tmpfs volumes and Unix sockets in deep kubelet paths. Linux only; other hosts get errors, so
//! the platform-independent logic still builds and tests there.

use std::io;
use std::path::{Path, PathBuf};

/// The mount source of every volume. Startup uses it to find the volumes of this driver.
pub const SOURCE: &str = "csi.valence.yukiku.me";
/// Size of a volume.
pub const SIZE: &str = "1m";

/// Mount points of tmpfs mounts with source [`SOURCE`].
pub fn volumes() -> io::Result<Vec<PathBuf>> {
    let info = std::fs::read_to_string("/proc/self/mountinfo")?;
    Ok(info
        .lines()
        .filter_map(|l| {
            // <id> <parent> <dev> <root> <mount point> <options> [optional...] - <fstype> <source> <super options>
            let (pre, post) = l.split_once(" - ")?;
            let mut post = post.split(' ');
            let (fstype, source) = (post.next()?, post.next()?);
            let point = pre.split(' ').nth(4)?;
            (fstype == "tmpfs" && source == SOURCE).then(|| PathBuf::from(unescape(point)))
        })
        .collect())
}

pub fn is_mounted(target: &Path) -> io::Result<bool> {
    Ok(volumes()?.iter().any(|m| m == target))
}

fn unescape(s: &str) -> String {
    let mut out = Vec::with_capacity(s.len());
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\'
            && i + 3 < b.len()
            && b[i + 1..i + 4].iter().all(|c| (b'0'..=b'7').contains(c))
        {
            out.push(u8::from_str_radix(&s[i + 1..i + 4], 8).unwrap_or(b'?'));
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(target_os = "linux")]
pub fn mount_tmpfs(target: &Path, mode: u32, gid: Option<u32>) -> io::Result<()> {
    use nix::mount::{MsFlags, mount};
    let mut opts = format!("size={SIZE},mode={mode:o}");
    if let Some(gid) = gid {
        opts.push_str(&format!(",gid={gid}"));
    }
    mount(
        Some(SOURCE),
        target,
        Some("tmpfs"),
        MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
        Some(opts.as_str()),
    )
    .map_err(io::Error::from)
}

/// Accepted SDS connections hold a reference to the socket path until their peers close them.
/// A busy volume is detached, and the kernel frees it with the last connection.
#[cfg(target_os = "linux")]
pub fn unmount(target: &Path) -> io::Result<()> {
    use nix::mount::{MntFlags, umount2};
    match umount2(target, MntFlags::UMOUNT_NOFOLLOW) {
        Err(nix::errno::Errno::EBUSY) => {
            umount2(target, MntFlags::UMOUNT_NOFOLLOW | MntFlags::MNT_DETACH)
        }
        r => r,
    }
    .map_err(io::Error::from)
}

#[cfg(not(target_os = "linux"))]
pub fn mount_tmpfs(_: &Path, _: u32, _: Option<u32>) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "tmpfs volumes need Linux",
    ))
}

#[cfg(not(target_os = "linux"))]
pub fn unmount(_: &Path) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "tmpfs volumes need Linux",
    ))
}

/// Binds a Unix socket at `path` with mode 0666. Kubelet paths exceed the 108-byte `sun_path`,
/// so on Linux the bind goes through `/proc/self/fd/<dir>/<name>`.
pub fn bind_unix(path: &Path) -> io::Result<tokio::net::UnixListener> {
    use std::os::unix::fs::PermissionsExt;
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let dir = std::fs::File::open(
        path.parent()
            .ok_or_else(|| io::Error::other("socket path has no parent"))?,
    )?;
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::other("socket path has no file name"))?;
    #[cfg(target_os = "linux")]
    let short = {
        use std::os::fd::AsRawFd;
        PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd())).join(name)
    };
    #[cfg(not(target_os = "linux"))]
    let short = {
        let _ = (&dir, name);
        path.to_owned()
    };
    let listener = tokio::net::UnixListener::bind(&short)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666))?;
    Ok(listener)
}

#[cfg(test)]
mod tests {
    #[test]
    fn mountinfo_escapes() {
        assert_eq!(
            super::unescape(r"/var/lib/kubelet/a\040b"),
            "/var/lib/kubelet/a b"
        );
        assert_eq!(super::unescape(r"/x\134y\0"), r"/x\y\0");
    }
}
