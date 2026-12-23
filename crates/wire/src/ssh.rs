// SPDX-License-Identifier: Apache-2.0

//! SSH banners and binary packets up to `SSH_MSG_NEWKEYS` (RFC 4253).
//! The bytes after `SSH_MSG_NEWKEYS` are ciphertext, and the parser does not read them.

use crate::buf::Reader;
use crate::{Dir, Error, Outcome};
use std::collections::HashSet;

const MSG_KEXINIT: u8 = 20;
const MSG_NEWKEYS: u8 = 21;
/// `SSH_MSG_KEXDH_INIT`, `SSH_MSG_KEX_ECDH_INIT` and `SSH_MSG_KEX_HYBRID_INIT` share 30.
const MSG_KEX_INIT: u8 = 30;
const MSG_KEX_REPLY: u8 = 31;
/// RFC 4253 section 6.1.
const MAX_PACKET: usize = 35000;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SshHandshake {
    /// Indexed by capture direction ([`Dir`]).
    pub banners: [Option<String>; 2],
    pub kexinit: [Option<KexInit>; 2],
    pub newkeys: [bool; 2],
    pub errors: [Option<Error>; 2],
    /// The direction that sent message 30 or received message 31.
    pub client_dir: Option<Dir>,
    /// The negotiated key exchange method (RFC 4253 section 7.1).
    pub kex: Option<String>,
    pub host_key_algorithm: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KexInit {
    pub kex_algorithms: Vec<String>,
    pub server_host_key_algorithms: Vec<String>,
}

impl SshHandshake {
    /// The outcome of 6.1.10. `closed` tells whether the kernel saw the connection close.
    pub fn outcome(&self, closed: bool) -> Outcome {
        match (self.newkeys, closed) {
            ([true, true], _) => Outcome::Ok,
            (_, true) => Outcome::AbortClose,
            _ => Outcome::Unknown,
        }
    }
}

#[derive(Default)]
struct Side {
    banner: Option<String>,
    kexinit: Option<KexInit>,
    newkeys: bool,
    sent_init: bool,
    sent_reply: bool,
}

pub(crate) fn parse(streams: [&[u8]; 2]) -> SshHandshake {
    let mut sides = [Side::default(), Side::default()];
    let mut hs = SshHandshake::default();
    for (i, b) in streams.into_iter().enumerate() {
        hs.errors[i] = side(b, &mut sides[i]).err();
    }
    let [a, b] = &sides;
    hs.client_dir = match (a.sent_init || b.sent_reply, b.sent_init || a.sent_reply) {
        (true, false) => Some(Dir::C2s),
        (false, true) => Some(Dir::S2c),
        _ => None,
    };
    if let Some(c) = hs.client_dir
        && let (Some(ck), Some(sk)) = (&sides[c as usize].kexinit, &sides[1 - c as usize].kexinit)
    {
        hs.kex = negotiate(&ck.kex_algorithms, &sk.kex_algorithms);
        hs.host_key_algorithm = negotiate(
            &ck.server_host_key_algorithms,
            &sk.server_host_key_algorithms,
        );
    }
    for (i, s) in sides.into_iter().enumerate() {
        hs.banners[i] = s.banner;
        hs.kexinit[i] = s.kexinit;
        hs.newkeys[i] = s.newkeys;
    }
    hs
}

fn negotiate(client: &[String], server: &[String]) -> Option<String> {
    let server: HashSet<&str> = server.iter().map(String::as_str).collect();
    client.iter().find(|c| server.contains(c.as_str())).cloned()
}

fn side(b: &[u8], s: &mut Side) -> Result<(), Error> {
    let mut r = Reader(b);
    s.banner = Some(banner(&mut r)?);
    while !r.is_empty() {
        let len = r.u32("ssh.packet_length")? as usize;
        if len > MAX_PACKET {
            return Err(Error::Invalid("ssh.packet_length"));
        }
        let mut p = Reader(r.take(len, "ssh.packet")?);
        let pad = usize::from(p.u8("ssh.padding_length")?);
        let payload = len
            .checked_sub(pad + 1)
            .filter(|&n| n > 0)
            .ok_or(Error::Invalid("ssh.padding_length"))?;
        let mut m = Reader(p.take(payload, "ssh.payload")?);
        match m.u8("ssh.msg")? {
            MSG_KEXINIT if s.kexinit.is_none() => s.kexinit = Some(kexinit(m)?),
            MSG_NEWKEYS => {
                s.newkeys = true;
                break;
            }
            MSG_KEX_INIT => s.sent_init = true,
            MSG_KEX_REPLY => s.sent_reply = true,
            _ => {}
        }
    }
    Ok(())
}

/// The identification string. A server can send other lines first (RFC 4253 section 4.2).
fn banner(r: &mut Reader) -> Result<String, Error> {
    const F: &str = "ssh.banner";
    loop {
        let window = &r.0[..r.0.len().min(255)];
        let Some(end) = window.iter().position(|&b| b == b'\n') else {
            return Err(if window.len() < 255 {
                Error::Truncated(F)
            } else {
                Error::Invalid(F)
            });
        };
        let line = r.take(end + 1, F)?;
        if let Some(text) = line.strip_prefix(b"SSH-") {
            let text = text.trim_ascii_end();
            if !text.iter().all(|&b| (0x20..0x7f).contains(&b)) {
                return Err(Error::Invalid(F));
            }
            return Ok(format!("SSH-{}", String::from_utf8_lossy(text)));
        }
    }
}

fn kexinit(mut m: Reader) -> Result<KexInit, Error> {
    m.take(16, "ssh.kexinit.cookie")?;
    let kex = names(
        m.vec32("ssh.kexinit.kex_algorithms")?,
        "ssh.kexinit.kex_algorithms",
    )?;
    const HOST: &str = "ssh.kexinit.server_host_key_algorithms";
    let host = names(m.vec32(HOST)?, HOST)?;
    for _ in 0..8 {
        m.vec32("ssh.kexinit.name_list")?;
    }
    m.u8("ssh.kexinit.first_kex_packet_follows")?;
    m.u32("ssh.kexinit.reserved")?;
    Ok(KexInit {
        kex_algorithms: kex,
        server_host_key_algorithms: host,
    })
}

fn names(b: &[u8], field: &'static str) -> Result<Vec<String>, Error> {
    if b.is_empty() {
        return Ok(Vec::new());
    }
    b.split(|&c| c == b',')
        .map(|n| match n {
            [] => Err(Error::Invalid(field)),
            n if n.iter().all(|&c| (0x21..0x7f).contains(&c)) => {
                Ok(String::from_utf8_lossy(n).into_owned())
            }
            _ => Err(Error::Invalid(field)),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn banner_lines() {
        let mut r = Reader(b"hello\r\nSSH-2.0-x y\r\n");
        assert_eq!(banner(&mut r).as_deref(), Ok("SSH-2.0-x y"));
        assert_eq!(
            banner(&mut Reader(b"SSH-2.0-x")),
            Err(Error::Truncated("ssh.banner"))
        );
        let long = [b'a'; 300];
        assert_eq!(
            banner(&mut Reader(&long)),
            Err(Error::Invalid("ssh.banner"))
        );
        let stream = [&b"SSH-2.0-x\r\n"[..], &[0, 0, 0, 12, 10, 21], &[0; 10]].concat();
        let hs = parse([
            &stream,
            b"SSH-2.0-y\r\n\0\0\0\x0c\x0a\x15\0\0\0\0\0\0\0\0\0\0",
        ]);
        assert_eq!((hs.newkeys, hs.errors), ([true, true], [None, None]));
        assert_eq!(hs.outcome(false), Outcome::Ok);
        let bad = parse([b"SSH-2.0-x\r\n\0\0\0\x05\x05\x14\0\0\0\0", b""]);
        assert_eq!(bad.errors[0], Some(Error::Invalid("ssh.padding_length")));
    }
}
