// SPDX-License-Identifier: Apache-2.0

//! QUIC Initial packets (RFC 9000, RFC 9001, RFC 9368, RFC 9369).

use crate::buf::{Reader, Reassembler};
use crate::tls::{self, TlsHandshake};
use crate::{Error, Outcome};
use aws_lc_rs::aead::quic::{AES_128, HeaderProtectionKey};
use aws_lc_rs::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::hkdf;

pub const VERSION_1: u32 = 0x0000_0001;
pub const VERSION_2: u32 = 0x6b33_43cf;

const SALT_V1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];
const SALT_V2: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];
const RETRY_V1: ([u8; 16], [u8; 12]) = (
    [
        0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8,
        0x4e,
    ],
    [
        0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb,
    ],
);
const RETRY_V2: ([u8; 16], [u8; 12]) = (
    [
        0x8f, 0xb4, 0xb0, 0x1b, 0x56, 0xac, 0x48, 0xe2, 0x60, 0xfb, 0xcb, 0xce, 0xad, 0x7c, 0xcc,
        0x92,
    ],
    [
        0xd8, 0x69, 0x69, 0xbc, 0x2d, 0x7c, 0x6d, 0x99, 0x90, 0xef, 0xb0, 0x4a,
    ],
);

/// Flow state lives this long after the first sample.
pub const EXPIRY_NS: u64 = 10_000_000_000;
const CRYPTO_CAP: usize = 16 * 1024;
const PENDING_CAP: usize = 32 * 1024;
const MAX_KEY_DCIDS: usize = 4;
/// The rest of a datagram is dropped after this many packets that no key fits.
const MAX_MISSES: usize = 4;
const CLIENT: usize = 0;
const SERVER: usize = 1;

/// The direction of a datagram relative to the local socket, as `struct epitaxy_quic_dgram`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum QuicDir {
    Ingress = 0,
    Egress = 1,
}

impl QuicDir {
    fn other(self) -> Self {
        match self {
            QuicDir::Ingress => QuicDir::Egress,
            QuicDir::Egress => QuicDir::Ingress,
        }
    }
}

/// A CONNECTION_CLOSE frame from an Initial packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectionClose {
    pub error_code: u64,
    /// Frame type 0x1d: the error code is an application error.
    pub application: bool,
}

impl ConnectionClose {
    /// The TLS alert of a CRYPTO_ERROR (RFC 9001 section 4.8).
    pub fn tls_alert(&self) -> Option<u8> {
        match self.error_code {
            0x100..=0x1ff if !self.application => Some((self.error_code - 0x100) as u8),
            _ => None,
        }
    }
}

/// The result of one flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuicResult {
    pub outcome: Outcome,
    /// The direction of the client. Trial decryption finds it. `None` when no client
    /// Initial packet decrypted.
    pub client_dir: Option<QuicDir>,
    /// The version of the client Initial with the lowest packet number.
    pub original_version: Option<u32>,
    /// The version of the server Initial packets. It differs from `original_version`
    /// after compatible version negotiation (RFC 9368).
    pub negotiated_version: Option<u32>,
    /// A Retry packet with a valid integrity tag arrived.
    pub retry: bool,
    /// The versions of a Version Negotiation packet.
    pub version_negotiation: Option<Vec<u32>>,
    /// CONNECTION_CLOSE from the client and from the server.
    pub close: [Option<ConnectionClose>; 2],
    pub tls: TlsHandshake,
    /// Initial and Retry packets that no key or ODCID matched.
    pub undecrypted_packets: u32,
    /// Packets with a header or frame error.
    pub malformed_packets: u32,
}

/// The QUIC state of one flow (socket cookie, peer address and port).
///
/// Datagrams of both directions can arrive in any order. Packets that need a key not yet
/// known wait, up to 32 KiB, until a client Initial gives the key. Keys come from at
/// most 4 client DCIDs: the first one and those after a Retry or a version negotiation.
/// CRYPTO data is kept up to 16 KiB per direction.
pub struct QuicFlow {
    first_ns: u64,
    client: Option<QuicDir>,
    dcids: Vec<Vec<u8>>,
    crypto: [Reassembler; 2],
    largest_pn: [Option<u64>; 2],
    versions: [Option<(u64, u32)>; 2],
    pending: Vec<Parked>,
    pending_bytes: usize,
    dropped: u32,
    malformed: u32,
    retry: bool,
    vn: Option<Vec<u32>>,
    short: [bool; 2],
    close: [Option<ConnectionClose>; 2],
}

struct Parked {
    dir: QuicDir,
    pkt: Vec<u8>,
    /// The first DCID that was not tried yet.
    next: usize,
}

impl QuicFlow {
    /// `now_ns` is a monotonic clock, the same one that [`Self::poll`] gets.
    pub fn new(now_ns: u64) -> Self {
        QuicFlow {
            first_ns: now_ns,
            client: None,
            dcids: Vec::new(),
            crypto: [Reassembler::new(CRYPTO_CAP), Reassembler::new(CRYPTO_CAP)],
            largest_pn: [None; 2],
            versions: [None; 2],
            pending: Vec::new(),
            pending_bytes: 0,
            dropped: 0,
            malformed: 0,
            retry: false,
            vn: None,
            short: [false; 2],
            close: [None; 2],
        }
    }

    /// Adds one datagram. It can hold coalesced packets.
    pub fn push(&mut self, dir: QuicDir, datagram: &[u8]) {
        let known = self.dcids.len();
        let mut keys = KeyCache::default();
        let mut rest = datagram;
        let mut dcid = None;
        let mut misses = 0;
        while !rest.is_empty() {
            match self.packet(dir, rest, &mut dcid, &mut keys) {
                Ok(Some((len, fits))) => {
                    rest = &rest[len..];
                    misses += usize::from(!fits);
                    if misses == MAX_MISSES && !rest.is_empty() {
                        self.dropped = self.dropped.saturating_add(1);
                        break;
                    }
                }
                Ok(None) => break,
                Err(_) => {
                    self.malformed = self.malformed.saturating_add(1);
                    break;
                }
            }
        }
        if self.dcids.len() > known {
            self.retry_pending(&mut keys);
        }
    }

    /// Records a short-header packet that the kernel reported without data.
    pub fn push_short(&mut self, dir: QuicDir) {
        self.short[dir as usize] = true;
    }

    /// Returns the result when the outcome is known: OK when both directions sent a
    /// short header and both hellos parsed, an alert abort on CONNECTION_CLOSE in an
    /// Initial packet, or, after [`EXPIRY_NS`], OK or abort by close. The caller then drops
    /// the flow. A flow where nothing decrypted ends as unknown.
    pub fn poll(&self, now_ns: u64) -> Option<QuicResult> {
        let expired = now_ns.saturating_sub(self.first_ns) >= EXPIRY_NS;
        let tls = tls::from_messages(self.crypto[CLIENT].bytes(), self.crypto[SERVER].bytes());
        let hellos = !tls.client_hellos.is_empty() && tls.server_hello.is_some();
        let outcome = match self.close {
            _ if self.short == [true, true] && (hellos || expired) => Outcome::Ok,
            [Some(_), _] => Outcome::AbortClientAlert,
            [None, Some(_)] => Outcome::AbortServerAlert,
            _ if !expired => return None,
            _ if self.client.is_none() => Outcome::Unknown,
            _ => Outcome::AbortClose,
        };
        Some(QuicResult {
            outcome,
            client_dir: self.client,
            original_version: self.versions[CLIENT].map(|v| v.1),
            negotiated_version: self.versions[SERVER].map(|v| v.1),
            retry: self.retry,
            version_negotiation: self.vn.clone(),
            close: self.close,
            tls,
            undecrypted_packets: self.dropped.saturating_add(self.pending.len() as u32),
            malformed_packets: self.malformed,
        })
    }

    /// Handles the packet at the start of `b`. When another coalesced packet can follow, returns
    /// its length and whether a key fitted. `dcid` is the one of the datagram.
    fn packet<'a>(
        &mut self,
        dir: QuicDir,
        b: &'a [u8],
        dcid: &mut Option<&'a [u8]>,
        keys: &mut KeyCache,
    ) -> Result<Option<(usize, bool)>, Error> {
        let h = match header(b)? {
            Header::Short => {
                self.short[dir as usize] = true;
                return Ok(None);
            }
            Header::VersionNegotiation(versions) => {
                self.vn.get_or_insert(versions);
                return Ok(None);
            }
            Header::Long(h) => h,
        };
        // All packets of a datagram have one DCID (RFC 9000 section 12.2).
        if *dcid.get_or_insert(h.dcid) != h.dcid {
            return Ok(None);
        }
        let mut fits = true;
        if h.kind == Kind::Initial || h.kind == Kind::Retry {
            let pkt = &b[..h.end];
            fits = self.own_key(dir, pkt, &h, keys)? || self.known_key(dir, pkt, &h, 0, keys)?;
            if !fits {
                self.park(dir, pkt.to_vec());
            }
        }
        Ok((h.kind != Kind::Retry).then_some((h.end, fits)))
    }

    fn park(&mut self, dir: QuicDir, pkt: Vec<u8>) {
        if self.pending_bytes + pkt.len() > PENDING_CAP {
            self.dropped = self.dropped.saturating_add(1);
            return;
        }
        self.pending_bytes += pkt.len();
        let next = self.client.map_or(0, |_| self.dcids.len());
        self.pending.push(Parked { dir, pkt, next });
    }

    fn retry_pending(&mut self, keys: &mut KeyCache) {
        loop {
            let known = self.dcids.len();
            self.pending_bytes = 0;
            for p in std::mem::take(&mut self.pending) {
                let Ok(Header::Long(h)) = header(&p.pkt) else {
                    continue;
                };
                match self.known_key(p.dir, &p.pkt, &h, p.next, keys) {
                    Ok(true) => {}
                    Ok(false) => self.park(p.dir, p.pkt),
                    Err(_) => self.malformed = self.malformed.saturating_add(1),
                }
            }
            if self.dcids.len() == known {
                return;
            }
        }
    }

    fn add_dcid(&mut self, dcid: &[u8]) {
        if self.dcids.len() < MAX_KEY_DCIDS && !self.dcids.iter().any(|d| d == dcid) {
            self.dcids.push(dcid.to_vec());
        }
    }

    /// A client Initial decrypts with keys from its own DCID until the client takes a server
    /// connection ID. Every later packet needs a DCID that is already known.
    fn own_key(
        &mut self,
        dir: QuicDir,
        pkt: &[u8],
        h: &Long,
        keys: &mut KeyCache,
    ) -> Result<bool, Error> {
        if h.kind == Kind::Retry || self.client == Some(dir.other()) {
            return Ok(false);
        }
        let key = keys.get(h.version, h.dcid, CLIENT);
        let Some((pn, payload)) = key.and_then(|k| open(pkt, h, k, self.largest_pn[CLIENT])) else {
            return Ok(false);
        };
        self.client = Some(dir);
        self.add_dcid(h.dcid);
        self.payload(CLIENT, pn, h.version, &payload)?;
        Ok(true)
    }

    /// Decrypts an Initial packet or verifies a Retry packet with the known DCIDs from `next` on.
    /// Returns false when none fits yet.
    fn known_key(
        &mut self,
        dir: QuicDir,
        pkt: &[u8],
        h: &Long,
        next: usize,
        keys: &mut KeyCache,
    ) -> Result<bool, Error> {
        if h.kind == Kind::Retry {
            return Ok(self.retry_packet(dir, pkt, h, next));
        }
        let Some(client) = self.client else {
            return Ok(false);
        };
        let role = if dir == client { CLIENT } else { SERVER };
        for dcid in self.dcids.iter().skip(next) {
            let key = keys.get(h.version, dcid, role);
            if let Some((pn, payload)) = key.and_then(|k| open(pkt, h, k, self.largest_pn[role])) {
                self.payload(role, pn, h.version, &payload)?;
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn retry_packet(&mut self, dir: QuicDir, pkt: &[u8], h: &Long, next: usize) -> bool {
        if self.client != Some(dir.other()) || pkt.len() < h.end_of_ids + 16 {
            return false;
        }
        let (body, tag) = pkt.split_at(pkt.len() - 16);
        let (key, nonce) = if h.version == VERSION_2 {
            RETRY_V2
        } else {
            RETRY_V1
        };
        let Ok(key) = UnboundKey::new(&AES_128_GCM, &key).map(LessSafeKey::new) else {
            return false;
        };
        let valid = self.dcids.iter().skip(next).any(|odcid| {
            let aad = [&[odcid.len() as u8], &odcid[..], body].concat();
            key.seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(&aad[..]),
                &mut [],
            )
            .is_ok_and(|t| t.as_ref() == tag)
        });
        if valid {
            self.retry = true;
            self.add_dcid(h.scid);
        }
        valid
    }

    fn payload(&mut self, role: usize, pn: u64, version: u32, p: &[u8]) -> Result<(), Error> {
        self.largest_pn[role] = self.largest_pn[role].max(Some(pn));
        if self.versions[role].is_none_or(|(lowest, _)| pn < lowest) {
            self.versions[role] = Some((pn, version));
        }
        let mut r = Reader(p);
        while !r.is_empty() {
            const F: &str = "quic.frame";
            match r.varint("quic.frame.type")? {
                0x00 | 0x01 => {}
                ty @ (0x02 | 0x03) => {
                    for _ in 0..2 {
                        r.varint(F)?;
                    }
                    let ranges = r.varint(F)?;
                    r.varint(F)?;
                    for _ in 0..ranges {
                        r.varint(F)?;
                        r.varint(F)?;
                    }
                    if ty == 0x03 {
                        for _ in 0..3 {
                            r.varint(F)?;
                        }
                    }
                }
                0x06 => {
                    let offset = r.varint("quic.frame.crypto")?;
                    let data = r.vec_varint("quic.frame.crypto")?;
                    self.crypto[role].insert(offset, data);
                }
                ty @ (0x1c | 0x1d) => {
                    const C: &str = "quic.frame.connection_close";
                    let error_code = r.varint(C)?;
                    if ty == 0x1c {
                        r.varint(C)?;
                    }
                    r.vec_varint(C)?;
                    self.close[role].get_or_insert(ConnectionClose {
                        error_code,
                        application: ty == 0x1d,
                    });
                }
                _ => return Err(Error::Invalid("quic.frame.type")),
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Initial,
    ZeroRtt,
    Handshake,
    Retry,
}

struct Long<'a> {
    version: u32,
    kind: Kind,
    dcid: &'a [u8],
    scid: &'a [u8],
    end_of_ids: usize,
    /// Offset of the protected packet number.
    pn_offset: usize,
    /// Packet length; for Retry the whole input.
    end: usize,
}

enum Header<'a> {
    Short,
    VersionNegotiation(Vec<u32>),
    Long(Long<'a>),
}

fn header(b: &[u8]) -> Result<Header<'_>, Error> {
    let mut r = Reader(b);
    let first = r.u8("quic.header")?;
    if first & 0x80 == 0 {
        return Ok(Header::Short);
    }
    let version = r.u32("quic.version")?;
    let dcid = r.vec8("quic.dcid")?;
    let scid = r.vec8("quic.scid")?;
    if version == 0 {
        let mut versions = Vec::with_capacity(r.0.len() / 4);
        while !r.is_empty() {
            versions.push(r.u32("quic.version_negotiation")?);
        }
        return Ok(Header::VersionNegotiation(versions));
    }
    if dcid.len() > 20 || scid.len() > 20 {
        return Err(Error::Invalid("quic.connection_id"));
    }
    let bits = (first >> 4) & 3;
    let kind = match (version, bits) {
        (VERSION_1, 0) | (VERSION_2, 1) => Kind::Initial,
        (VERSION_1, 1) | (VERSION_2, 2) => Kind::ZeroRtt,
        (VERSION_1, 2) | (VERSION_2, 3) => Kind::Handshake,
        (VERSION_1 | VERSION_2, _) => Kind::Retry,
        _ => return Err(Error::Invalid("quic.version")),
    };
    let end_of_ids = b.len() - r.0.len();
    if kind == Kind::Retry {
        return Ok(Header::Long(Long {
            version,
            kind,
            dcid,
            scid,
            end_of_ids,
            pn_offset: 0,
            end: b.len(),
        }));
    }
    if kind == Kind::Initial {
        r.vec_varint("quic.token")?;
    }
    let len = usize::try_from(r.varint("quic.length")?).unwrap_or(usize::MAX);
    let pn_offset = b.len() - r.0.len();
    if len > r.0.len() {
        return Err(Error::Truncated("quic.length"));
    }
    Ok(Header::Long(Long {
        version,
        kind,
        dcid,
        scid,
        end_of_ids,
        pn_offset,
        end: pn_offset + len,
    }))
}

struct Keys {
    aead: LessSafeKey,
    iv: [u8; 12],
    hp: HeaderProtectionKey,
}

/// Initial keys (RFC 9001 section 5.2, RFC 9369 section 3.3).
fn keys(version: u32, dcid: &[u8], role: usize) -> Option<Keys> {
    #[cfg(test)]
    tests::DERIVED.set(tests::DERIVED.get() + 1);
    let (salt, labels) = if version == VERSION_2 {
        (&SALT_V2, ["quicv2 key", "quicv2 iv", "quicv2 hp"])
    } else {
        (&SALT_V1, ["quic key", "quic iv", "quic hp"])
    };
    let initial = hkdf::Salt::new(hkdf::HKDF_SHA256, salt).extract(dcid);
    let label = if role == CLIENT {
        "client in"
    } else {
        "server in"
    };
    let secret: [u8; 32] = expand_label(&initial, label)?;
    let prk = hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, &secret);
    let key: [u8; 16] = expand_label(&prk, labels[0])?;
    let hp: [u8; 16] = expand_label(&prk, labels[2])?;
    Some(Keys {
        aead: LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &key).ok()?),
        iv: expand_label(&prk, labels[1])?,
        hp: HeaderProtectionKey::new(&AES_128, &hp).ok()?,
    })
}

/// The keys of one datagram. A flow does not keep them, because they need more memory than its
/// packets.
#[derive(Default)]
struct KeyCache(Vec<(u32, Vec<u8>, usize, Option<Keys>)>);

impl KeyCache {
    fn get(&mut self, version: u32, dcid: &[u8], role: usize) -> Option<&Keys> {
        let known = |k: &(u32, Vec<u8>, usize, _)| (k.0, &k.1[..], k.2) == (version, dcid, role);
        let i = self.0.iter().position(known).unwrap_or(self.0.len());
        if i == self.0.len() {
            self.0
                .push((version, dcid.to_vec(), role, keys(version, dcid, role)));
        }
        self.0[i].3.as_ref()
    }
}

struct Len(usize);

impl hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

/// HKDF-Expand-Label of RFC 9846 section 7.1 with an empty context.
fn expand_label<const N: usize>(prk: &hkdf::Prk, label: &str) -> Option<[u8; N]> {
    let full = [b"tls13 ", label.as_bytes()].concat();
    let info: [&[u8]; 4] = [&[0, N as u8], &[full.len() as u8], &full, &[0]];
    let mut out = [0; N];
    prk.expand(&info, Len(N)).ok()?.fill(&mut out).ok()?;
    Some(out)
}

/// Removes header protection and decrypts. Returns the packet number and the plaintext.
fn open(pkt: &[u8], h: &Long, k: &Keys, largest: Option<u64>) -> Option<(u64, Vec<u8>)> {
    let pkt = pkt.get(..h.end)?;
    let sample = pkt.get(h.pn_offset + 4..h.pn_offset + 20)?;
    let mask = k.hp.new_mask(sample).ok()?;
    let mut buf = pkt.to_vec();
    buf[0] ^= mask[0] & 0x0f;
    let pn_len = usize::from(buf[0] & 3) + 1;
    let mut truncated = 0u64;
    for i in 0..pn_len {
        buf[h.pn_offset + i] ^= mask[1 + i];
        truncated = truncated << 8 | u64::from(buf[h.pn_offset + i]);
    }
    let pn = decode_pn(largest, truncated, pn_len as u32 * 8);
    let mut nonce = k.iv;
    for (n, p) in nonce[4..].iter_mut().zip(pn.to_be_bytes()) {
        *n ^= p;
    }
    let (aad, body) = buf.split_at_mut(h.pn_offset + pn_len);
    let plain = k
        .aead
        .open_in_place(Nonce::assume_unique_for_key(nonce), Aad::from(&*aad), body)
        .ok()?;
    Some((pn, plain.to_vec()))
}

/// RFC 9000 appendix A.3.
fn decode_pn(largest: Option<u64>, truncated: u64, bits: u32) -> u64 {
    let expected = largest.map_or(0, |l| l + 1);
    let win = 1u64 << bits;
    let half = win / 2;
    let candidate = (expected & !(win - 1)) | truncated;
    if candidate + half <= expected && candidate < (1 << 62) - win {
        candidate + win
    } else if candidate > expected + half && candidate >= win {
        candidate - win
    } else {
        candidate
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    thread_local! {
        pub static DERIVED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    /// The client and server packets of RFC 9001 appendix A.2 and A.3.
    fn rfc9001() -> (Vec<u8>, Vec<u8>) {
        let b = include_bytes!("../testdata/quic-rfc9001-initial.bin");
        let client = b[3..1203].to_vec();
        (client, b[1206..].to_vec())
    }

    fn plaintext(pkt: &[u8], role: usize, dcid: &[u8]) -> Vec<u8> {
        let Ok(Header::Long(h)) = header(pkt) else {
            panic!("not a long header")
        };
        let k = keys(h.version, dcid, role).unwrap();
        open(pkt, &h, &k, None).unwrap().1
    }

    /// Protects an Initial packet with a 4-byte packet number.
    fn seal(version: u32, key_dcid: &[u8], role: usize, scid: &[u8], payload: &[u8]) -> Vec<u8> {
        seal_to(version, key_dcid, &[], role, scid, payload)
    }

    fn seal_to(
        version: u32,
        key_dcid: &[u8],
        dcid: &[u8],
        role: usize,
        scid: &[u8],
        payload: &[u8],
    ) -> Vec<u8> {
        let k = keys(version, key_dcid, role).unwrap();
        let bits = if version == VERSION_2 { 1 } else { 0 };
        let mut h = vec![0xc3 | bits << 4];
        h.extend(version.to_be_bytes());
        h.push(dcid.len() as u8);
        h.extend(dcid);
        h.push(scid.len() as u8);
        h.extend(scid);
        h.push(0);
        h.extend((0x4000 | (4 + payload.len() + 16) as u16).to_be_bytes());
        let pn_offset = h.len();
        h.extend(7u32.to_be_bytes());
        let mut nonce = k.iv;
        nonce[11] ^= 7;
        let mut body = payload.to_vec();
        k.aead
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(&h[..]),
                &mut body,
            )
            .unwrap();
        let mask = k.hp.new_mask(&body[..16]).unwrap();
        h[0] ^= mask[0] & 0x0f;
        for i in 0..4 {
            h[pn_offset + i] ^= mask[1 + i];
        }
        h.extend(body);
        h
    }

    const DCID: [u8; 8] = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];

    #[test]
    fn compatible_version_negotiation() {
        // RFC 9368: the server answers a version 1 Initial with version 2 Initial packets.
        // Their keys come from the client DCID with the version 2 salt.
        let (client, server) = rfc9001();
        let frames = plaintext(&server, SERVER, &DCID);
        let mut f = QuicFlow::new(0);
        f.push(
            QuicDir::Ingress,
            &seal(VERSION_2, &DCID, SERVER, &[1, 2], &frames),
        );
        f.push(QuicDir::Egress, &client);
        let r = f.poll(EXPIRY_NS).unwrap();
        assert_eq!(
            (r.original_version, r.negotiated_version),
            (Some(VERSION_1), Some(VERSION_2))
        );
        assert_eq!(r.tls.server_hello.map(|s| s.cipher_suite), Some(0x1301));
    }

    #[test]
    fn retry_source_connection_id_keys_the_server() {
        // The server Initial after the Retry of RFC 9001 appendix A.4 uses keys from the
        // Retry SCID. The client Initial that carries that DCID was not sampled.
        let (client, server) = rfc9001();
        let retry = &include_bytes!("../testdata/quic-rfc9001-retry.bin")[1206..];
        let frames = plaintext(&server, SERVER, &DCID);
        let retry_scid = [0xf0, 0x67, 0xa5, 0x50, 0x2a, 0x42, 0x62, 0xb5];
        let mut f = QuicFlow::new(0);
        f.push(
            QuicDir::Ingress,
            &seal(VERSION_1, &retry_scid, SERVER, &[9], &frames),
        );
        f.push(QuicDir::Ingress, retry);
        f.push(QuicDir::Egress, &client);
        let r = f.poll(EXPIRY_NS).unwrap();
        assert!(r.retry && r.tls.server_hello.is_some());
        assert_eq!(r.undecrypted_packets, 0);
    }

    #[test]
    fn connection_close_in_initial_is_an_alert_abort() {
        let (client, _) = rfc9001();
        // CONNECTION_CLOSE with CRYPTO_ERROR 0x128 (handshake_failure), frame type 6.
        let close = [0x1c, 0x41, 0x28, 0x06, 0x00, 0x00, 0x00];
        for (role, dir, outcome) in [
            (SERVER, QuicDir::Ingress, Outcome::AbortServerAlert),
            (CLIENT, QuicDir::Egress, Outcome::AbortClientAlert),
        ] {
            let mut f = QuicFlow::new(0);
            f.push(QuicDir::Egress, &client);
            f.push(dir, &seal(VERSION_1, &DCID, role, &[], &close));
            let r = f.poll(0).expect("an alert decides at once");
            assert_eq!(r.outcome, outcome);
            assert_eq!(r.close[role].and_then(|c| c.tls_alert()), Some(40));
        }
    }

    #[test]
    fn outcomes_at_expiry() {
        let (client, server) = rfc9001();
        let mut f = QuicFlow::new(5);
        f.push(QuicDir::Ingress, &server);
        assert_eq!(f.poll(EXPIRY_NS), None, "the flow waits for 10 s");
        let r = f.poll(EXPIRY_NS + 5).unwrap();
        assert_eq!(
            (r.outcome, r.client_dir, r.undecrypted_packets),
            (Outcome::Unknown, None, 1)
        );

        f.push(QuicDir::Egress, &client);
        f.push_short(QuicDir::Egress);
        assert_eq!(f.poll(0), None);
        assert_eq!(f.poll(EXPIRY_NS + 5).unwrap().outcome, Outcome::AbortClose);
        f.push_short(QuicDir::Ingress);
        assert_eq!(f.poll(0).unwrap().outcome, Outcome::Ok);
    }

    #[test]
    fn version_negotiation_packet() {
        let vn = [
            0x80, 0, 0, 0, 0, 1, 0xaa, 1, 0xbb, 0, 0, 0, 1, 0x6b, 0x33, 0x43, 0xcf,
        ];
        let mut f = QuicFlow::new(0);
        f.push(QuicDir::Ingress, &vn);
        let r = f.poll(EXPIRY_NS).unwrap();
        assert_eq!(r.version_negotiation, Some(vec![VERSION_1, VERSION_2]));
    }

    #[test]
    fn coalesced_packets() {
        // A Handshake packet, the server Initial and a short-header packet in one datagram.
        let (client, server) = rfc9001();
        let handshake = [0xe0, 0, 0, 0, 1, 0, 0, 3, 0xaa, 0xbb, 0xcc];
        let initial = seal(
            VERSION_1,
            &DCID,
            SERVER,
            &[],
            &plaintext(&server, SERVER, &DCID),
        );
        let datagram = [&handshake[..], &initial, &[0x40, 1, 2, 3]].concat();
        let mut f = QuicFlow::new(0);
        f.push(QuicDir::Egress, &client);
        f.push(QuicDir::Ingress, &datagram);
        f.push_short(QuicDir::Egress);
        let r = f.poll(0).expect("both hellos and both short headers");
        assert_eq!((r.outcome, r.malformed_packets), (Outcome::Ok, 0));
    }

    #[test]
    fn junk_does_not_multiply_the_key_derivations() {
        // The smallest Initial that reaches the keys, with a chosen DCID.
        let junk = |dcid: u8| {
            let mut p = vec![0xc0, 0, 0, 0, 1, 1, dcid, 0, 0, 20];
            p.extend([0; 20]);
            p
        };
        let ping = seal_to(VERSION_1, &[200], &[200], CLIENT, &[], &[1; 4]);
        let start = DERIVED.get();
        let mut f = QuicFlow::new(0);
        for i in 0..4 {
            f.push(QuicDir::Ingress, &junk(i).repeat(50));
        }
        assert_eq!(DERIVED.get() - start, 4, "one for each datagram");
        for i in 0..4u8 {
            let dcid = [200 + i];
            let valid = seal_to(VERSION_1, &dcid, &dcid, CLIENT, &[], &[1; 4]);
            f.push(
                QuicDir::Ingress,
                &[valid, junk(200 + i).repeat(49)].concat(),
            );
        }
        assert_eq!(f.dcids.len(), MAX_KEY_DCIDS);
        assert!(
            DERIVED.get() - start <= 4 + 4 * (1 + MAX_KEY_DCIDS) + 5,
            "{} derivations",
            DERIVED.get() - start
        );
        assert!(f.pending.len() <= 8 * MAX_MISSES);
        // A packet with another DCID than the datagram is ignored.
        let mut f = QuicFlow::new(0);
        f.push(QuicDir::Ingress, &[junk(1), ping].concat());
        assert_eq!((f.client, f.pending.len()), (None, 1));
    }

    #[test]
    fn packet_number_decoding() {
        // RFC 9000 appendix A.3 example.
        assert_eq!(decode_pn(Some(0xa82f30ea), 0x9b32, 16), 0xa82f9b32);
        assert_eq!(decode_pn(None, 0, 8), 0);
        assert_eq!(decode_pn(Some(0xff), 0x01, 8), 0x101);
    }

    #[test]
    fn retry_integrity_constants_follow_from_the_secrets() {
        let check = |secret: &[u8], key: &str, iv: &str, (k, n): ([u8; 16], [u8; 12])| {
            let prk = hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, secret);
            assert_eq!(expand_label::<16>(&prk, key), Some(k));
            assert_eq!(expand_label::<12>(&prk, iv), Some(n));
        };
        let hex = |s: &str| {
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect::<Vec<_>>()
        };
        check(
            &hex("d9c9943e6101fd200021506bcc02814c73030f25c79d71ce876eca876e6fca8e"),
            "quic key",
            "quic iv",
            RETRY_V1,
        );
        check(
            &hex("c4dd2484d681aefa4ff4d69c2c20299984a765a5d3c31982f38fc74162155e9f"),
            "quicv2 key",
            "quicv2 iv",
            RETRY_V2,
        );
    }
}
