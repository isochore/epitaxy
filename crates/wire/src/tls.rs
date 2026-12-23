// SPDX-License-Identifier: Apache-2.0

//! TLS records and the plaintext handshake messages
//! (RFC 9846 for TLS 1.3, RFC 5246 for TLS 1.2).

use crate::Error;
use crate::buf::Reader;
use crate::x509::CertSummary;
use std::fmt;

const HRR_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];
const MAX_RECORD: usize = 16384 + 2048;

const EXT_SERVER_NAME: u16 = 0;
const EXT_SUPPORTED_GROUPS: u16 = 10;
const EXT_SIGNATURE_ALGORITHMS: u16 = 13;
const EXT_ALPN: u16 = 16;
const EXT_COMPRESS_CERTIFICATE: u16 = 27;
const EXT_PRE_SHARED_KEY: u16 = 41;
const EXT_EARLY_DATA: u16 = 42;
const EXT_SUPPORTED_VERSIONS: u16 = 43;
const EXT_PSK_KEY_EXCHANGE_MODES: u16 = 45;
const EXT_KEY_SHARE: u16 = 51;
const EXT_TRUST_ANCHORS: u16 = 51764;

/// The plaintext handshake of one connection.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TlsHandshake {
    /// The ClientHello messages in order, at most two. After a HelloRetryRequest the
    /// second one is the one that the server answered. The first stays for diagnostics.
    pub client_hellos: Vec<ClientHello>,
    pub hello_retry: Option<ServerHello>,
    pub server_hello: Option<ServerHello>,
    /// TLS 1.2 Certificate chains, leaf first. TLS 1.3 encrypts them.
    pub client_certificates: Vec<Result<CertSummary, Error>>,
    pub server_certificates: Vec<Result<CertSummary, Error>>,
    /// TLS 1.2 only.
    pub server_key_exchange: Option<ServerKeyExchange>,
    /// The first error in the client flight. Parsing of that flight stops there.
    pub client_error: Option<Error>,
    pub server_error: Option<Error>,
}

/// ClientHello fields. Every list keeps the wire order with GREASE values (RFC 8701) removed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClientHello {
    pub legacy_version: u16,
    pub supported_versions: Vec<u16>,
    pub supported_groups: Vec<u16>,
    pub key_share_groups: Vec<u16>,
    pub psk_key_exchange_modes: Vec<u8>,
    pub pre_shared_key: bool,
    pub early_data: bool,
    pub signature_algorithms: Vec<u16>,
    pub alpn: Vec<Vec<u8>>,
    /// The `trust_anchors` extension: `None` when absent, else the requested trust anchor IDs.
    pub trust_anchors: Option<Vec<Vec<u8>>>,
    /// The `compress_certificate` algorithms.
    pub compress_certificate: Vec<u16>,
    pub server_name: Option<ServerName>,
}

/// The SNI host name. It identifies the peer, so it stays on the node:
/// it has no `Display`, and `Debug` hides it.
#[derive(Clone, PartialEq, Eq)]
pub struct ServerName(String);

impl ServerName {
    /// For local use on the node only. Never put the value in telemetry.
    pub fn local_only(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for ServerName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ServerName(..)")
    }
}

/// A ServerHello or a HelloRetryRequest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerHello {
    pub legacy_version: u16,
    /// `supported_versions` when present, else the legacy version.
    pub version: u16,
    pub cipher_suite: u16,
    /// The `key_share` group: the server share group, or the group that a HelloRetryRequest asks for.
    pub selected_group: Option<u16>,
    pub selected_psk_identity: Option<u16>,
    /// The last 8 random bytes are a downgrade sentinel of RFC 9846 section 4.1.3.
    pub downgrade_sentinel: bool,
}

impl ServerHello {
    /// Resumption with a PSK and no new key exchange (`psk_ke`).
    pub fn psk_ke(&self) -> bool {
        self.selected_psk_identity.is_some() && self.selected_group.is_none()
    }
}

/// The TLS 1.2 ServerKeyExchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerKeyExchange {
    /// The named curve of ECDHE. `None` for finite-field DHE.
    pub named_curve: Option<u16>,
    /// The SignatureAndHashAlgorithm. `None` before TLS 1.2.
    pub signature_algorithm: Option<u16>,
}

/// The handshake bytes of one direction and the handshake-stream offsets where a
/// ChangeCipherSpec record was.
struct Flight {
    messages: Vec<u8>,
    ccs: Vec<usize>,
    error: Option<Error>,
}

/// Parses TLS records (TCP). Each direction stops at the first application data or
/// alert record. A ChangeCipherSpec ends a direction after its last hello, so the
/// second ClientHello after a HelloRetryRequest counts with or without CCS.
pub(crate) fn from_records(client: &[u8], server: &[u8]) -> TlsHandshake {
    parse(records(client), records(server))
}

/// Parses handshake messages without a record layer (QUIC CRYPTO frames).
pub(crate) fn from_messages(client: &[u8], server: &[u8]) -> TlsHandshake {
    let flight = |b: &[u8]| Flight {
        messages: b.to_vec(),
        ccs: Vec::new(),
        error: None,
    };
    parse(flight(client), flight(server))
}

fn records(b: &[u8]) -> Flight {
    let mut f = Flight {
        messages: Vec::new(),
        ccs: Vec::new(),
        error: None,
    };
    let mut r = Reader(b);
    while !r.is_empty() {
        let hdr = match r.take(5, "record.header") {
            Ok(h) => h,
            Err(e) => {
                f.error = Some(e);
                break;
            }
        };
        let version = u16::from_be_bytes([hdr[1], hdr[2]]);
        let len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
        if !(0x0300..=0x0304).contains(&version) {
            f.error = Some(Error::Invalid("record.legacy_record_version"));
            break;
        }
        if len > MAX_RECORD {
            f.error = Some(Error::Invalid("record.length"));
            break;
        }
        let body = &r.0[..len.min(r.0.len())];
        r.0 = &r.0[body.len()..];
        match hdr[0] {
            22 => f.messages.extend_from_slice(body),
            20 => f.ccs.push(f.messages.len()),
            21 | 23 => break,
            _ => {
                f.error = Some(Error::Invalid("record.content_type"));
                break;
            }
        }
        if body.len() < len {
            f.error = Some(Error::Truncated("record.fragment"));
        }
    }
    f
}

fn parse(client: Flight, server: Flight) -> TlsHandshake {
    let mut hs = TlsHandshake::default();
    hs.server_error = server_flight(&server, &mut hs).err().or(server.error);
    let hellos = if hs.hello_retry.is_some() { 2 } else { 1 };
    hs.client_error = client_flight(&client, hellos, &mut hs)
        .err()
        .or(client.error);
    hs
}

/// Walks the messages of a flight. `stop` sees each message after a ChangeCipherSpec
/// and ends the walk when it returns true.
fn walk<'a>(
    f: &'a Flight,
    hs: &mut TlsHandshake,
    stop: impl Fn(&TlsHandshake) -> bool,
    mut on: impl FnMut(&mut TlsHandshake, u8, &'a [u8]) -> Result<(), Error>,
) -> Result<(), Error> {
    let mut r = Reader(&f.messages);
    let mut ccs = f.ccs.iter().peekable();
    while !r.is_empty() {
        let at = f.messages.len() - r.0.len();
        let mut crossed = false;
        while ccs.next_if(|&&c| c <= at).is_some() {
            crossed = true;
        }
        if crossed && stop(hs) {
            break;
        }
        let ty = r.u8("handshake.msg_type")?;
        let body = r.vec24("handshake.body")?;
        on(hs, ty, body)?;
    }
    Ok(())
}

fn server_flight(f: &Flight, hs: &mut TlsHandshake) -> Result<(), Error> {
    walk(
        f,
        hs,
        |hs| hs.server_hello.is_some(),
        |hs, ty, body| {
            match ty {
                2 => {
                    let (sh, hrr) = server_hello(body)?;
                    if hs.server_hello.is_some() || (hrr && hs.hello_retry.is_some()) {
                        return Err(Error::Invalid("server_hello.count"));
                    }
                    if hrr {
                        hs.hello_retry = Some(sh);
                    } else {
                        hs.server_hello = Some(sh);
                    }
                }
                11 => hs.server_certificates = certificate(body)?,
                12 => hs.server_key_exchange = Some(server_key_exchange(body)?),
                _ => {}
            }
            Ok(())
        },
    )
}

fn client_flight(f: &Flight, hellos: usize, hs: &mut TlsHandshake) -> Result<(), Error> {
    walk(
        f,
        hs,
        |hs| hs.client_hellos.len() >= hellos,
        |hs, ty, body| {
            match ty {
                1 if hs.client_hellos.len() >= 2 => {
                    return Err(Error::Invalid("client_hello.count"));
                }
                1 => hs.client_hellos.push(client_hello(body)?),
                11 => hs.client_certificates = certificate(body)?,
                _ => {}
            }
            Ok(())
        },
    )
}

fn grease(v: u16) -> bool {
    v & 0x0f0f == 0x0a0a && v >> 8 == v & 0xff
}

fn u16_list(b: &[u8], field: &'static str) -> Result<Vec<u16>, Error> {
    let mut r = Reader(b);
    let mut out = Vec::with_capacity(b.len() / 2);
    while !r.is_empty() {
        let v = r.u16(field)?;
        if !grease(v) {
            out.push(v);
        }
    }
    Ok(out)
}

fn client_hello(body: &[u8]) -> Result<ClientHello, Error> {
    let mut r = Reader(body);
    let mut ch = ClientHello {
        legacy_version: r.u16("client_hello.legacy_version")?,
        ..ClientHello::default()
    };
    r.take(32, "client_hello.random")?;
    if r.vec8("client_hello.legacy_session_id")?.len() > 32 {
        return Err(Error::Invalid("client_hello.legacy_session_id"));
    }
    r.vec16("client_hello.cipher_suites")?;
    r.vec8("client_hello.legacy_compression_methods")?;
    if r.is_empty() {
        return Ok(ch);
    }
    let mut exts = Reader(r.vec16("client_hello.extensions")?);
    r.end("client_hello.extensions")?;
    while !exts.is_empty() {
        let ty = exts.u16("client_hello.extension_type")?;
        let mut e = Reader(exts.vec16("client_hello.extension_data")?);
        let field = match ty {
            EXT_SERVER_NAME => {
                const F: &str = "client_hello.extensions.server_name";
                let mut list = Reader(e.vec16(F)?);
                if list.u8(F)? == 0 {
                    let name = list.vec16(F)?;
                    let name = String::from_utf8(name.to_vec()).map_err(|_| Error::Invalid(F))?;
                    ch.server_name = Some(ServerName(name));
                }
                // Other name types have no length rule, so the rest of the list is skipped.
                e = Reader(&[]);
                F
            }
            EXT_SUPPORTED_GROUPS => {
                const F: &str = "client_hello.extensions.supported_groups";
                ch.supported_groups = u16_list(e.vec16(F)?, F)?;
                F
            }
            EXT_SIGNATURE_ALGORITHMS => {
                const F: &str = "client_hello.extensions.signature_algorithms";
                ch.signature_algorithms = u16_list(e.vec16(F)?, F)?;
                F
            }
            EXT_ALPN => {
                const F: &str = "client_hello.extensions.alpn";
                let mut list = Reader(e.vec16(F)?);
                while !list.is_empty() {
                    let p = list.vec8(F)?;
                    if !matches!(p, [a, b] if a == b && a & 0x0f == 0x0a) {
                        ch.alpn.push(p.to_vec());
                    }
                }
                F
            }
            EXT_COMPRESS_CERTIFICATE => {
                const F: &str = "client_hello.extensions.compress_certificate";
                ch.compress_certificate = u16_list(e.vec8(F)?, F)?;
                F
            }
            EXT_PRE_SHARED_KEY => {
                ch.pre_shared_key = true;
                e = Reader(&[]);
                "client_hello.extensions.pre_shared_key"
            }
            EXT_EARLY_DATA => {
                ch.early_data = true;
                "client_hello.extensions.early_data"
            }
            EXT_SUPPORTED_VERSIONS => {
                const F: &str = "client_hello.extensions.supported_versions";
                ch.supported_versions = u16_list(e.vec8(F)?, F)?;
                F
            }
            EXT_PSK_KEY_EXCHANGE_MODES => {
                const F: &str = "client_hello.extensions.psk_key_exchange_modes";
                ch.psk_key_exchange_modes = e
                    .vec8(F)?
                    .iter()
                    .copied()
                    .filter(|m| m.wrapping_sub(0x0b) % 0x1f != 0)
                    .collect();
                F
            }
            EXT_KEY_SHARE => {
                const F: &str = "client_hello.extensions.key_share";
                let mut shares = Reader(e.vec16(F)?);
                while !shares.is_empty() {
                    let group = shares.u16(F)?;
                    shares.vec16(F)?;
                    if !grease(group) {
                        ch.key_share_groups.push(group);
                    }
                }
                F
            }
            EXT_TRUST_ANCHORS => {
                const F: &str = "client_hello.extensions.trust_anchors";
                let mut list = Reader(e.vec16(F)?);
                let mut ids = Vec::new();
                while !list.is_empty() {
                    ids.push(list.vec8(F)?.to_vec());
                }
                ch.trust_anchors = Some(ids);
                F
            }
            _ => continue,
        };
        e.end(field)?;
    }
    Ok(ch)
}

/// Returns the message and whether it is a HelloRetryRequest.
fn server_hello(body: &[u8]) -> Result<(ServerHello, bool), Error> {
    let mut r = Reader(body);
    let legacy_version = r.u16("server_hello.legacy_version")?;
    let random = r.take(32, "server_hello.random")?;
    if r.vec8("server_hello.legacy_session_id_echo")?.len() > 32 {
        return Err(Error::Invalid("server_hello.legacy_session_id_echo"));
    }
    let hrr = random == HRR_RANDOM;
    let mut sh = ServerHello {
        legacy_version,
        version: legacy_version,
        cipher_suite: r.u16("server_hello.cipher_suite")?,
        selected_group: None,
        selected_psk_identity: None,
        downgrade_sentinel: matches!(&random[24..], b"DOWNGRD\x01" | b"DOWNGRD\x00"),
    };
    r.u8("server_hello.legacy_compression_method")?;
    // A TLS 1.2 ServerHello can end here.
    if r.is_empty() {
        return Ok((sh, hrr));
    }
    let mut exts = Reader(r.vec16("server_hello.extensions")?);
    r.end("server_hello.extensions")?;
    while !exts.is_empty() {
        let ty = exts.u16("server_hello.extension_type")?;
        let mut e = Reader(exts.vec16("server_hello.extension_data")?);
        let field = match ty {
            EXT_SUPPORTED_VERSIONS => {
                const F: &str = "server_hello.extensions.supported_versions";
                sh.version = e.u16(F)?;
                F
            }
            EXT_KEY_SHARE => {
                const F: &str = "server_hello.extensions.key_share";
                sh.selected_group = Some(e.u16(F)?);
                if !hrr {
                    e.vec16(F)?;
                }
                F
            }
            EXT_PRE_SHARED_KEY => {
                const F: &str = "server_hello.extensions.pre_shared_key";
                sh.selected_psk_identity = Some(e.u16(F)?);
                F
            }
            _ => continue,
        };
        e.end(field)?;
    }
    Ok((sh, hrr))
}

fn certificate(body: &[u8]) -> Result<Vec<Result<CertSummary, Error>>, Error> {
    const F: &str = "certificate.certificate_list";
    let mut r = Reader(body);
    let mut list = Reader(r.vec24(F)?);
    r.end(F)?;
    let mut out = Vec::new();
    while !list.is_empty() {
        out.push(CertSummary::from_der(list.vec24(F)?));
    }
    Ok(out)
}

/// The key exchange parameters decide the layout, and the cipher suite that names the
/// key exchange is not needed: each layout must use the whole message.
fn server_key_exchange(body: &[u8]) -> Result<ServerKeyExchange, Error> {
    const F: &str = "server_key_exchange";
    let signature = |mut r: Reader| {
        let mut with_alg = r;
        if let (Ok(alg), Ok(_)) = (with_alg.u16(F), with_alg.vec16(F))
            && with_alg.is_empty()
        {
            return Some(Some(alg));
        }
        (r.vec16(F).is_ok() && r.is_empty()).then_some(None)
    };
    let mut ecdhe = Reader(body);
    if ecdhe.u8(F) == Ok(3)
        && let Ok(curve) = ecdhe.u16(F)
        && ecdhe.vec8(F).is_ok()
        && let Some(alg) = signature(ecdhe)
    {
        return Ok(ServerKeyExchange {
            named_curve: Some(curve),
            signature_algorithm: alg,
        });
    }
    let mut dhe = Reader(body);
    for _ in 0..3 {
        dhe.vec16(F)?;
    }
    signature(dhe)
        .map(|alg| ServerKeyExchange {
            named_curve: None,
            signature_algorithm: alg,
        })
        .ok_or(Error::Invalid(F))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grease_values() {
        assert!(grease(0x0a0a) && grease(0xfafa) && grease(0x3a3a));
        assert!(!grease(0x0a1a) && !grease(0x11ec) && !grease(0x001d));
    }

    #[test]
    fn server_key_exchange_layouts() {
        let ecdhe = [3, 0x00, 0x1d, 2, 0xaa, 0xbb, 0x08, 0x04, 0, 1, 0xcc];
        assert_eq!(
            server_key_exchange(&ecdhe),
            Ok(ServerKeyExchange {
                named_curve: Some(0x001d),
                signature_algorithm: Some(0x0804)
            })
        );
        let dhe = [0, 1, 7, 0, 1, 2, 0, 1, 5, 0x04, 0x01, 0, 0];
        assert_eq!(
            server_key_exchange(&dhe),
            Ok(ServerKeyExchange {
                named_curve: None,
                signature_algorithm: Some(0x0401)
            })
        );
        assert!(server_key_exchange(&ecdhe[..ecdhe.len() - 1]).is_err());
    }

    fn vec16(b: &[u8]) -> Vec<u8> {
        [&(b.len() as u16).to_be_bytes()[..], b].concat()
    }

    /// A ClientHello message with the given extensions block.
    fn client_hello_msg(exts: &[u8]) -> Vec<u8> {
        let body = [
            &[3, 3][..],
            &[0; 32],
            &[0],
            &vec16(&[0x13, 0x01]),
            &[1, 0],
            &vec16(exts),
        ]
        .concat();
        [&[1, 0][..], &(body.len() as u16).to_be_bytes(), &body].concat()
    }

    fn ext(ty: u16, data: &[u8]) -> Vec<u8> {
        [&ty.to_be_bytes()[..], &vec16(data)].concat()
    }

    #[test]
    fn grease_is_removed_from_every_list() {
        let exts = [
            ext(EXT_SUPPORTED_GROUPS, &vec16(&[0x0a, 0x0a, 0x11, 0xec])),
            ext(
                EXT_KEY_SHARE,
                &vec16(&[0x1a, 0x1a, 0, 1, 0, 0x11, 0xec, 0, 1, 0]),
            ),
            ext(EXT_SUPPORTED_VERSIONS, &[4, 0x2a, 0x2a, 3, 4]),
            ext(EXT_PSK_KEY_EXCHANGE_MODES, &[2, 0x0b, 1]),
            ext(EXT_ALPN, &vec16(&[2, 0x3a, 0x3a, 2, b'h', b'2'])),
            ext(EXT_SIGNATURE_ALGORITHMS, &vec16(&[0x4a, 0x4a, 0x09, 0x05])),
            ext(0xdada, &[]),
        ]
        .concat();
        let hs = from_messages(&client_hello_msg(&exts), &[]);
        assert_eq!(hs.client_error, None);
        let ch = &hs.client_hellos[0];
        assert_eq!(ch.supported_groups, [0x11ec]);
        assert_eq!(ch.key_share_groups, [0x11ec]);
        assert_eq!(ch.supported_versions, [0x0304]);
        assert_eq!(ch.psk_key_exchange_modes, [1]);
        assert_eq!(ch.alpn, [b"h2".to_vec()]);
        assert_eq!(ch.signature_algorithms, [0x0905]);
    }

    #[test]
    fn errors_name_the_field() {
        let short_key = ext(EXT_KEY_SHARE, &vec16(&[0, 0x1d, 0, 4, 0xaa]));
        let hs = from_messages(&client_hello_msg(&short_key), &[]);
        assert_eq!(
            hs.client_error,
            Some(Error::Truncated("client_hello.extensions.key_share"))
        );
        let odd = ext(EXT_SUPPORTED_GROUPS, &vec16(&[0, 0x1d, 0]));
        let hs = from_messages(&client_hello_msg(&odd), &[]);
        assert_eq!(
            hs.client_error,
            Some(Error::Truncated("client_hello.extensions.supported_groups"))
        );
        let hs = from_records(&[0x16, 0x02, 0x00, 0, 1, 0], &[0x17, 3, 3, 0, 0]);
        assert_eq!(
            hs.client_error,
            Some(Error::Invalid("record.legacy_record_version"))
        );
        assert_eq!(hs.server_error, None);
        // Many groups and extensions have no limit.
        let groups: Vec<u8> = (0..5000u16).flat_map(|g| g.to_be_bytes()).collect();
        let many = [
            ext(EXT_SUPPORTED_GROUPS, &vec16(&groups)),
            ext(0x7777, &[]).repeat(4000),
        ]
        .concat();
        let hs = from_messages(&client_hello_msg(&many), &[]);
        assert_eq!(
            hs.client_hellos[0].supported_groups.len(),
            4999,
            "0x0a0a is GREASE"
        );
    }
}
