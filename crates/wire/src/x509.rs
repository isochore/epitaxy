// SPDX-License-Identifier: Apache-2.0

//! X.509 certificate summaries (RFC 5280) for the wire tier
//! and for the certificates that the CBOM engine reads from the Kubernetes API.
//!
//! The parser reads DER and accepts any algorithm OID, so ML-DSA, SLH-DSA and
//! composite certificates parse like the others. It does not verify signatures.

use crate::Error;
use crate::buf::Reader;
use base64::Engine;
use registry::Algorithm;
use std::fmt::Write;
use std::net::IpAddr;

const BOOLEAN: u8 = 0x01;
const INTEGER: u8 = 0x02;
const BIT_STRING: u8 = 0x03;
const OCTET_STRING: u8 = 0x04;
const OID: u8 = 0x06;
const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;
const UTC_TIME: u8 = 0x17;
const GENERALIZED_TIME: u8 = 0x18;

const EXT_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
const EXT_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
const EXT_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];

/// Subject alternative names kept per certificate.
pub const MAX_ALT_NAMES: usize = 8;
/// A longer subject alternative name is left out, because a cut name is a wrong name.
pub const MAX_ALT_NAME_BYTES: usize = 256;

/// KeyUsage named bits that RFC 10073 section 5.2 forbids for composite ML-DSA keys:
/// keyEncipherment (2), dataEncipherment (3), keyAgreement (4), encipherOnly (7)
/// and decipherOnly (8).
pub const COMPOSITE_FORBIDDEN: u16 = 0x19C;
/// One of these bits must be set: digitalSignature (0), nonRepudiation (1),
/// keyCertSign (5) and cRLSign (6).
pub const COMPOSITE_REQUIRED: u16 = 0x63;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertSummary {
    /// The serial number INTEGER content, big-endian.
    pub serial: Vec<u8>,
    /// RFC 4514 string.
    pub subject: String,
    pub issuer: String,
    /// Unix seconds, UTC.
    pub not_before: i64,
    pub not_after: i64,
    pub signature_algorithm_oid: String,
    pub public_key_algorithm_oid: String,
    /// The namedCurve parameter of an elliptic curve key.
    pub public_key_curve_oid: Option<String>,
    pub rsa_modulus_bits: Option<u32>,
    /// KeyUsage with named bit n of RFC 5280 at `1 << n`, as Go `x509.KeyUsage`.
    /// `None` when the extension is absent.
    pub key_usage: Option<u16>,
    /// BasicConstraints cA.
    pub is_ca: bool,
    /// `DNS:`, `URI:` and `IP:` subject alternative names in certificate order, at most
    /// [`MAX_ALT_NAMES`]. Email addresses and other name types are left out.
    pub alt_names: Vec<String>,
    /// SHA-256 over the whole DER certificate.
    pub sha256: [u8; 32],
}

/// A composite ML-DSA KeyUsage violation of RFC 10073 section 5.2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyUsageError {
    /// The forbidden bits that are set, as in [`CertSummary::key_usage`].
    Forbidden(u16),
    /// None of the bits in [`COMPOSITE_REQUIRED`] is set.
    NoSignatureBit,
}

impl CertSummary {
    /// Parses one DER certificate. Bytes after the certificate are an error.
    pub fn from_der(der: &[u8]) -> Result<Self, Error> {
        let mut outer = Reader(der);
        let mut cert = Reader(expect(&mut outer, SEQUENCE, "x509.certificate")?);
        outer.end("x509.certificate")?;
        let mut tbs = Reader(expect(&mut cert, SEQUENCE, "x509.tbs_certificate")?);
        let (signature_algorithm_oid, _) = algorithm(&mut cert, "x509.signature_algorithm")?;
        expect(&mut cert, BIT_STRING, "x509.signature_value")?;

        if tbs.0.first() == Some(&0xa0) {
            expect(&mut tbs, 0xa0, "x509.version")?;
        }
        let serial = expect(&mut tbs, INTEGER, "x509.serial_number")?.to_vec();
        algorithm(&mut tbs, "x509.signature")?;
        let issuer = name(expect(&mut tbs, SEQUENCE, "x509.issuer")?)?;
        let mut validity = Reader(expect(&mut tbs, SEQUENCE, "x509.validity")?);
        let not_before = time(&mut validity, "x509.validity.not_before")?;
        let not_after = time(&mut validity, "x509.validity.not_after")?;
        let subject = name(expect(&mut tbs, SEQUENCE, "x509.subject")?)?;
        let mut spki = Reader(expect(&mut tbs, SEQUENCE, "x509.subject_public_key_info")?);
        let (public_key_algorithm_oid, params) = algorithm(&mut spki, "x509.spki.algorithm")?;
        let key = bit_string(expect(
            &mut spki,
            BIT_STRING,
            "x509.spki.subject_public_key",
        )?)?;
        let family = registry::x509_oid(&public_key_algorithm_oid).map(|x| &*x.key_family);
        let public_key_curve_oid = match (family, params) {
            (Some("ECDSA"), Some((OID, p))) => Some(oid(p, "x509.spki.named_curve")?),
            _ => None,
        };
        let rsa_modulus_bits = match family {
            Some("RSA") => Some(rsa_bits(key)?),
            _ => None,
        };

        let mut s = CertSummary {
            serial,
            subject,
            issuer,
            not_before,
            not_after,
            signature_algorithm_oid,
            public_key_algorithm_oid,
            public_key_curve_oid,
            rsa_modulus_bits,
            key_usage: None,
            is_ca: false,
            alt_names: Vec::new(),
            sha256: [0; 32],
        };
        s.sha256
            .copy_from_slice(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, der).as_ref());

        while matches!(tbs.0.first(), Some(0x81 | 0x82)) {
            tlv(&mut tbs, "x509.unique_id")?;
        }
        if tbs.0.first() == Some(&0xa3) {
            let mut wrapper = Reader(expect(&mut tbs, 0xa3, "x509.extensions")?);
            let mut exts = Reader(expect(&mut wrapper, SEQUENCE, "x509.extensions")?);
            while !exts.is_empty() {
                let mut ext = Reader(expect(&mut exts, SEQUENCE, "x509.extension")?);
                let id = expect(&mut ext, OID, "x509.extension.id")?;
                if ext.0.first() == Some(&BOOLEAN) {
                    tlv(&mut ext, "x509.extension.critical")?;
                }
                let mut value = Reader(expect(&mut ext, OCTET_STRING, "x509.extension.value")?);
                match id {
                    EXT_KEY_USAGE => {
                        const F: &str = "x509.extension.key_usage";
                        s.key_usage =
                            Some(key_usage(bit_string(expect(&mut value, BIT_STRING, F)?)?));
                    }
                    EXT_BASIC_CONSTRAINTS => {
                        const F: &str = "x509.extension.basic_constraints";
                        let mut bc = Reader(expect(&mut value, SEQUENCE, F)?);
                        if bc.0.first() == Some(&BOOLEAN) {
                            s.is_ca = expect(&mut bc, BOOLEAN, F)? != [0];
                        }
                    }
                    EXT_SUBJECT_ALT_NAME => {
                        const F: &str = "x509.extension.subject_alt_name";
                        let mut names = Reader(expect(&mut value, SEQUENCE, F)?);
                        while !names.is_empty() && s.alt_names.len() < MAX_ALT_NAMES {
                            let (tag, v) = tlv(&mut names, F)?;
                            s.alt_names.extend(alt_name(tag, v));
                        }
                    }
                    _ => {}
                }
            }
        }
        Ok(s)
    }

    /// A name for people: the common name, else the first subject alternative name without its
    /// type, else the whole subject. Empty when the certificate names nothing.
    pub fn display_name(&self) -> &str {
        self.subject
            .split(',')
            .find_map(|rdn| rdn.strip_prefix("CN=").filter(|cn| !cn.is_empty()))
            .or_else(|| Some(self.alt_names.first()?.split_once(':')?.1))
            .unwrap_or(&self.subject)
    }

    /// The registry algorithm of the public key: by SPKI OID (ML-DSA, SLH-DSA,
    /// composite, EdDSA), by named curve (ECDSA) or by modulus size (RSA).
    pub fn key_algorithm(&self) -> Option<&'static Algorithm> {
        registry::algorithm_by_oid(&self.public_key_algorithm_oid)
            .or_else(|| {
                self.public_key_curve_oid
                    .as_deref()
                    .and_then(registry::algorithm_by_curve_oid)
            })
            .or_else(|| self.rsa_modulus_bits.and_then(registry::rsa))
    }

    /// The KeyUsage rules of RFC 10073 section 5.2 for a composite ML-DSA key. Other keys and certificates without KeyUsage pass.
    pub fn check_composite_key_usage(&self) -> Result<(), KeyUsageError> {
        let composite = registry::algorithm_by_oid(&self.public_key_algorithm_oid)
            .is_some_and(|a| a.sunset_class.as_deref() == Some("CompositeMLDSA"));
        match self.key_usage {
            Some(ku) if composite && ku & COMPOSITE_FORBIDDEN != 0 => {
                Err(KeyUsageError::Forbidden(ku & COMPOSITE_FORBIDDEN))
            }
            Some(ku) if composite && ku & COMPOSITE_REQUIRED == 0 => {
                Err(KeyUsageError::NoSignatureBit)
            }
            _ => Ok(()),
        }
    }
}

/// Parses every `CERTIFICATE` block of a PEM bundle in order. Other blocks are skipped.
pub fn from_pem(pem: &[u8]) -> Vec<Result<CertSummary, Error>> {
    let mut out = Vec::new();
    let mut block: Option<Vec<u8>> = None;
    for line in pem.split(|&c| c == b'\n').map(<[u8]>::trim_ascii) {
        match line {
            b"-----BEGIN CERTIFICATE-----" => block = Some(Vec::new()),
            b"-----END CERTIFICATE-----" => {
                if let Some(b64) = block.take() {
                    out.push(
                        base64::engine::general_purpose::STANDARD
                            .decode(b64)
                            .map_err(|_| Error::Invalid("pem.base64"))
                            .and_then(|der| CertSummary::from_der(&der)),
                    );
                }
            }
            _ => {
                if let Some(b64) = &mut block {
                    b64.extend_from_slice(line);
                }
            }
        }
    }
    out
}

type Tlv<'a> = (u8, &'a [u8]);

fn tlv<'a>(r: &mut Reader<'a>, field: &'static str) -> Result<Tlv<'a>, Error> {
    let tag = r.u8(field)?;
    if tag & 0x1f == 0x1f {
        return Err(Error::Invalid(field));
    }
    let len = match r.u8(field)? {
        n @ 0..=0x7f => usize::from(n),
        n @ 0x81..=0x84 => {
            let mut len = 0usize;
            for &b in r.take(usize::from(n & 0x7f), field)? {
                len = len << 8 | usize::from(b);
            }
            len
        }
        _ => return Err(Error::Invalid(field)),
    };
    Ok((tag, r.take(len, field)?))
}

fn expect<'a>(r: &mut Reader<'a>, tag: u8, field: &'static str) -> Result<&'a [u8], Error> {
    match tlv(r, field)? {
        (t, v) if t == tag => Ok(v),
        _ => Err(Error::Invalid(field)),
    }
}

/// An AlgorithmIdentifier: the OID and the parameters TLV, if any.
fn algorithm<'a>(
    r: &mut Reader<'a>,
    field: &'static str,
) -> Result<(String, Option<Tlv<'a>>), Error> {
    let mut seq = Reader(expect(r, SEQUENCE, field)?);
    let id = oid(expect(&mut seq, OID, field)?, field)?;
    let params = if seq.is_empty() {
        None
    } else {
        Some(tlv(&mut seq, field)?)
    };
    Ok((id, params))
}

fn oid(b: &[u8], field: &'static str) -> Result<String, Error> {
    if b.last().is_none_or(|&x| x & 0x80 != 0) {
        return Err(Error::Invalid(field));
    }
    let mut out = String::new();
    let mut arc = 0u64;
    for &x in b {
        if arc > u64::MAX >> 7 {
            return Err(Error::Invalid(field));
        }
        arc = arc << 7 | u64::from(x & 0x7f);
        if x & 0x80 == 0 {
            if out.is_empty() {
                let first = arc.min(80) / 40;
                let _ = write!(out, "{first}.{}", arc - first * 40);
            } else {
                let _ = write!(out, ".{arc}");
            }
            arc = 0;
        }
    }
    Ok(out)
}

/// Returns the bits of a BIT STRING without the unused-bits octet.
fn bit_string(b: &[u8]) -> Result<&[u8], Error> {
    match b {
        [unused, rest @ ..] if *unused < 8 && (*unused == 0 || !rest.is_empty()) => Ok(rest),
        _ => Err(Error::Invalid("x509.bit_string")),
    }
}

/// In DER, named bit 0 is the most significant bit of the first octet.
fn key_usage(bits: &[u8]) -> u16 {
    (0..9u16)
        .filter(|&n| {
            bits.get(usize::from(n / 8))
                .is_some_and(|o| o & (0x80 >> (n % 8)) != 0)
        })
        .fold(0, |ku, n| ku | 1 << n)
}

fn rsa_bits(key: &[u8]) -> Result<u32, Error> {
    const F: &str = "x509.spki.rsa_public_key";
    let mut r = Reader(key);
    let mut seq = Reader(expect(&mut r, SEQUENCE, F)?);
    let n = expect(&mut seq, INTEGER, F)?;
    let n = &n[n.iter().position(|&b| b != 0).ok_or(Error::Invalid(F))?..];
    let bits = (n.len() - 1) * 8 + (8 - n[0].leading_zeros() as usize);
    u32::try_from(bits).map_err(|_| Error::Invalid(F))
}

fn time(r: &mut Reader, field: &'static str) -> Result<i64, Error> {
    let (tag, v) = tlv(r, field)?;
    if !v
        .iter()
        .take(v.len().saturating_sub(1))
        .all(u8::is_ascii_digit)
        || v.last() != Some(&b'Z')
    {
        return Err(Error::Invalid(field));
    }
    let num = |s: &[u8]| s.iter().fold(0i64, |n, d| n * 10 + i64::from(d - b'0'));
    let (year, rest) = match (tag, v.len()) {
        (UTC_TIME, 13) => match num(&v[..2]) {
            y @ 0..50 => (2000 + y, &v[2..]),
            y => (1900 + y, &v[2..]),
        },
        (GENERALIZED_TIME, 15) => (num(&v[..4]), &v[4..]),
        _ => return Err(Error::Invalid(field)),
    };
    let [mon, day, h, min, sec] = [0, 2, 4, 6, 8].map(|i| num(&rest[i..i + 2]));
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_in_month = [
        31,
        28 + i64::from(leap),
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if !(1..=12).contains(&mon)
        || !(1..=days_in_month[(mon - 1) as usize]).contains(&day)
        || h > 23
        || min > 59
        || sec > 59
    {
        return Err(Error::Invalid(field));
    }
    // Days from 1970-01-01 to the date in the proleptic Gregorian calendar.
    let y = if mon <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (mon + if mon > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let days = era * 146097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719468;
    Ok(days * 86400 + h * 3600 + min * 60 + sec)
}

/// An RFC 4514 string: RDNs last to first, multi-valued RDNs joined with `+`.
fn name(b: &[u8]) -> Result<String, Error> {
    const F: &str = "x509.name";
    let mut rdns = Vec::new();
    let mut r = Reader(b);
    while !r.is_empty() {
        let mut set = Reader(expect(&mut r, SET, F)?);
        let mut rdn = String::new();
        while !set.is_empty() {
            let mut atv = Reader(expect(&mut set, SEQUENCE, F)?);
            let ty = expect(&mut atv, OID, F)?;
            let before = atv.0;
            let (tag, value) = tlv(&mut atv, F)?;
            let raw = &before[..before.len() - atv.0.len()];
            if !rdn.is_empty() {
                rdn.push('+');
            }
            match attribute_name(ty) {
                Some(n) => rdn.push_str(n),
                None => rdn.push_str(&oid(ty, F)?),
            }
            rdn.push('=');
            match string(tag, value) {
                Some(s) => escape(&s, &mut rdn),
                None => {
                    rdn.push('#');
                    for b in raw {
                        let _ = write!(rdn, "{b:02x}");
                    }
                }
            }
        }
        rdns.push(rdn);
    }
    rdns.reverse();
    Ok(rdns.join(","))
}

/// A dNSName, uniformResourceIdentifier or iPAddress of RFC 5280 section 4.2.1.6.
fn alt_name(tag: u8, v: &[u8]) -> Option<String> {
    let text = || {
        (!v.is_empty() && v.len() <= MAX_ALT_NAME_BYTES && v.iter().all(u8::is_ascii_graphic))
            .then(|| String::from_utf8_lossy(v))
    };
    match tag {
        0x82 => Some(format!("DNS:{}", text()?)),
        0x86 => Some(format!("URI:{}", text()?)),
        0x87 => {
            let ip: IpAddr = match v.len() {
                4 => <[u8; 4]>::try_from(v).ok()?.into(),
                16 => <[u8; 16]>::try_from(v).ok()?.into(),
                _ => return None,
            };
            Some(format!("IP:{ip}"))
        }
        _ => None,
    }
}

/// The short names of RFC 4514 section 3.
fn attribute_name(oid: &[u8]) -> Option<&'static str> {
    Some(match oid {
        [0x55, 0x04, 0x03] => "CN",
        [0x55, 0x04, 0x06] => "C",
        [0x55, 0x04, 0x07] => "L",
        [0x55, 0x04, 0x08] => "ST",
        [0x55, 0x04, 0x09] => "STREET",
        [0x55, 0x04, 0x0a] => "O",
        [0x55, 0x04, 0x0b] => "OU",
        [0x09, 0x92, 0x26, 0x89, 0x93, 0xf2, 0x2c, 0x64, 0x01, 0x19] => "DC",
        [0x09, 0x92, 0x26, 0x89, 0x93, 0xf2, 0x2c, 0x64, 0x01, 0x01] => "UID",
        _ => return None,
    })
}

/// Decodes the directory string types. Other types print as hex.
fn string(tag: u8, v: &[u8]) -> Option<String> {
    match tag {
        0x0c => String::from_utf8(v.to_vec()).ok(),
        0x12 | 0x13 | 0x16 | 0x1a if v.is_ascii() => {
            Some(v.iter().map(|&b| char::from(b)).collect())
        }
        0x14 => Some(v.iter().map(|&b| char::from(b)).collect()),
        0x1e if v.len().is_multiple_of(2) => {
            char::decode_utf16(v.as_chunks().0.iter().map(|&c| u16::from_be_bytes(c)))
                .collect::<Result<_, _>>()
                .ok()
        }
        0x1c if v.len().is_multiple_of(4) => v
            .as_chunks()
            .0
            .iter()
            .map(|&c| char::from_u32(u32::from_be_bytes(c)))
            .collect(),
        _ => None,
    }
}

fn escape(s: &str, out: &mut String) {
    let last = s.chars().count().saturating_sub(1);
    for (i, c) in s.chars().enumerate() {
        match c {
            '\0' => out.push_str("\\00"),
            ',' | '+' | '"' | '\\' | '<' | '>' | ';' => {
                out.push('\\');
                out.push(c);
            }
            '#' | ' ' if i == 0 => {
                out.push('\\');
                out.push(c);
            }
            ' ' if i == last => out.push_str("\\ "),
            _ => out.push(c),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oid_arcs() {
        assert_eq!(
            oid(&[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12], "f").as_deref(),
            Ok("2.16.840.1.101.3.4.3.18")
        );
        assert_eq!(oid(&[0x2b, 0x06, 0x01], "f").as_deref(), Ok("1.3.6.1"));
        assert_eq!(oid(&[0x88, 0x37], "f").as_deref(), Ok("2.999"));
        assert!(oid(&[0x2b, 0x86], "f").is_err());
        assert!(oid(&[0xff; 12], "f").is_err());
    }

    #[test]
    fn times() {
        let t = |tag, s: &str| {
            time(
                &mut Reader(&[&[tag, s.len() as u8], s.as_bytes()].concat()),
                "f",
            )
        };
        assert_eq!(t(UTC_TIME, "700101000000Z"), Ok(0));
        assert_eq!(t(UTC_TIME, "491231235959Z"), Ok(2524607999));
        assert_eq!(t(GENERALIZED_TIME, "20240229120000Z"), Ok(1709208000));
        assert!(t(GENERALIZED_TIME, "20230229120000Z").is_err());
        assert!(t(UTC_TIME, "7001010000000").is_err());
    }

    #[test]
    fn key_usage_der_positions() {
        assert_eq!(key_usage(&[0x80]), 1 << 0);
        assert_eq!(key_usage(&[0x20]), 1 << 2);
        assert_eq!(key_usage(&[0x01]), 1 << 7);
        assert_eq!(key_usage(&[0x00, 0x80]), 1 << 8);
        assert_eq!(key_usage(&[0x86]), 1 | 1 << 5 | 1 << 6);
    }

    #[test]
    fn alt_names() {
        assert_eq!(alt_name(0x82, b"a.svc").as_deref(), Some("DNS:a.svc"));
        assert_eq!(
            alt_name(0x86, b"spiffe://d/ns/a").as_deref(),
            Some("URI:spiffe://d/ns/a")
        );
        assert_eq!(
            alt_name(0x87, &[192, 0, 2, 1]).as_deref(),
            Some("IP:192.0.2.1")
        );
        assert_eq!(alt_name(0x87, &[0; 16]).as_deref(), Some("IP:::"));
        for (tag, v) in [
            (0x81, &b"user@example.com"[..]),
            (0x82, b""),
            (0x82, b"a\nb"),
            (0x82, "\u{e9}.svc".as_bytes()),
            (0x82, &[b'a'; MAX_ALT_NAME_BYTES + 1]),
            (0x87, &[1, 2, 3]),
        ] {
            assert_eq!(alt_name(tag, v), None, "{tag:#x} {v:?}");
        }
    }

    #[test]
    fn escaping() {
        let mut s = String::new();
        escape("#a,b+ ", &mut s);
        assert_eq!(s, "\\#a\\,b\\+\\ ");
    }
}
