// SPDX-License-Identifier: Apache-2.0

//! A Merkle Tree certificate relying party (draft-ietf-plants-merkle-tree-certs-09 section 7).
//! The trust bundle gives the MTC CA certificates (section 5.5) and one landmark certificate per
//! active landmark (README "Trust bundle file layout"). The relying party checks each landmark
//! certificate itself: the CA cosignature of its checkpoint and a subtree consistency proof per
//! landmark subtree (section 7.4). It accepts the CA cosigner as its only required cosigner
//! (section 7.3).

use std::collections::HashMap;
use std::path::Path;
use std::time::SystemTime;

use aws_lc_rs::digest::{Context, SHA256};
use aws_lc_rs::signature::{ML_DSA_44, UnparsedPublicKey};
use serde_json::{Value, json};
use x509_parser::prelude::{FromDer, GeneralName, ParsedExtension, X509Certificate};

use crate::composite::der;
use crate::pem;

const OID_MTC_CA: &str = "1.3.6.1.5.5.7.1.38";
const OID_LANDMARK: &str = "1.3.6.1.4.1.32473.1.1";
const OID_CA_CERTIFICATE: &str = "1.3.6.1.4.1.32473.1.3";
const OID_MTC_PROOF: &str = "1.3.6.1.5.5.7.6.67";
const OID_ML_DSA_44: &str = "2.16.840.1.101.3.4.3.17";
const MAX_INDEX: u64 = (1 << 48) - 1;

type Hash = [u8; 32];

fn sha256(parts: &[&[u8]]) -> Hash {
    let mut c = Context::new(&SHA256);
    for p in parts {
        c.update(p);
    }
    c.finish().as_ref().try_into().expect("SHA-256 is 32 bytes")
}

fn node(l: &[u8], r: &[u8]) -> Hash {
    sha256(&[&[1], l, r])
}

fn valid_subtree(start: u64, end: u64) -> bool {
    if start > end {
        return false;
    }
    let size = end - start;
    if size > 1 << 63 {
        return start == 0;
    }
    start & (size.next_power_of_two() - 1) == 0
}

/// Section 4.3.2.
fn evaluate_inclusion(proof: &[u8], index: u64, entry: Hash, start: u64, end: u64) -> Option<Hash> {
    if !valid_subtree(start, end)
        || index < start
        || index >= end
        || !proof.len().is_multiple_of(32)
    {
        return None;
    }
    let (mut fn_, mut sn, mut r) = (index - start, end - start - 1, entry);
    for p in proof.chunks(32) {
        if sn == 0 {
            return None;
        }
        if fn_ & 1 == 1 || fn_ == sn {
            r = node(p, &r);
            while fn_ & 1 == 0 {
                (fn_, sn) = (fn_ >> 1, sn >> 1);
            }
        } else {
            r = node(&r, p);
        }
        (fn_, sn) = (fn_ >> 1, sn >> 1);
    }
    (sn == 0).then_some(r)
}

/// Section 4.4.3.
fn verify_consistency(
    n: u64,
    start: u64,
    end: u64,
    mut proof: &[u8],
    node_hash: Hash,
    root: Hash,
) -> bool {
    if !valid_subtree(start, end) || end > n || !proof.len().is_multiple_of(32) {
        return false;
    }
    if start == end {
        return proof.is_empty() && node_hash == sha256(&[]);
    }
    let (mut fn_, mut sn, mut tn) = (start, end - 1, n - 1);
    if sn == tn {
        while fn_ != sn {
            (fn_, sn, tn) = (fn_ >> 1, sn >> 1, tn >> 1);
        }
    } else {
        while fn_ != sn && sn & 1 == 1 {
            (fn_, sn, tn) = (fn_ >> 1, sn >> 1, tn >> 1);
        }
    }
    let (mut fr, mut sr) = if fn_ == sn {
        (node_hash, node_hash)
    } else {
        let Some((first, rest)) = proof.split_first_chunk::<32>() else {
            return false;
        };
        proof = rest;
        (*first, *first)
    };
    for c in proof.chunks(32) {
        if tn == 0 {
            return false;
        }
        if sn & 1 == 1 || sn == tn {
            if fn_ < sn {
                fr = node(c, &fr);
            }
            sr = node(c, &sr);
            while sn & 1 == 0 {
                (fn_, sn, tn) = (fn_ >> 1, sn >> 1, tn >> 1);
            }
        } else {
            sr = node(&sr, c);
        }
        (fn_, sn, tn) = (fn_ >> 1, sn >> 1, tn >> 1);
    }
    tn == 0 && fr == node_hash && sr == root
}

/// A trust anchor ID with more components appended.
fn child(id: &[u8], components: &[u64]) -> Vec<u8> {
    let mut out = id.to_vec();
    for &c in components {
        let mut digits = vec![(c & 0x7f) as u8];
        let mut v = c >> 7;
        while v > 0 {
            digits.push(0x80 | (v & 0x7f) as u8);
            v >>= 7;
        }
        out.extend(digits.iter().rev());
    }
    out
}

/// CosignedSubtree (section 5.3.1).
fn cosigned_subtree(
    cosigner: &[u8],
    log_id: &[u8],
    timestamp: u64,
    start: u64,
    end: u64,
    hash: &Hash,
) -> Vec<u8> {
    let mut b = b"subtree/v1\n\0".to_vec();
    for (i, id) in [cosigner, log_id].into_iter().enumerate() {
        let name = format!("oid/1.3.6.1.4.1.{}", pem::dotted(id));
        b.push(name.len() as u8);
        b.extend_from_slice(name.as_bytes());
        if i == 0 {
            b.extend_from_slice(&timestamp.to_be_bytes());
        }
    }
    b.extend_from_slice(&start.to_be_bytes());
    b.extend_from_slice(&end.to_be_bytes());
    b.extend_from_slice(hash);
    b
}

/// A non-negative DER INTEGER of at most 64 bits.
fn uint(content: &[u8]) -> Option<u64> {
    let c = match content {
        [0, rest @ ..] if !rest.is_empty() => rest,
        [b, ..] if b & 0x80 != 0 => return None,
        c => c,
    };
    (c.len() <= 8 && !c.is_empty()).then(|| c.iter().fold(0, |v, &b| v << 8 | u64::from(b)))
}

fn read_uint(input: &[u8]) -> Option<(u64, &[u8])> {
    let (c, rest) = der::read(input, 0x02)?;
    Some((uint(c)?, rest))
}

fn unix(t: SystemTime) -> i64 {
    t.duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// Replaces each carrier certificate of a trust bundle with the section 5.5 CA certificate in its
/// extension (README "Trust bundle file layout").
pub fn expand(bundle: &[Vec<u8>]) -> Result<Vec<Vec<u8>>, String> {
    bundle
        .iter()
        .map(|d| {
            let (_, c) = X509Certificate::from_der(d).map_err(|e| e.to_string())?;
            Ok(c.extensions()
                .iter()
                .find(|e| e.oid.to_id_string() == OID_CA_CERTIFICATE)
                .map_or_else(|| d.clone(), |e| e.value.to_vec()))
        })
        .collect()
}

/// Whether the signature algorithm of a certificate is id-alg-mtcProof.
pub fn is_merkle_tree(cert: &[u8]) -> bool {
    X509Certificate::from_der(cert)
        .is_ok_and(|(_, c)| c.signature_algorithm.algorithm.to_id_string() == OID_MTC_PROOF)
}

struct Ca {
    id: Vec<u8>,
    name: Vec<u8>,
    cosigner: Vec<u8>,
    min_serial: u64,
    max_serial: u64,
    subtrees: HashMap<(u64, u64, u64), Hash>,
    latest: HashMap<u64, u64>,
}

pub struct RelyingParty {
    cas: Vec<Ca>,
    pub rejected: Vec<String>,
}

impl RelyingParty {
    /// Reads the CA and landmark certificates of a trust bundle. It ignores other certificates
    /// and expired landmarks, and records the landmark certificates that fail a check.
    pub fn new(bundle: &[Vec<u8>], now: SystemTime) -> Result<Self, String> {
        let mut rp = Self {
            cas: Vec::new(),
            rejected: Vec::new(),
        };
        let bundle = expand(bundle)?;
        let certs = bundle
            .iter()
            .map(|d| {
                X509Certificate::from_der(d)
                    .map(|(_, c)| c)
                    .map_err(|e| e.to_string())
            })
            .collect::<Result<Vec<_>, _>>()?;
        for c in &certs {
            if let Some(e) = c
                .extensions()
                .iter()
                .find(|e| e.oid.to_id_string() == OID_MTC_CA)
            {
                rp.cas.push(parse_ca(c, e.critical, e.value)?);
            }
        }
        for c in &certs {
            if let Some(e) = c
                .extensions()
                .iter()
                .find(|e| e.oid.to_id_string() == OID_LANDMARK)
                && unix(now) < c.validity().not_after.timestamp()
                && let Err(e) = rp.add_landmark(e.value)
            {
                rp.rejected.push(e);
            }
        }
        Ok(rp)
    }

    fn add_landmark(&mut self, value: &[u8]) -> Result<(), String> {
        let bad = || "invalid landmark extension".to_owned();
        let (rec, rest) = der::read(value, 0x30).ok_or_else(bad)?;
        let (ca_id, r) = der::read(rec, 0x04).ok_or_else(bad)?;
        let ca = self
            .cas
            .iter_mut()
            .find(|ca| ca.id == ca_id)
            .ok_or("a landmark of an unknown CA")?;
        let (log, r) = read_uint(r).ok_or_else(bad)?;
        let (landmark, r) = read_uint(r).ok_or_else(bad)?;
        let (n, r) = read_uint(r).ok_or_else(bad)?;
        let (root, r) = der::read(r, 0x04).ok_or_else(bad)?;
        let (timestamp, r) = read_uint(r).ok_or_else(bad)?;
        let (cosignature, r) = der::read(r, 0x04).ok_or_else(bad)?;
        let (mut subtrees, r) = der::read(r, 0x30).ok_or_else(bad)?;
        let root: Hash = root.try_into().map_err(|_| bad())?;
        if !rest.is_empty() || !r.is_empty() || log == 0 || landmark == 0 || timestamp == 0 {
            return Err(bad());
        }
        let msg = cosigned_subtree(&ca.id, &child(&ca.id, &[0, log]), timestamp, 0, n, &root);
        UnparsedPublicKey::new(&ML_DSA_44, &ca.cosigner)
            .verify(&msg, cosignature)
            .map_err(|_| {
                format!("landmark {landmark}: the checkpoint cosignature does not verify")
            })?;
        let mut found = Vec::new();
        while !subtrees.is_empty() {
            let (s, rest) = der::read(subtrees, 0x30).ok_or_else(bad)?;
            subtrees = rest;
            let (start, s) = read_uint(s).ok_or_else(bad)?;
            let (end, s) = read_uint(s).ok_or_else(bad)?;
            let (hash, s) = der::read(s, 0x04).ok_or_else(bad)?;
            let (proof, s) = der::read(s, 0x04).ok_or_else(bad)?;
            let hash: Hash = hash.try_into().map_err(|_| bad())?;
            if !s.is_empty() || !verify_consistency(n, start, end, proof, hash, root) {
                return Err(format!(
                    "landmark {landmark}: subtree [{start}, {end}) is not consistent with the checkpoint"
                ));
            }
            found.push((start, end, hash));
        }
        if found.len() != 2 || found[0].1 != found[1].0 || found[1].1 != n {
            return Err(format!(
                "landmark {landmark}: the subtrees do not end at the landmark"
            ));
        }
        for (start, end, hash) in found.into_iter().filter(|(s, e, _)| s != e) {
            ca.subtrees.insert((log, start, end), hash);
        }
        let latest = ca.latest.entry(log).or_default();
        *latest = (*latest).max(landmark);
        Ok(())
    }

    /// The IDs for the trust_anchors extension: the landmark group {caID 2 N L} of the newest
    /// landmark of each log, or the CA ID without landmarks (section 8.2.1).
    pub fn trust_anchor_ids(&self) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        for ca in &self.cas {
            if ca.latest.is_empty() {
                out.push(ca.id.clone());
            }
            let mut logs: Vec<_> = ca.latest.iter().collect();
            logs.sort();
            out.extend(
                logs.into_iter()
                    .map(|(&log, &l)| child(&ca.id, &[2, log, l])),
            );
        }
        out
    }

    /// Section 7.2, the validity period and the DNS name.
    pub fn verify(
        &self,
        cert: &[u8],
        server_name: &str,
        now: SystemTime,
    ) -> Result<Verified, String> {
        let bad = |what: &str| format!("not a valid Merkle Tree certificate: {what}");
        let (outer, rest) = der::read(cert, 0x30).ok_or_else(|| bad("certificate"))?;
        let mtc_alg = der::tlv(0x30, &der::oid(OID_MTC_PROOF));
        let (tbs, r) = der::read(outer, 0x30).ok_or_else(|| bad("TBSCertificate"))?;
        let alg = r
            .strip_prefix(mtc_alg.as_slice())
            .ok_or_else(|| bad("signature algorithm"))?;
        let (bits, r2) = der::read(alg, 0x03).ok_or_else(|| bad("signature value"))?;
        if !rest.is_empty() || !r2.is_empty() || bits.first() != Some(&0) {
            return Err(bad("trailing data or unused bits"));
        }
        let proof = Proof::parse(&bits[1..]).ok_or_else(|| bad("MTCProof"))?;

        // TBSCertificate fields as full DER elements.
        let mut t = tbs;
        let mut take = |tag: u8, optional: bool| -> Result<&[u8], String> {
            match der::read(t, tag) {
                Some((_, r)) => {
                    let full = &t[..t.len() - r.len()];
                    t = r;
                    Ok(full)
                }
                None if optional => Ok(&[]),
                None => Err(bad("TBSCertificate field")),
            }
        };
        let version = take(0xa0, true)?;
        let serial = take(0x02, false)?;
        let signature = take(0x30, false)?;
        let issuer = take(0x30, false)?;
        let validity = take(0x30, false)?;
        let subject = take(0x30, false)?;
        let spki = take(0x30, false)?;
        let tail = t;
        if signature != mtc_alg {
            return Err(bad("TBSCertificate signature"));
        }
        let serial = read_uint(serial)
            .map(|(s, _)| s)
            .ok_or_else(|| bad("serial number"))?;

        let ca = self
            .cas
            .iter()
            .find(|ca| ca.name == issuer)
            .ok_or("unknown Merkle Tree CA")?;
        if serial < ca.min_serial || serial > ca.max_serial || serial >> 48 == 0 {
            return Err("the serial number is revoked".into());
        }
        let (log, index) = (serial >> 48, serial & MAX_INDEX);
        let (spki_body, _) = der::read(spki, 0x30).ok_or_else(|| bad("SubjectPublicKeyInfo"))?;
        let (_, after_alg) =
            der::read(spki_body, 0x30).ok_or_else(|| bad("SubjectPublicKeyInfo"))?;
        let spki_alg = &spki_body[..spki_body.len() - after_alg.len()];
        let entry = sha256(&[
            &[0],
            &(proof.extensions.len() as u16).to_be_bytes(),
            proof.extensions,
            &[0, 1],
            version,
            issuer,
            validity,
            subject,
            spki_alg,
            &[0x04, 32],
            &sha256(&[spki]),
            tail,
        ]);
        let expected = evaluate_inclusion(proof.inclusion, index, entry, proof.start, proof.end)
            .ok_or("invalid inclusion proof")?;
        let trusted_subtree = if let Some(h) = ca.subtrees.get(&(log, proof.start, proof.end)) {
            if *h != expected {
                return Err("the entry is not in the trusted subtree".into());
            }
            true
        } else {
            let sig = proof
                .signatures
                .iter()
                .find(|(id, _)| *id == ca.id.as_slice())
                .ok_or("no trusted subtree and no CA cosignature")?
                .1;
            let msg = cosigned_subtree(
                &ca.id,
                &child(&ca.id, &[0, log]),
                0,
                proof.start,
                proof.end,
                &expected,
            );
            UnparsedPublicKey::new(&ML_DSA_44, &ca.cosigner)
                .verify(&msg, sig)
                .map_err(|_| "the CA cosignature does not verify")?;
            false
        };

        let (_, c) = X509Certificate::from_der(cert).map_err(|e| e.to_string())?;
        let t = unix(now);
        if t < c.validity().not_before.timestamp() || t > c.validity().not_after.timestamp() {
            return Err("the certificate is not valid now".into());
        }
        let names: Vec<&str> = c
            .extensions()
            .iter()
            .filter_map(|e| match e.parsed_extension() {
                ParsedExtension::SubjectAlternativeName(san) => Some(san),
                _ => None,
            })
            .flat_map(|san| san.general_names.iter())
            .filter_map(|n| {
                if let GeneralName::DNSName(d) = n {
                    Some(*d)
                } else {
                    None
                }
            })
            .collect();
        if !names.iter().any(|n| n.eq_ignore_ascii_case(server_name)) {
            return Err(format!("the certificate does not name {server_name}"));
        }
        Ok(Verified {
            landmark_relative: proof.signatures.is_empty(),
            trusted_subtree,
        })
    }
}

/// How a certificate verified. A landmark-relative certificate carries no cosignatures (section
/// 6.4.4). A standalone certificate whose subtree is also a landmark subtree verifies through the
/// trusted subtree (section 7.2 step 11).
pub struct Verified {
    pub landmark_relative: bool,
    pub trusted_subtree: bool,
}

fn parse_ca(c: &X509Certificate, critical: bool, value: &[u8]) -> Result<Ca, String> {
    let bad = || "invalid MTCCertificationAuthority extension".to_owned();
    let (seq, rest) = der::read(value, 0x30).ok_or_else(bad)?;
    let (alg, r) = der::read(seq, 0x30).ok_or_else(bad)?;
    let (min_serial, r) = read_uint(r).ok_or_else(bad)?;
    let (max_serial, r) = read_uint(r).ok_or_else(bad)?;
    if !critical
        || !rest.is_empty()
        || !r.is_empty()
        || alg != der::oid(OID_ML_DSA_44)
        || min_serial >> 48 == 0
    {
        return Err(bad());
    }
    let spki = c.public_key();
    if spki.algorithm.algorithm.to_id_string() != OID_ML_DSA_44 {
        return Err("the MTC CA key is not ML-DSA-44".into());
    }
    let id = pem::name_trust_anchor_id(c.subject().as_raw())
        .ok_or("the MTC CA subject is not a trust anchor ID")?;
    Ok(Ca {
        id,
        name: c.subject().as_raw().to_vec(),
        cosigner: spki.subject_public_key.data.to_vec(),
        min_serial,
        max_serial,
        subtrees: HashMap::new(),
        latest: HashMap::new(),
    })
}

struct Proof<'a> {
    extensions: &'a [u8],
    start: u64,
    end: u64,
    inclusion: &'a [u8],
    signatures: Vec<(&'a [u8], &'a [u8])>,
}

impl<'a> Proof<'a> {
    /// Section 6.2. Rejects trailing data and unordered or duplicate cosigner IDs.
    fn parse(mut b: &'a [u8]) -> Option<Self> {
        fn vec<'b>(b: &mut &'b [u8], len_bytes: usize) -> Option<&'b [u8]> {
            let (l, rest) = b.split_at_checked(len_bytes)?;
            let n = l.iter().fold(0usize, |n, &x| n << 8 | usize::from(x));
            let (v, rest) = rest.split_at_checked(n)?;
            *b = rest;
            Some(v)
        }
        let extensions = vec(&mut b, 2)?;
        let (se, rest) = b.split_at_checked(12)?;
        b = rest;
        let u48 = |s: &[u8]| s.iter().fold(0u64, |v, &x| v << 8 | u64::from(x));
        let (start, end) = (u48(&se[..6]), u48(&se[6..]));
        let inclusion = vec(&mut b, 2)?;
        let mut list = vec(&mut b, 3)?;
        if !b.is_empty() {
            return None;
        }
        let mut signatures: Vec<(&[u8], &[u8])> = Vec::new();
        while !list.is_empty() {
            let id = vec(&mut list, 1)?;
            let sig = vec(&mut list, 2)?;
            if id.is_empty()
                || signatures
                    .last()
                    .is_some_and(|(p, _)| (p.len(), *p) >= (id.len(), id))
            {
                return None;
            }
            signatures.push((id, sig));
        }
        Some(Self {
            extensions,
            start,
            end,
            inclusion,
            signatures,
        })
    }
}

/// `verify-mtc`: the offline form of the relying party.
pub fn verify_files(bundle: &Path, cert: &Path, server_name: &str) -> Value {
    let r = (|| {
        let rp = RelyingParty::new(&pem::certificates(bundle)?, SystemTime::now())?;
        let leaf = pem::certificates(cert)?
            .into_iter()
            .next()
            .ok_or("no certificate")?;
        let v = rp.verify(&leaf, server_name, SystemTime::now())?;
        Ok::<_, String>(json!({
            "ok": true,
            "landmarkRelative": v.landmark_relative,
            "trustedSubtree": v.trusted_subtree,
            "rejectedLandmarks": rp.rejected,
        }))
    })();
    r.unwrap_or_else(|e| json!({"ok": false, "error": e}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subtree_validity_and_proofs() {
        // Appendix C.2.1 of draft-ietf-plants-merkle-tree-certs-09.
        for end in [
            (1 << 47) + 1,
            (1 << 48) - 1,
            (1 << 62) + 1,
            (1 << 63) - 1,
            (1 << 63) + 1,
            u64::MAX,
        ] {
            assert!(valid_subtree(0, end), "{end:#x}");
        }
        for (s, e) in [
            (1 << 46, (1 << 47) + 1),
            (1 << 61, (1 << 63) - 1),
            (1 << 62, u64::MAX),
        ] {
            assert!(!valid_subtree(s, e), "[{s:#x}, {e:#x})");
        }
        // A two-leaf tree: the inclusion proof of leaf 0 is leaf 1.
        let (l0, l1) = (sha256(&[&[0], &[0]]), sha256(&[&[0], &[1]]));
        let root = node(&l0, &l1);
        assert_eq!(evaluate_inclusion(&l1, 0, l0, 0, 2), Some(root));
        assert_eq!(evaluate_inclusion(&l1[..31], 0, l0, 0, 2), None);
        assert!(verify_consistency(2, 0, 1, &l1, l0, root));
        assert!(!verify_consistency(2, 0, 1, &l1, l1, root));
        assert!(verify_consistency(2, 2, 2, &[], sha256(&[]), root));
    }

    #[test]
    fn proof_parsing() {
        let mut p = vec![0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 8, 0, 0];
        p.extend([0, 0, 5, 1, 7, 0, 1, 9]);
        let proof = Proof::parse(&p).unwrap();
        assert_eq!((proof.start, proof.end, proof.signatures.len()), (4, 8, 1));
        assert!(
            Proof::parse(&[p.clone(), vec![0]].concat()).is_none(),
            "trailing data"
        );
        let mut dup = p[..16].to_vec();
        dup.extend([0, 0, 10, 1, 7, 0, 1, 9, 1, 7, 0, 1, 9]);
        assert!(Proof::parse(&dup).is_none(), "duplicate cosigner");
    }
}
