// SPDX-License-Identifier: Apache-2.0

//! PEM files: certificate chains, PKCS #8 keys, PEM credential lists
//! (draft-ietf-tls-trust-anchor-ids-08 section 7.5) and trust anchor IDs of certificate subjects.

use std::path::Path;

use x509_parser::pem::Pem;
use x509_parser::prelude::FromDer;
use zeroize::Zeroizing;

use crate::composite::der;

fn blocks(path: &Path) -> Result<Vec<Pem>, String> {
    let text =
        Zeroizing::new(std::fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?);
    Pem::iter_from_buffer(&text)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// The CERTIFICATE blocks of a file, in order.
pub fn certificates(path: &Path) -> Result<Vec<Vec<u8>>, String> {
    Ok(blocks(path)?
        .into_iter()
        .filter(|p| p.label == "CERTIFICATE")
        .map(|p| p.contents)
        .collect())
}

/// The CERTIFICATE blocks of several trust bundle files. A file that does not exist adds nothing.
pub fn trust_bundle(paths: &[std::path::PathBuf]) -> Result<Vec<Vec<u8>>, String> {
    let mut out = Vec::new();
    for p in paths.iter().filter(|p| p.exists()) {
        out.extend(certificates(p)?);
    }
    if out.is_empty() {
        return Err("the trust bundle has no certificate".into());
    }
    Ok(out)
}

/// The dotted OID of the public key algorithm of a certificate.
pub fn key_algorithm(cert: &[u8]) -> Option<String> {
    let (_, c) = x509_parser::certificate::X509Certificate::from_der(cert).ok()?;
    Some(c.public_key().algorithm.algorithm.to_id_string())
}

/// The DER of the single PRIVATE KEY block of a file.
pub fn private_key(path: &Path) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut keys = blocks(path)?
        .into_iter()
        .filter(|p| p.label == "PRIVATE KEY");
    match (keys.next(), keys.next()) {
        (Some(p), None) => Ok(Zeroizing::new(p.contents)),
        _ => Err(format!(
            "{}: want exactly one PRIVATE KEY block",
            path.display()
        )),
    }
}

/// One certification path with its CertificatePropertyList.
pub struct CertPath {
    pub properties: Vec<u8>,
    pub chain: Vec<Vec<u8>>,
}

/// The paths of a PEM credential list. Each path starts with a CERTIFICATE PROPERTIES block.
pub fn credential_list(path: &Path) -> Result<Vec<CertPath>, String> {
    let mut out: Vec<CertPath> = Vec::new();
    for p in blocks(path)? {
        match p.label.as_str() {
            "CERTIFICATE PROPERTIES" => out.push(CertPath {
                properties: p.contents,
                chain: Vec::new(),
            }),
            "CERTIFICATE" => out
                .last_mut()
                .ok_or_else(|| {
                    format!(
                        "{}: a certificate precedes the first CERTIFICATE PROPERTIES",
                        path.display()
                    )
                })?
                .chain
                .push(p.contents),
            other => return Err(format!("{}: unexpected PEM block {other}", path.display())),
        }
    }
    if out.iter().any(|p| p.chain.is_empty()) || out.is_empty() {
        return Err(format!(
            "{}: a credential list needs paths with certificates",
            path.display()
        ));
    }
    Ok(out)
}

/// The trust anchor ID of a certificate whose subject has a single id-rdna-trustAnchorID
/// attribute (draft-ietf-tls-trust-anchor-ids-08 section 4.1).
/// Otherwise the ID in the Epitaxy test extension 1.3.6.1.4.1.32473.1.2 (README).
pub fn trust_anchor_id(cert: &[u8]) -> Option<Vec<u8>> {
    let (_, c) = x509_parser::certificate::X509Certificate::from_der(cert).ok()?;
    name_trust_anchor_id(c.subject().as_raw()).or_else(|| {
        let e = c
            .extensions()
            .iter()
            .find(|e| e.oid.to_id_string() == "1.3.6.1.4.1.32473.1.2")?;
        let (id, rest) = der::read(e.value, 0x0d)?;
        (rest.is_empty() && !id.is_empty() && id.len() <= 32).then(|| id.to_vec())
    })
}

/// The trust anchor ID of a DER Name of the section 4.1 form.
pub fn name_trust_anchor_id(name: &[u8]) -> Option<Vec<u8>> {
    let oid = der::oid("1.3.6.1.5.5.7.25.3");
    let (rdns, rest) = der::read(name, 0x30)?;
    let (set, more) = der::read(rdns, 0x31)?;
    let (atv, tail) = der::read(set, 0x30)?;
    let value = atv.strip_prefix(oid.as_slice())?;
    let (id, end) = der::read(value, 0x0d)?;
    (rest.is_empty()
        && more.is_empty()
        && tail.is_empty()
        && end.is_empty()
        && !id.is_empty()
        && id.len() <= 32)
        .then(|| id.to_vec())
}

/// The dotted form of a trust anchor ID, for reports. IDs with components above 2^64 print as hex.
pub fn dotted(id: &[u8]) -> String {
    let mut parts = Vec::new();
    let mut v: u64 = 0;
    for &b in id {
        let Some(next) = v.checked_mul(128) else {
            return format!(
                "0x{}",
                id.iter().map(|b| format!("{b:02x}")).collect::<String>()
            );
        };
        v = next | u64::from(b & 0x7f);
        if b & 0x80 == 0 {
            parts.push(v.to_string());
            v = 0;
        }
    }
    parts.join(".")
}

/// Splits an 8-bit length-prefixed list.
pub fn split_id_list(mut b: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    while let Some((&n, rest)) = b.split_first() {
        let n = usize::from(n).min(rest.len());
        out.push(dotted(&rest[..n]));
        b = &rest[n..];
    }
    out
}
