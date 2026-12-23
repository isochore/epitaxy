// SPDX-License-Identifier: Apache-2.0

//! Composite ML-DSA KeyUsage rules of RFC 10073 section 5.2.
//! No stack issues composite certificates yet, so the tests build the DER.

use wire::Error;
use wire::x509::{CertSummary, KeyUsageError};

fn der(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let c = parts.concat();
    let mut v = vec![tag];
    match c.len() {
        n @ 0..128 => v.push(n as u8),
        n @ 128..256 => v.extend([0x81, n as u8]),
        n => v.extend([0x82, (n >> 8) as u8, n as u8]),
    }
    v.extend(c);
    v
}

const MLDSA65_ECDSA_P256: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x2d];
const MLDSA65: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12];

/// A certificate with the given SPKI algorithm and KeyUsage BIT STRING content.
fn cert(spki: &[u8], key_usage: Option<&[u8]>) -> Vec<u8> {
    let alg = der(0x30, &[&der(0x06, &[spki])]);
    let cn = der(
        0x30,
        &[&der(0x06, &[&[0x55, 4, 3]]), &der(0x0c, &[b"composite"])],
    );
    let name = der(0x30, &[&der(0x31, &[&cn])]);
    let time = der(0x17, &[b"260101000000Z"]);
    let mut tbs = vec![
        der(0xa0, &[&der(0x02, &[&[2]])]),
        der(0x02, &[&[1]]),
        alg.clone(),
        name.clone(),
        der(0x30, &[&time, &time]),
        name,
        der(0x30, &[&alg, &der(0x03, &[&[0], &[7; 64]])]),
    ];
    if let Some(ku) = key_usage {
        let ext = der(
            0x30,
            &[
                &der(0x06, &[&[0x55, 0x1d, 0x0f]]),
                &der(0x01, &[&[0xff]]),
                &der(0x04, &[&der(0x03, &[ku])]),
            ],
        );
        tbs.push(der(0xa3, &[&der(0x30, &[&ext])]));
    }
    let tbs: Vec<&[u8]> = tbs.iter().map(Vec::as_slice).collect();
    der(
        0x30,
        &[&der(0x30, &tbs), &alg, &der(0x03, &[&[0], &[9; 128]])],
    )
}

#[test]
fn composite_key_usage() {
    use KeyUsageError::*;
    // BIT STRING content: the unused-bits octet, then the bits at their DER positions.
    for (what, ku, want) in [
        ("digitalSignature", &[0x07, 0x80][..], Ok(())),
        ("keyCertSign and cRLSign", &[0x01, 0x06], Ok(())),
        ("nonRepudiation", &[0x06, 0x40], Ok(())),
        ("keyEncipherment", &[0x05, 0xa0], Err(Forbidden(1 << 2))),
        ("dataEncipherment", &[0x04, 0x90], Err(Forbidden(1 << 3))),
        ("keyAgreement", &[0x03, 0x88], Err(Forbidden(1 << 4))),
        ("encipherOnly", &[0x00, 0x81], Err(Forbidden(1 << 7))),
        ("decipherOnly", &[0x07, 0x80, 0x80], Err(Forbidden(1 << 8))),
        ("no required bit", &[0x00], Err(NoSignatureBit)),
    ] {
        let c = CertSummary::from_der(&cert(MLDSA65_ECDSA_P256, Some(ku))).unwrap();
        assert_eq!(c.check_composite_key_usage(), want, "{what}");
    }
    let c = CertSummary::from_der(&cert(MLDSA65_ECDSA_P256, None)).unwrap();
    assert_eq!(c.check_composite_key_usage(), Ok(()), "absent KeyUsage");
    assert_eq!(c.public_key_algorithm_oid, "1.3.6.1.5.5.7.6.45");
    assert_eq!(
        c.key_algorithm().map(|a| a.id.as_str()),
        Some("mldsa65-ecdsa-p256-sha512")
    );
    assert_eq!(c.subject, "CN=composite");

    // The rule applies to composite keys only.
    let c = CertSummary::from_der(&cert(MLDSA65, Some(&[0x05, 0xa0]))).unwrap();
    assert_eq!(c.check_composite_key_usage(), Ok(()));
}

#[test]
fn truncated_and_trailing_der() {
    let full = cert(MLDSA65_ECDSA_P256, Some(&[0x07, 0x80]));
    for n in 0..full.len() {
        assert!(CertSummary::from_der(&full[..n]).is_err(), "prefix {n}");
    }
    let mut extra = full.clone();
    extra.push(0);
    assert_eq!(
        CertSummary::from_der(&extra),
        Err(Error::Invalid("x509.certificate"))
    );
}
