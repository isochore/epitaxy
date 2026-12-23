// SPDX-License-Identifier: Apache-2.0

//! Composite ML-DSA keys and CSRs against the RFC 10073 Appendix E test vectors.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use credential_agent::composite::{self, CompositeAlg, CompositeKey};
use credential_agent::keys::{KeyAlg, SlotKey};
use x509_parser::prelude::*;

fn vectors() -> serde_json::Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../internal/composite/testdata/rfc10073-vectors.json"
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn b64(v: &serde_json::Value) -> Vec<u8> {
    STANDARD.decode(v.as_str().unwrap()).unwrap()
}

#[test]
fn appendix_e_vectors() {
    let v = vectors();
    let (m, ctx) = (b64(&v["m"]), b64(&v["ctx"]));
    let mut tested = Vec::new();
    for tc in v["tests"].as_array().unwrap() {
        let name = tc["tcId"].as_str().unwrap();
        let Some(alg) = CompositeAlg::by_name(name) else {
            continue;
        };
        tested.push(name);
        let (pk, sk, p8) = (b64(&tc["pk"]), b64(&tc["sk"]), b64(&tc["sk_pkcs8"]));
        composite::verify(alg, &pk, &m, &b64(&tc["s"]), &[])
            .unwrap_or_else(|e| panic!("{name} s: {e}"));
        composite::verify(alg, &pk, &m, &b64(&tc["sWithContext"]), &ctx)
            .unwrap_or_else(|e| panic!("{name} sWithContext: {e}"));
        assert!(
            composite::verify(alg, &pk, &m, &b64(&tc["s"]), &ctx).is_err(),
            "{name}: wrong context verified"
        );

        let key =
            CompositeKey::from_private_key(alg, &sk).unwrap_or_else(|e| panic!("{name} sk: {e}"));
        assert_eq!(key.public_key(), pk, "{name}: sk does not derive pk");
        assert_eq!(
            *key.to_pkcs8().unwrap(),
            p8,
            "{name}: to_pkcs8 does not reproduce sk_pkcs8"
        );
        let key = CompositeKey::from_pkcs8(&p8).unwrap_or_else(|e| panic!("{name} sk_pkcs8: {e}"));
        let sig = key.sign(&m, &ctx).unwrap();
        composite::verify(alg, &pk, &m, &sig, &ctx)
            .unwrap_or_else(|e| panic!("{name} new signature: {e}"));

        // The self-signed x5c verifies with the public key in its own SubjectPublicKeyInfo.
        let x5c = b64(&tc["x5c"]);
        let (_, cert) = X509Certificate::from_der(&x5c).unwrap();
        assert_eq!(cert.public_key().raw, key.spki(), "{name}: spki");
        composite::verify(
            alg,
            &pk,
            cert.tbs_certificate.as_ref(),
            &cert.signature_value.data,
            &[],
        )
        .unwrap_or_else(|e| panic!("{name} x5c: {e}"));
    }
    assert_eq!(tested.len(), 7, "{tested:?}");
}

/// The agent CSR for a composite slot: an empty subject, a critical SAN, the composite OID with
/// absent parameters in both places, and a signature over the request info with an empty context.
#[test]
fn composite_csr() {
    for name in [
        "id-MLDSA44-Ed25519-SHA512",
        "id-MLDSA65-ECDSA-P256-SHA512",
        "id-MLDSA87-ECDSA-P521-SHA512",
    ] {
        let alg = KeyAlg::pqc(name).unwrap();
        let key = SlotKey::generate(alg).unwrap();
        let pem = key
            .csr_pem(
                "spiffe://cluster.local/ns/shop/sa/web",
                &["web.shop.svc".into()],
            )
            .unwrap();
        let (_, p) = parse_x509_pem(pem.as_bytes()).unwrap();
        assert_eq!(p.label, "CERTIFICATE REQUEST");
        let (rest, csr) = X509CertificationRequest::from_der(&p.contents).unwrap();
        assert!(rest.is_empty());
        let info = &csr.certification_request_info;
        let oid = registry::algorithm_by_name(name)
            .unwrap()
            .oid
            .clone()
            .unwrap();
        assert_eq!(csr.signature_algorithm.algorithm.to_id_string(), oid);
        assert!(csr.signature_algorithm.parameters.is_none());
        assert_eq!(info.subject_pki.algorithm.algorithm.to_id_string(), oid);
        assert!(info.subject_pki.algorithm.parameters.is_none());
        assert_eq!(info.subject.iter().count(), 0);
        let c = CompositeAlg::by_name(name).unwrap();
        composite::verify(
            c,
            &info.subject_pki.subject_public_key.data,
            info.raw,
            &csr.signature_value.data,
            &[],
        )
        .unwrap();
        let exts: Vec<_> = csr.requested_extensions().into_iter().flatten().collect();
        assert!(
            matches!(exts.as_slice(), [ParsedExtension::SubjectAlternativeName(san)]
            if san.general_names.len() == 2)
        );
        let critical_san = [0x06, 0x03, 0x55, 0x1d, 0x11, 0x01, 0x01, 0xff];
        assert!(
            info.raw.windows(8).any(|w| w == critical_san),
            "the SAN is critical"
        );
        let pk_pem = key.private_key_pem();
        let (_, kp) = parse_x509_pem(pk_pem.as_bytes()).unwrap();
        assert_eq!(kp.label, "PRIVATE KEY");
        assert_eq!(
            CompositeKey::from_pkcs8(&kp.contents).unwrap().spki(),
            info.subject_pki.raw
        );
        assert!(!format!("{key:?}").contains("PRIVATE"));
    }
}
