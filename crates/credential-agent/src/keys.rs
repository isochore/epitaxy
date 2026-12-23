// SPDX-License-Identifier: Apache-2.0

//! Workload keys and CSRs. The agent generates one key per slot. A private
//! key leaves the process only into the pod volume or the SDS response.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use rcgen::{CertificateParams, DistinguishedName, KeyPair, PublicKeyData, SanType};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use zeroize::{Zeroize, Zeroizing};

use crate::composite::{CompositeAlg, CompositeKey, der};

pub const MAX_DNS_NAMES: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAlg {
    EcdsaP256,
    MlDsa44,
    MlDsa65,
    MlDsa87,
    Composite(CompositeAlg),
}

impl KeyAlg {
    /// The key type of `CREDENTIAL_SLOT_PQC` for a `targetSignatureAlgorithm` value: an ML-DSA
    /// name of RFC 9881 or a Composite ML-DSA name of RFC 10073 that `CompositeAlg` supports.
    pub fn pqc(target_signature_algorithm: &str) -> Option<Self> {
        match target_signature_algorithm {
            "ML-DSA-44" => Some(Self::MlDsa44),
            "ML-DSA-65" => Some(Self::MlDsa65),
            "ML-DSA-87" => Some(Self::MlDsa87),
            name => CompositeAlg::by_name(name).map(Self::Composite),
        }
    }

    fn signature_algorithm(self) -> Option<&'static rcgen::SignatureAlgorithm> {
        match self {
            Self::EcdsaP256 => Some(&rcgen::PKCS_ECDSA_P256_SHA256),
            Self::MlDsa44 => Some(&rcgen::PKCS_ML_DSA_44),
            Self::MlDsa65 => Some(&rcgen::PKCS_ML_DSA_65),
            Self::MlDsa87 => Some(&rcgen::PKCS_ML_DSA_87),
            Self::Composite(_) => None,
        }
    }
}

enum Key {
    Rcgen(KeyPair),
    Composite(CompositeKey),
}

/// A private key that is zeroized when dropped. `Debug` does not print it.
pub struct SlotKey(Key);

impl Drop for SlotKey {
    fn drop(&mut self) {
        if let Key::Rcgen(k) = &mut self.0 {
            k.zeroize();
        }
    }
}

impl std::fmt::Debug for SlotKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.0 {
            Key::Rcgen(k) => write!(f, "SlotKey({:?})", k.algorithm()),
            Key::Composite(k) => write!(f, "SlotKey({k:?})"),
        }
    }
}

impl SlotKey {
    pub fn generate(alg: KeyAlg) -> Result<Self, String> {
        Ok(Self(match alg.signature_algorithm() {
            Some(a) => Key::Rcgen(KeyPair::generate_for(a).map_err(|e| e.to_string())?),
            None => match alg {
                KeyAlg::Composite(c) => Key::Composite(CompositeKey::generate(c)?),
                _ => unreachable!("only composite algorithms lack an rcgen algorithm"),
            },
        }))
    }

    /// A PKCS#10 request with an empty subject and exactly these SANs: the URI `spiffe_id` and
    /// the DNS names. The SAN extension is critical, because the subject is empty.
    pub fn csr_pem(&self, spiffe_id: &str, dns_names: &[String]) -> Result<String, String> {
        if !spiffe_id.starts_with("spiffe://") || spiffe_id.len() > 2048 {
            return Err(format!("invalid SPIFFE ID {spiffe_id:?}"));
        }
        if dns_names.len() > MAX_DNS_NAMES {
            return Err(format!(
                "{} DNS names exceed the limit of {MAX_DNS_NAMES}",
                dns_names.len()
            ));
        }
        let mut params = CertificateParams::default();
        params.distinguished_name = DistinguishedName::new();
        params.subject_alt_names.push(SanType::URI(
            spiffe_id
                .try_into()
                .map_err(|e| format!("{spiffe_id:?}: {e}"))?,
        ));
        for n in dns_names {
            if n.is_empty()
                || n.len() > 253
                || !n
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-.*".contains(&b))
            {
                return Err(format!("invalid DNS name {n:?}"));
            }
            params.subject_alt_names.push(SanType::DnsName(
                n.as_str().try_into().map_err(|e| format!("{n:?}: {e}"))?,
            ));
        }
        match &self.0 {
            Key::Rcgen(k) => params
                .serialize_request(k)
                .and_then(|r| r.pem())
                .map_err(|e| e.to_string()),
            Key::Composite(k) => composite_csr(k, spiffe_id, dns_names)
                .map(|der| pem("CERTIFICATE REQUEST", &der).to_string()),
        }
    }

    /// PKCS#8 PEM.
    pub fn private_key_pem(&self) -> Zeroizing<String> {
        match &self.0 {
            Key::Rcgen(k) => Zeroizing::new(k.serialize_pem()),
            // A key that the agent generated always serializes.
            Key::Composite(k) => pem(
                "PRIVATE KEY",
                &k.to_pkcs8().expect("a generated composite key serializes"),
            ),
        }
    }

    fn spki(&self) -> Vec<u8> {
        match &self.0 {
            Key::Rcgen(k) => k.subject_public_key_info(),
            Key::Composite(k) => k.spki(),
        }
    }

    /// True when the first certificate of `chain_pem` carries the public key of this key.
    pub fn certifies(&self, chain_pem: &str) -> bool {
        let spki = self.spki();
        CertificateDer::pem_slice_iter(chain_pem.as_bytes())
            .next()
            .and_then(Result::ok)
            .is_some_and(|leaf| leaf.windows(spki.len()).any(|w| w == spki))
    }
}

fn pem(label: &str, der: &[u8]) -> Zeroizing<String> {
    let b64 = Zeroizing::new(STANDARD.encode(der));
    let mut out = Zeroizing::new(format!("-----BEGIN {label}-----\n"));
    for line in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).expect("base64 is ASCII"));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

/// A PKCS #10 request (RFC 2986) with an empty subject and a critical subjectAltName, signed
/// with Composite-ML-DSA.Sign and an empty context (RFC 10073 sections 3.2 and 5).
fn composite_csr(
    key: &CompositeKey,
    spiffe_id: &str,
    dns_names: &[String],
) -> Result<Vec<u8>, String> {
    let mut names = der::tlv(0x86, spiffe_id.as_bytes());
    for n in dns_names {
        names.extend(der::tlv(0x82, n.as_bytes()));
    }
    let san = der::tlv(
        0x30,
        &[
            der::oid("2.5.29.17"),
            der::tlv(0x01, &[0xff]),
            der::tlv(0x04, &der::tlv(0x30, &names)),
        ]
        .concat(),
    );
    let attribute = der::tlv(
        0x30,
        &[
            der::oid("1.2.840.113549.1.9.14"),
            der::tlv(0x31, &der::tlv(0x30, &san)),
        ]
        .concat(),
    );
    let info = der::tlv(
        0x30,
        &[
            der::tlv(0x02, &[0]),
            der::tlv(0x30, &[]),
            key.spki(),
            der::tlv(0xa0, &attribute),
        ]
        .concat(),
    );
    let sig = key.sign(&info, &[])?;
    Ok(der::tlv(
        0x30,
        &[info, key.alg.algorithm_identifier(), der::bit_string(&sig)].concat(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{BasicConstraints, IsCa, Issuer};

    #[test]
    fn hostile_identities_are_rejected() {
        let key = SlotKey::generate(KeyAlg::EcdsaP256).unwrap();
        hostile_identities(&key);
        hostile_identities(
            &SlotKey::generate(KeyAlg::pqc("id-MLDSA65-ECDSA-P256-SHA512").unwrap()).unwrap(),
        );
    }

    fn hostile_identities(key: &SlotKey) {
        let spiffe = "spiffe://td/ns/a/sa/b";
        assert!(key.csr_pem(spiffe, &["a.b".into()]).is_ok());
        assert!(key.csr_pem("https://td/ns/a", &[]).is_err());
        for bad in ["", "a b", "a\nb", "\u{fc}n.example", "x/../y"] {
            assert!(key.csr_pem(spiffe, &[bad.to_owned()]).is_err(), "{bad:?}");
        }
        assert!(
            key.csr_pem(spiffe, &vec!["a.b".to_owned(); MAX_DNS_NAMES + 1])
                .is_err()
        );
        assert!(
            key.csr_pem(&format!("spiffe://td/{}", "a".repeat(3000)), &[])
                .is_err()
        );
    }

    #[test]
    fn certifies_only_the_own_public_key() {
        let mut ca = CertificateParams::new(Vec::new()).unwrap();
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).unwrap();
        let ca_pem = ca.self_signed(&ca_key).unwrap().pem();
        let issuer = Issuer::new(ca, ca_key);
        let key = SlotKey::generate(KeyAlg::MlDsa65).unwrap();
        let Key::Rcgen(kp) = &key.0 else {
            unreachable!()
        };
        let cert = CertificateParams::new(Vec::new())
            .unwrap()
            .signed_by(kp, &issuer)
            .unwrap()
            .pem();
        assert!(key.certifies(&format!("{cert}{ca_pem}")));
        assert!(
            !key.certifies(&format!("{ca_pem}{cert}")),
            "only the leaf counts"
        );
        assert!(!SlotKey::generate(KeyAlg::MlDsa65).unwrap().certifies(&cert));
        assert!(!key.certifies("not a certificate"));
        assert!(
            key.private_key_pem()
                .starts_with("-----BEGIN PRIVATE KEY-----")
        );
        assert!(!format!("{key:?}").contains("PRIVATE"));
    }

    #[test]
    fn pqc_names() {
        assert_eq!(KeyAlg::pqc("ML-DSA-65"), Some(KeyAlg::MlDsa65));
        assert!(matches!(
            KeyAlg::pqc("id-MLDSA65-ECDSA-P256-SHA512"),
            Some(KeyAlg::Composite(c)) if c.name == "id-MLDSA65-ECDSA-P256-SHA512"
        ));
        assert_eq!(KeyAlg::pqc("id-MLDSA65-RSA3072-PSS-SHA512"), None);
        assert_eq!(KeyAlg::pqc("id-MLDSA87-Ed448-SHAKE256"), None);
    }
}
