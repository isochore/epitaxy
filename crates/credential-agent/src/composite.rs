// SPDX-License-Identifier: Apache-2.0

//! Composite ML-DSA keys (RFC 10073), composed from the aws-lc-rs ML-DSA, ECDSA and Ed25519
//! primitives. The algorithm parameters come from the registry. The agent supports the seven
//! composites with an ECDSA P-256, P-384 or P-521 or an Ed25519 component. aws-lc-rs has no Ed448
//! and no brainpool curves, and the RSA composites are not implemented here.
//!
//! The reference peers in `test/reference-peers` compile this file too, so it uses no other
//! module of the agent.

use aws_lc_rs::encoding::AsBigEndian;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    self, EcdsaKeyPair, EcdsaSigningAlgorithm, Ed25519KeyPair, KeyPair, ParsedPublicKey,
    PqdsaKeyPair, PqdsaSigningAlgorithm, PqdsaVerificationAlgorithm, PqdsaVerifier,
    UnparsedPublicKey, VerificationAlgorithm,
};
use aws_lc_rs::{digest, digest::Algorithm as Digest};
use zeroize::Zeroizing;

/// RFC 10073 section 2.2.
pub const PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ml {
    Dsa44,
    Dsa65,
    Dsa87,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Trad {
    P256,
    P384,
    P521,
    Ed25519,
}

/// A Composite ML-DSA algorithm that the agent can compose. `name` is the registry name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompositeAlg {
    pub name: &'static str,
    ml: Ml,
    trad: Trad,
}

impl CompositeAlg {
    /// The algorithm with an RFC 10073 registry name, for example `id-MLDSA65-ECDSA-P256-SHA512`.
    pub fn by_name(name: &str) -> Option<Self> {
        Self::from_registry(registry::algorithm_by_name(name)?)
    }

    /// The algorithm with a dotted OID.
    pub fn by_oid(oid: &str) -> Option<Self> {
        Self::from_registry(registry::algorithm_by_oid(oid)?)
    }

    fn from_registry(a: &'static registry::Algorithm) -> Option<Self> {
        let c = a.composite.as_ref()?;
        let ml = match c.mldsa.as_str() {
            "ml-dsa-44" => Ml::Dsa44,
            "ml-dsa-65" => Ml::Dsa65,
            "ml-dsa-87" => Ml::Dsa87,
            _ => return None,
        };
        let trad = match (c.traditional.as_str(), c.traditional_signature.as_str()) {
            ("ecdsa-p256", "ecdsa-with-SHA256") => Trad::P256,
            ("ecdsa-p384", "ecdsa-with-SHA384") => Trad::P384,
            ("ecdsa-p521", "ecdsa-with-SHA512") => Trad::P521,
            ("ed25519", "id-Ed25519") => Trad::Ed25519,
            _ => return None,
        };
        Some(Self {
            name: &a.name,
            ml,
            trad,
        })
    }

    fn registry(self) -> (&'static registry::Algorithm, &'static registry::Composite) {
        let a = registry::algorithm_by_name(self.name).expect("a registry name");
        (a, a.composite.as_ref().expect("a composite algorithm"))
    }

    /// The DER `AlgorithmIdentifier` with absent parameters (RFC 10073 section 5.3).
    pub fn algorithm_identifier(self) -> Vec<u8> {
        let (a, _) = self.registry();
        der::tlv(0x30, &der::oid(a.oid.as_deref().expect("a composite OID")))
    }

    fn label(self) -> &'static [u8] {
        self.registry().1.label.as_bytes()
    }

    fn pre_hash(self) -> &'static Digest {
        match self.registry().1.pre_hash.as_str() {
            "SHA256" => &digest::SHA256,
            _ => &digest::SHA512,
        }
    }

    fn ml_signing(self) -> &'static PqdsaSigningAlgorithm {
        match self.ml {
            Ml::Dsa44 => &signature::ML_DSA_44_SIGNING,
            Ml::Dsa65 => &signature::ML_DSA_65_SIGNING,
            Ml::Dsa87 => &signature::ML_DSA_87_SIGNING,
        }
    }

    fn ml_verification(self) -> &'static PqdsaVerificationAlgorithm {
        match self.ml {
            Ml::Dsa44 => &signature::ML_DSA_44,
            Ml::Dsa65 => &signature::ML_DSA_65,
            Ml::Dsa87 => &signature::ML_DSA_87,
        }
    }

    /// (public key, signature) sizes of the ML-DSA component (RFC 10073 Table 1).
    fn ml_sizes(self) -> (usize, usize) {
        match self.ml {
            Ml::Dsa44 => (1312, 2420),
            Ml::Dsa65 => (1952, 3309),
            Ml::Dsa87 => (2592, 4627),
        }
    }

    fn ecdsa_signing(self) -> Option<&'static EcdsaSigningAlgorithm> {
        match self.trad {
            Trad::P256 => Some(&signature::ECDSA_P256_SHA256_ASN1_SIGNING),
            Trad::P384 => Some(&signature::ECDSA_P384_SHA384_ASN1_SIGNING),
            Trad::P521 => Some(&signature::ECDSA_P521_SHA512_ASN1_SIGNING),
            Trad::Ed25519 => None,
        }
    }

    fn trad_verification(self) -> &'static dyn VerificationAlgorithm {
        match self.trad {
            Trad::P256 => &signature::ECDSA_P256_SHA256_ASN1,
            Trad::P384 => &signature::ECDSA_P384_SHA384_ASN1,
            Trad::P521 => &signature::ECDSA_P521_SHA512_ASN1,
            Trad::Ed25519 => &signature::ED25519,
        }
    }

    fn curve_oid(self) -> Option<&'static str> {
        let (_, c) = self.registry();
        registry::algorithm(&c.traditional)?.curve_oid.as_deref()
    }

    /// M' = Prefix || Label || len(ctx) || ctx || PH(M) (RFC 10073 section 3.2).
    pub fn message_representative(self, m: &[u8], ctx: &[u8]) -> Result<Vec<u8>, String> {
        let len = u8::try_from(ctx.len()).map_err(|_| "context longer than 255 bytes")?;
        let mut out = [PREFIX, self.label(), &[len], ctx].concat();
        out.extend_from_slice(digest::digest(self.pre_hash(), m).as_ref());
        Ok(out)
    }
}

enum TradKey {
    Ecdsa(EcdsaKeyPair),
    Ed25519(Ed25519KeyPair),
}

/// A Composite ML-DSA private key. aws-lc-rs cleanses the component keys when it frees them,
/// and the serialized forms are `Zeroizing`. `Debug` does not print key material.
pub struct CompositeKey {
    pub alg: CompositeAlg,
    ml: PqdsaKeyPair,
    trad: TradKey,
}

impl std::fmt::Debug for CompositeKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "CompositeKey({})", self.alg.name)
    }
}

impl CompositeKey {
    /// Fresh keys for both components (RFC 10073 section 3.1).
    pub fn generate(alg: CompositeAlg) -> Result<Self, String> {
        let ml =
            PqdsaKeyPair::generate(alg.ml_signing()).map_err(|e| format!("ML-DSA key: {e}"))?;
        let trad = match alg.ecdsa_signing() {
            Some(s) => {
                TradKey::Ecdsa(EcdsaKeyPair::generate(s).map_err(|e| format!("ECDSA key: {e}"))?)
            }
            None => TradKey::Ed25519(
                Ed25519KeyPair::generate().map_err(|e| format!("Ed25519 key: {e}"))?,
            ),
        };
        Ok(Self { alg, ml, trad })
    }

    /// SerializePublicKey: mldsaPK || tradPK (RFC 10073 section 4.1).
    pub fn public_key(&self) -> Vec<u8> {
        let trad = match &self.trad {
            TradKey::Ecdsa(k) => k.public_key().as_ref(),
            TradKey::Ed25519(k) => k.public_key().as_ref(),
        };
        [self.ml.public_key().as_ref(), trad].concat()
    }

    /// The DER `SubjectPublicKeyInfo`.
    pub fn spki(&self) -> Vec<u8> {
        der::tlv(
            0x30,
            &[
                self.alg.algorithm_identifier(),
                der::bit_string(&self.public_key()),
            ]
            .concat(),
        )
    }

    /// Composite-ML-DSA.Sign with the application context `ctx` (RFC 10073 section 3.2).
    pub fn sign(&self, msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>, String> {
        let mp = self.alg.message_representative(msg, ctx)?;
        let mut sig = vec![0; self.alg.ml_sizes().1];
        let n = self
            .ml
            .sign_with_context(&mp, self.alg.label(), &mut sig)
            .map_err(|e| format!("ML-DSA signature: {e}"))?;
        sig.truncate(n);
        match &self.trad {
            TradKey::Ecdsa(k) => sig.extend_from_slice(
                k.sign(&SystemRandom::new(), &mp)
                    .map_err(|e| format!("ECDSA signature: {e}"))?
                    .as_ref(),
            ),
            TradKey::Ed25519(k) => sig.extend_from_slice(k.sign(&mp).as_ref()),
        }
        Ok(sig)
    }

    /// SerializePrivateKey: mldsaSeed || tradSK (RFC 10073 section 4.2). The ECDSA component is
    /// an ECPrivateKey without the publicKey field, the Ed25519 component the 32-byte seed.
    fn private_key(&self) -> Result<Zeroizing<Vec<u8>>, String> {
        let seed = self.ml.seed().map_err(|e| format!("ML-DSA seed: {e}"))?;
        let mut out = Zeroizing::new(seed.as_ref().to_vec());
        match &self.trad {
            TradKey::Ecdsa(k) => {
                let d = k
                    .private_key()
                    .as_be_bytes()
                    .map_err(|e| format!("ECDSA key: {e}"))?;
                let curve = der::oid(self.alg.curve_oid().ok_or("no curve OID")?);
                let body = Zeroizing::new(
                    [
                        der::tlv(0x02, &[1]),
                        der::tlv(0x04, d.as_ref()),
                        der::tlv(0xa0, &curve),
                    ]
                    .concat(),
                );
                out.extend_from_slice(&Zeroizing::new(der::tlv(0x30, &body)));
            }
            TradKey::Ed25519(k) => {
                let s = k.seed().map_err(|e| format!("Ed25519 seed: {e}"))?;
                let s = s.as_be_bytes().map_err(|e| format!("Ed25519 seed: {e}"))?;
                out.extend_from_slice(s.as_ref());
            }
        }
        Ok(out)
    }

    /// The PKCS #8 OneAsymmetricKey v1 without the optional public key (RFC 10073 section 5.3).
    pub fn to_pkcs8(&self) -> Result<Zeroizing<Vec<u8>>, String> {
        let sk = self.private_key()?;
        let body = Zeroizing::new(
            [
                der::tlv(0x02, &[0]),
                self.alg.algorithm_identifier(),
                der::tlv(0x04, &sk),
            ]
            .concat(),
        );
        Ok(Zeroizing::new(der::tlv(0x30, &body)))
    }

    /// Parses a OneAsymmetricKey that `to_pkcs8` or another RFC 10073 implementation wrote.
    pub fn from_pkcs8(input: &[u8]) -> Result<Self, String> {
        let bad = || "invalid composite OneAsymmetricKey".to_owned();
        let (seq, rest) = der::read(input, 0x30).ok_or_else(bad)?;
        if !rest.is_empty() {
            return Err(bad());
        }
        let (version, seq) = der::read(seq, 0x02).ok_or_else(bad)?;
        let (alg_id, seq) = der::read(seq, 0x30).ok_or_else(bad)?;
        let (sk, _) = der::read(seq, 0x04).ok_or_else(bad)?;
        if version.len() != 1 || version[0] > 1 {
            return Err(bad());
        }
        let (oid, params) = der::read(alg_id, 0x06).ok_or_else(bad)?;
        let alg = CompositeAlg::by_oid(&der::oid_string(oid).ok_or_else(bad)?)
            .filter(|_| params.is_empty())
            .ok_or("unsupported composite algorithm")?;
        Self::from_private_key(alg, sk)
    }

    /// DeserializePrivateKey and the component parsers. The ML-DSA key comes from its seed.
    pub fn from_private_key(alg: CompositeAlg, sk: &[u8]) -> Result<Self, String> {
        if sk.len() <= 32 {
            return Err("composite private key too short".into());
        }
        let (seed, trad) = sk.split_at(32);
        let ml = PqdsaKeyPair::from_seed(alg.ml_signing(), seed)
            .map_err(|e| format!("ML-DSA seed: {e}"))?;
        let trad = match alg.ecdsa_signing() {
            Some(s) => {
                let (body, rest) = der::read(trad, 0x30).ok_or("invalid ECPrivateKey")?;
                let (_, body) = der::read(body, 0x02).ok_or("invalid ECPrivateKey")?;
                let (_, body) = der::read(body, 0x04).ok_or("invalid ECPrivateKey")?;
                let (curve, _) = der::read(body, 0xa0).ok_or("ECPrivateKey without a curve")?;
                if !rest.is_empty() || curve != der::oid(alg.curve_oid().ok_or("no curve OID")?) {
                    return Err("ECPrivateKey for another curve".into());
                }
                TradKey::Ecdsa(
                    EcdsaKeyPair::from_private_key_der(s, trad)
                        .map_err(|e| format!("ECDSA key: {e}"))?,
                )
            }
            None => TradKey::Ed25519(
                Ed25519KeyPair::from_seed_unchecked(trad)
                    .map_err(|e| format!("Ed25519 seed: {e}"))?,
            ),
        };
        Ok(Self { alg, ml, trad })
    }
}

/// Composite-ML-DSA.Verify with the application context `ctx` (RFC 10073 section 3.3). Both
/// components must verify.
pub fn verify(
    alg: CompositeAlg,
    public_key: &[u8],
    msg: &[u8],
    sig: &[u8],
    ctx: &[u8],
) -> Result<(), String> {
    let (pk_len, sig_len) = alg.ml_sizes();
    if public_key.len() <= pk_len || sig.len() <= sig_len {
        return Err("composite key or signature too short".into());
    }
    let mp = alg.message_representative(msg, ctx)?;
    let ml = ParsedPublicKey::new(alg.ml_verification(), &public_key[..pk_len])
        .and_then(|k| PqdsaVerifier::new(&k))
        .map_err(|e| format!("ML-DSA key: {e}"))?;
    ml.verify_with_context(&mp, alg.label(), &sig[..sig_len])
        .map_err(|_| "ML-DSA component does not verify")?;
    UnparsedPublicKey::new(alg.trad_verification(), &public_key[pk_len..])
        .verify(&mp, &sig[sig_len..])
        .map_err(|_| "traditional component does not verify".into())
}

/// The DER needed for composite keys and requests.
pub mod der {
    pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let n = content.len();
        if n < 0x80 {
            out.push(n as u8);
        } else {
            let len = n.to_be_bytes();
            let skip = len.iter().take_while(|&&b| b == 0).count();
            out.push(0x80 | (len.len() - skip) as u8);
            out.extend_from_slice(&len[skip..]);
        }
        out.extend_from_slice(content);
        out
    }

    pub fn bit_string(b: &[u8]) -> Vec<u8> {
        tlv(0x03, &[&[0], b].concat())
    }

    /// The DER OBJECT IDENTIFIER of a dotted OID.
    pub fn oid(dotted: &str) -> Vec<u8> {
        let arcs: Vec<u64> = dotted
            .split('.')
            .map(|a| a.parse().expect("a numeric OID"))
            .collect();
        let mut body = Vec::new();
        for &arc in std::iter::once(&(arcs[0] * 40 + arcs[1])).chain(&arcs[2..]) {
            let mut digits = vec![(arc & 0x7f) as u8];
            let mut v = arc >> 7;
            while v > 0 {
                digits.push(0x80 | (v & 0x7f) as u8);
                v >>= 7;
            }
            body.extend(digits.iter().rev());
        }
        tlv(0x06, &body)
    }

    /// The dotted form of OBJECT IDENTIFIER contents.
    pub fn oid_string(content: &[u8]) -> Option<String> {
        let mut arcs = Vec::new();
        let mut v: u64 = 0;
        for &b in content {
            v = v.checked_mul(128)? | u64::from(b & 0x7f);
            if b & 0x80 == 0 {
                arcs.push(v);
                v = 0;
            }
        }
        let first = *arcs.first()?;
        let (a, b) = if first < 80 {
            (first / 40, first % 40)
        } else {
            (2, first - 80)
        };
        Some(
            std::iter::once(a)
                .chain(std::iter::once(b))
                .chain(arcs[1..].iter().copied())
                .map(|x| x.to_string())
                .collect::<Vec<_>>()
                .join("."),
        )
    }

    /// Reads one element with `tag` and returns its contents and the rest of the input.
    pub fn read(input: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
        let (&t, rest) = input.split_first()?;
        let (&first, mut rest) = rest.split_first()?;
        if t != tag {
            return None;
        }
        let len = if first < 0x80 {
            usize::from(first)
        } else {
            let n = usize::from(first & 0x7f);
            if n == 0 || n > 4 || rest.len() < n {
                return None;
            }
            let (l, r) = rest.split_at(n);
            rest = r;
            l.iter().fold(0, |acc, &b| acc << 8 | usize::from(b))
        };
        (rest.len() >= len).then(|| rest.split_at(len))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn der_oid_round_trip() {
        let oid = der::oid("1.3.6.1.5.5.7.6.45");
        assert_eq!(
            oid,
            [0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x2d]
        );
        assert_eq!(
            der::oid_string(&oid[2..]).as_deref(),
            Some("1.3.6.1.5.5.7.6.45")
        );
        assert_eq!(
            der::oid_string(&der::oid("2.16.840.1.101.3.4.3.18")[2..]).as_deref(),
            Some("2.16.840.1.101.3.4.3.18")
        );
        let long = der::tlv(0x04, &[7; 300]);
        assert_eq!(&long[..4], &[0x04, 0x82, 0x01, 0x2c]);
        assert_eq!(
            der::read(&long, 0x04).map(|(c, r)| (c.len(), r.len())),
            Some((300, 0))
        );
        assert!(der::read(&long[..100], 0x04).is_none());
    }

    #[test]
    fn supported_algorithms() {
        let names = (37..=54)
            .filter_map(|n| CompositeAlg::by_oid(&format!("1.3.6.1.5.5.7.6.{n}")))
            .map(|a| a.name)
            .collect::<Vec<_>>();
        assert_eq!(
            names,
            [
                "id-MLDSA44-Ed25519-SHA512",
                "id-MLDSA44-ECDSA-P256-SHA256",
                "id-MLDSA65-ECDSA-P256-SHA512",
                "id-MLDSA65-ECDSA-P384-SHA512",
                "id-MLDSA65-Ed25519-SHA512",
                "id-MLDSA87-ECDSA-P384-SHA512",
                "id-MLDSA87-ECDSA-P521-SHA512",
            ]
        );
        assert!(CompositeAlg::by_name("ML-DSA-65").is_none());
    }
}
