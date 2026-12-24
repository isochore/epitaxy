// SPDX-License-Identifier: Apache-2.0

//! Typed lookups over `api/registry/registry.json`, the table of codepoints, OIDs and
//! security levels that the Go and Rust components share.
//! The Go package `github.com/isochore/valence/api/registry` embeds the same file.

use serde::{Deserialize, Deserializer};
use std::sync::LazyLock;

/// The kernel `group_class` byte and the `GroupClass` enum of agility.proto.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[repr(u8)]
pub enum GroupClass {
    Classical = 0,
    ObsoleteDraft = 1,
    #[serde(rename = "HybridMLKEM")]
    HybridMlkem = 2,
    #[serde(rename = "PureMLKEM")]
    PureMlkem = 3,
}

/// One CycloneDX algorithm component. `id` is the registry name in the bom-ref
/// `algorithm/<id>`. `family` and `curve` use the CycloneDX 1.7.2 enums.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Algorithm {
    pub id: String,
    pub name: String,
    pub primitive: String,
    pub family: Option<String>,
    pub curve: Option<String>,
    pub parameter_set: Option<String>,
    pub mode: Option<String>,
    pub oid: Option<String>,
    /// The named curve of an X.509 `id-ecPublicKey` key with this algorithm.
    pub curve_oid: Option<String>,
    /// The key size for `CryptoSunsetRule` `maxKeySizeBits`, for RSA, ECDSA and NIST ECDH keys.
    pub key_size_bits: Option<u16>,
    pub classical_level: u16,
    pub quantum_level: u8,
    /// A `CryptoSunsetRule` `algorithmClasses` value.
    pub sunset_class: Option<String>,
    pub composite: Option<Composite>,
}

/// The RFC 10073 section 6 parameters of a Composite ML-DSA algorithm. `mldsa` and
/// `traditional` are algorithm ids. `traditional_signature` is the RFC 10073 name of the
/// traditional signature algorithm, for example `ecdsa-with-SHA256`. For `id-RSASSA-PSS`,
/// RFC 10073 section 6.1 fixes the parameters by RSA size.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Composite {
    pub label: String,
    pub mldsa: String,
    pub traditional: String,
    pub traditional_signature: String,
    /// `SHA256`, `SHA512` or `SHAKE256` (64-byte output).
    pub pre_hash: String,
}

/// A TLS named group. `constituents` are algorithm ids in shared-secret order.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NamedGroup {
    #[serde(deserialize_with = "codepoint")]
    pub codepoint: u16,
    /// IANA name.
    pub name: String,
    pub class: GroupClass,
    pub classical_level: u16,
    pub quantum_level: u8,
    #[serde(default)]
    pub constituents: Vec<String>,
    /// The CycloneDX property `valence:hybrid:secretOrder`.
    pub secret_order: Option<String>,
    /// The BoringSSL name for Envoy `ecdh_curves`.
    pub envoy_name: Option<String>,
    pub sunset_class: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CipherSuite {
    #[serde(deserialize_with = "codepoint")]
    pub codepoint: u16,
    pub name: String,
    pub algorithms: Vec<String>,
}

/// A TLS SignatureScheme. It names an algorithm, or a key family when the
/// certificate key decides the algorithm.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignatureScheme {
    #[serde(deserialize_with = "codepoint")]
    pub codepoint: u16,
    pub name: String,
    pub algorithm: Option<String>,
    pub key_family: Option<String>,
}

/// An X.509 algorithm OID whose algorithm depends on the key.
/// Algorithms with their own OID carry it in [`Algorithm::oid`].
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct X509Oid {
    pub oid: String,
    pub name: String,
    pub key_family: String,
}

/// An SSH key exchange method. `constituents` are algorithm ids in shared-secret order.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SshKex {
    pub name: String,
    pub class: GroupClass,
    pub classical_level: u16,
    pub quantum_level: u8,
    #[serde(default)]
    pub constituents: Vec<String>,
    pub sunset_class: String,
}

/// An SSH public key algorithm of a host key: an algorithm, a key family when the key size
/// decides the algorithm (RSA), or the constituents of a composite signature, ML-DSA first.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SshHostKey {
    pub name: String,
    pub algorithm: Option<String>,
    pub key_family: Option<String>,
    #[serde(default)]
    pub constituents: Vec<String>,
}

/// A JWS `alg` value. It names an algorithm or a key family.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct JoseAlg {
    pub alg: String,
    pub algorithm: Option<String>,
    pub key_family: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Registry {
    algorithms: Vec<Algorithm>,
    tls_groups: Vec<NamedGroup>,
    tls_cipher_suites: Vec<CipherSuite>,
    tls_signature_schemes: Vec<SignatureScheme>,
    x509_oids: Vec<X509Oid>,
    ssh_kex: Vec<SshKex>,
    ssh_host_keys: Vec<SshHostKey>,
    jose: Vec<JoseAlg>,
}

static REGISTRY: LazyLock<Registry> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../../../api/registry/registry.json"))
        .expect("the embedded registry.json is valid")
});

fn codepoint<'de, D: Deserializer<'de>>(d: D) -> Result<u16, D::Error> {
    let s = <&str>::deserialize(d)?;
    let hex = s
        .strip_prefix("0x")
        .ok_or_else(|| serde::de::Error::custom(format!("codepoint {s:?} lacks 0x")))?;
    u16::from_str_radix(hex, 16).map_err(serde::de::Error::custom)
}

/// Every TLS named group in file order.
pub fn groups() -> &'static [NamedGroup] {
    &REGISTRY.tls_groups
}

pub fn group(codepoint: u16) -> Option<&'static NamedGroup> {
    groups().iter().find(|g| g.codepoint == codepoint)
}

/// Whether a codepoint names a hybrid or pure ML-KEM group.
pub fn is_pq(codepoint: u16) -> bool {
    group(codepoint).is_some_and(|g| g.class as u8 >= GroupClass::HybridMlkem as u8)
}

pub fn group_by_name(name: &str) -> Option<&'static NamedGroup> {
    groups().iter().find(|g| g.name == name)
}

pub fn group_by_envoy_name(name: &str) -> Option<&'static NamedGroup> {
    groups()
        .iter()
        .find(|g| g.envoy_name.as_deref() == Some(name))
}

pub fn algorithm(id: &str) -> Option<&'static Algorithm> {
    REGISTRY.algorithms.iter().find(|a| a.id == id)
}

pub fn algorithm_by_name(name: &str) -> Option<&'static Algorithm> {
    REGISTRY.algorithms.iter().find(|a| a.name == name)
}

pub fn algorithm_by_oid(oid: &str) -> Option<&'static Algorithm> {
    REGISTRY
        .algorithms
        .iter()
        .find(|a| a.oid.as_deref() == Some(oid))
}

/// The algorithm of an X.509 `id-ecPublicKey` key on the named curve `oid`.
pub fn algorithm_by_curve_oid(oid: &str) -> Option<&'static Algorithm> {
    REGISTRY
        .algorithms
        .iter()
        .find(|a| a.curve_oid.as_deref() == Some(oid))
}

/// The RSA algorithm for a modulus of `bits` bits.
pub fn rsa(bits: u32) -> Option<&'static Algorithm> {
    algorithm(&format!("rsa-{bits}"))
}

pub fn cipher_suite(codepoint: u16) -> Option<&'static CipherSuite> {
    REGISTRY
        .tls_cipher_suites
        .iter()
        .find(|s| s.codepoint == codepoint)
}

pub fn signature_scheme(codepoint: u16) -> Option<&'static SignatureScheme> {
    REGISTRY
        .tls_signature_schemes
        .iter()
        .find(|s| s.codepoint == codepoint)
}

pub fn x509_oid(oid: &str) -> Option<&'static X509Oid> {
    REGISTRY.x509_oids.iter().find(|x| x.oid == oid)
}

pub fn ssh_kex(name: &str) -> Option<&'static SshKex> {
    REGISTRY.ssh_kex.iter().find(|k| k.name == name)
}

pub fn ssh_host_key(name: &str) -> Option<&'static SshHostKey> {
    REGISTRY.ssh_host_keys.iter().find(|k| k.name == name)
}

pub fn jose(alg: &str) -> Option<&'static JoseAlg> {
    REGISTRY.jose.iter().find(|j| j.alg == alg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use GroupClass::*;

    #[test]
    fn known_answers() {
        let groups = [
            (0x001D, "x25519", Classical, 128, 0, None, Some("X25519")),
            (0x0017, "secp256r1", Classical, 128, 0, None, Some("P-256")),
            (0x0018, "secp384r1", Classical, 192, 0, None, Some("P-384")),
            (
                0x6399,
                "X25519Kyber768Draft00",
                ObsoleteDraft,
                128,
                0,
                None,
                None,
            ),
            (
                0x639A,
                "SecP256r1Kyber768Draft00",
                ObsoleteDraft,
                128,
                0,
                None,
                None,
            ),
            (
                0x11EB,
                "SecP256r1MLKEM768",
                HybridMlkem,
                128,
                3,
                Some("ECDH-P256,ML-KEM-768"),
                None,
            ),
            (
                0x11EC,
                "X25519MLKEM768",
                HybridMlkem,
                128,
                3,
                Some("ML-KEM-768,X25519"),
                Some("X25519MLKEM768"),
            ),
            (
                0x11ED,
                "SecP384r1MLKEM1024",
                HybridMlkem,
                192,
                5,
                Some("ECDH-P384,ML-KEM-1024"),
                None,
            ),
            (0x0200, "MLKEM512", PureMlkem, 128, 1, None, None),
            (0x0201, "MLKEM768", PureMlkem, 192, 3, None, None),
            (
                0x0202,
                "MLKEM1024",
                PureMlkem,
                256,
                5,
                None,
                Some("MLKEM1024"),
            ),
        ];
        for (cp, name, class, classical, pq, order, envoy) in groups {
            let g = group(cp).unwrap_or_else(|| panic!("group {cp:#06x} missing"));
            assert_eq!(
                (
                    g.name.as_str(),
                    g.class,
                    g.classical_level,
                    g.quantum_level,
                    g.secret_order.as_deref(),
                    g.envoy_name.as_deref()
                ),
                (name, class, classical, pq, order, envoy),
                "group {cp:#06x}"
            );
        }
        assert_eq!(
            group_by_envoy_name("MLKEM1024").map(|g| g.codepoint),
            Some(0x0202)
        );

        let algorithms = [
            (
                "ml-kem-768",
                "ML-KEM-768",
                Some("ML-KEM"),
                None,
                Some("768"),
                192,
                3,
            ),
            (
                "x25519",
                "X25519",
                Some("ECDH"),
                Some("other/Curve25519"),
                None,
                128,
                0,
            ),
            (
                "ecdh-p256",
                "ECDH-P256",
                Some("ECDH"),
                Some("nist/P-256"),
                None,
                128,
                0,
            ),
            (
                "ml-dsa-44",
                "ML-DSA-44",
                Some("ML-DSA"),
                None,
                Some("44"),
                128,
                2,
            ),
            (
                "ml-dsa-65",
                "ML-DSA-65",
                Some("ML-DSA"),
                None,
                Some("65"),
                192,
                3,
            ),
            (
                "ml-dsa-87",
                "ML-DSA-87",
                Some("ML-DSA"),
                None,
                Some("87"),
                256,
                5,
            ),
            (
                "ecdsa-p384",
                "ECDSA-P384",
                Some("ECDSA"),
                Some("nist/P-384"),
                None,
                192,
                0,
            ),
            (
                "ed25519",
                "Ed25519",
                Some("EdDSA"),
                Some("other/Ed25519"),
                None,
                128,
                0,
            ),
            (
                "aes-128-gcm",
                "AES-128-GCM",
                Some("AES"),
                None,
                Some("128"),
                128,
                1,
            ),
            (
                "aes-256-gcm",
                "AES-256-GCM",
                Some("AES"),
                None,
                Some("256"),
                256,
                5,
            ),
        ];
        for (id, name, family, curve, params, classical, pq) in algorithms {
            let a = algorithm(id).unwrap_or_else(|| panic!("algorithm {id} missing"));
            assert_eq!(
                (
                    a.name.as_str(),
                    a.family.as_deref(),
                    a.curve.as_deref(),
                    a.parameter_set.as_deref(),
                    a.classical_level,
                    a.quantum_level
                ),
                (name, family, curve, params, classical, pq),
                "algorithm {id}"
            );
        }
        for (oid, id) in [
            ("2.16.840.1.101.3.4.3.17", "ml-dsa-44"),
            ("2.16.840.1.101.3.4.3.18", "ml-dsa-65"),
            ("2.16.840.1.101.3.4.3.19", "ml-dsa-87"),
            ("1.3.6.1.5.5.7.6.45", "mldsa65-ecdsa-p256-sha512"),
        ] {
            assert_eq!(
                algorithm_by_oid(oid).map(|a| a.id.as_str()),
                Some(id),
                "OID {oid}"
            );
        }
        for n in 37..=54 {
            let a = algorithm_by_oid(&format!("1.3.6.1.5.5.7.6.{n}")).expect("composite OID");
            let c = a.composite.as_ref().expect("composite parameters");
            assert!(
                a.name.starts_with("id-MLDSA") && a.family.is_none(),
                "composite OID .{n}"
            );
            assert!(
                algorithm(&c.mldsa).is_some() && algorithm(&c.traditional).is_some(),
                "composite OID .{n} components"
            );
        }
        let c = algorithm_by_oid("1.3.6.1.5.5.7.6.47")
            .and_then(|a| a.composite.as_ref())
            .unwrap();
        assert_eq!(
            (
                c.label.as_str(),
                c.traditional.as_str(),
                c.traditional_signature.as_str(),
                c.pre_hash.as_str()
            ),
            (
                "COMPSIG-MLDSA65-ECDSA-BP256-SHA512",
                "ecdsa-brainpoolp256r1",
                "ecdsa-with-SHA256",
                "SHA512"
            )
        );
        assert_eq!(
            algorithm_by_name("id-MLDSA65-ECDSA-P256-SHA512")
                .map(|a| (a.classical_level, a.quantum_level)),
            Some((128, 3))
        );

        for (cp, name, alg) in [
            (0x0904, "mldsa44", "ml-dsa-44"),
            (0x0905, "mldsa65", "ml-dsa-65"),
            (0x0906, "mldsa87", "ml-dsa-87"),
        ] {
            let s = signature_scheme(cp).expect("ML-DSA signature scheme");
            assert_eq!((s.name.as_str(), s.algorithm.as_deref()), (name, Some(alg)));
        }
        assert_eq!(
            cipher_suite(0x1301).map(|s| s.name.as_str()),
            Some("TLS_AES_128_GCM_SHA256")
        );
        assert_eq!(
            cipher_suite(0x1302).map(|s| s.name.as_str()),
            Some("TLS_AES_256_GCM_SHA384")
        );
        assert_eq!(
            cipher_suite(0x1305).map(|s| s.name.as_str()),
            Some("TLS_AES_128_CCM_8_SHA256")
        );
        for alg in ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] {
            assert_eq!(
                jose(alg).and_then(|j| j.algorithm.as_deref()),
                Some(alg.to_lowercase().as_str())
            );
        }
        for name in [
            "mlkem768x25519-sha256",
            "mlkem768nistp256-sha256",
            "mlkem1024nistp384-sha384",
        ] {
            assert_eq!(ssh_kex(name).map(|k| k.class), Some(HybridMlkem), "{name}");
        }
        for (name, alg) in [
            ("ssh-ed25519", "ed25519"),
            ("ecdsa-sha2-nistp256", "ecdsa-p256"),
            ("ssh-mldsa-87", "ml-dsa-87"),
        ] {
            assert_eq!(
                ssh_host_key(name).and_then(|k| k.algorithm.as_deref()),
                Some(alg),
                "{name}"
            );
        }
        assert_eq!(
            ssh_host_key("ssh-rsa").and_then(|k| k.key_family.as_deref()),
            Some("RSA")
        );
        assert_eq!(
            ssh_host_key("ssh-mldsa44-ed25519").map(|k| k.constituents.clone()),
            Some(vec!["ml-dsa-44".to_owned(), "ed25519".to_owned()])
        );
        assert_eq!(
            x509_oid("1.2.840.10045.4.3.2").map(|x| x.key_family.as_str()),
            Some("ECDSA")
        );
        for (oid, id) in [
            ("1.2.840.10045.3.1.7", "ecdsa-p256"),
            ("1.3.132.0.34", "ecdsa-p384"),
            ("1.3.132.0.35", "ecdsa-p521"),
        ] {
            assert_eq!(
                algorithm_by_curve_oid(oid).map(|a| a.id.as_str()),
                Some(id),
                "curve {oid}"
            );
        }
        assert_eq!(rsa(3072).map(|a| a.classical_level), Some(128));
        assert!(rsa(1024).is_none());

        assert_eq!(GroupClass::HybridMlkem as u8, 2);
    }
}
