// SPDX-License-Identifier: Apache-2.0

//! CycloneDX 1.7 synthesis from the posture model, the posture digest, and the parse that a new
//! leader uses to restore the model from its latest published document.
//!
//! The `cyclonedx-bom` crate holds the document model and its 1.7 serialization. Epitaxy adds
//! the RFC 8785 serialization for the digest and the compact output form, because the crate
//! writes only indented JSON.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use cyclonedx_bom::models::bom::{Bom, BomReference, SpecVersion};
use cyclonedx_bom::models::component::{Classification, Component, Components};
use cyclonedx_bom::models::crypto_properties::{
    AlgorithmProperties, CertificateExtension, CertificateProperties, CipherSuite,
    CommonCertificateExtensionName, CryptoAssetType, CryptoFunction, CryptoMode, CryptoPrimitive,
    CryptoProperties, ProtocolProperties, ProtocolType, RelatedCryptographicAsset,
};
use cyclonedx_bom::models::dependency::{Dependencies, Dependency};
use cyclonedx_bom::models::hash::{Hash, HashAlgorithm, HashValue};
use cyclonedx_bom::models::metadata::Metadata;
use cyclonedx_bom::models::property::{Properties, Property};
use cyclonedx_bom::prelude::{DateTime, NormalizedString};
use proto::agility::v1::{Role, Transport, Tunnel};
use registry::Algorithm;
use serde_json::Value;
use wire::x509::CertSummary;

use crate::model::{Cert, MAX_CERTS, Mark, Model, Posture, Secs, TokenAlg, WorkloadKey};

/// The document bound that `epitaxy-apiserver` enforces.
pub const MAX_DOCUMENT_BYTES: usize = 4 << 20;

/// One protocol component: a posture with its verified peer, or without a peer for callers
/// that have no verified identity and for connections that leave the cluster.
pub type Entry = (Option<String>, Posture, Option<Mark>);

fn is_outbound((peer, p, _): &Entry) -> bool {
    peer.is_none() && p.role == Role::Client
}

fn sort(entries: &mut [Entry]) {
    entries.sort_by(|a, b| (&a.1, &a.0).cmp(&(&b.1, &b.0)));
}

/// Names a sorted list of entries without their marks.
pub fn entries_id(entries: &[Entry]) -> String {
    let postures: Vec<_> = entries.iter().map(|(peer, p, _)| (peer, p)).collect();
    let mut id = sha256(&format!("{postures:?}"));
    id.truncate(16);
    id
}

/// What the CBOM of one workload describes.
#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    pub key: WorkloadKey,
    pub entries: Vec<Entry>,
    /// The workload's own certificates, and the CA certificates of the caBundles that call it.
    pub certs: Vec<Cert>,
    /// Certificates that servers presented to the workload. They are an inventory: the levels
    /// and the sunset rules look at the workload's own posture.
    pub peer_certs: Vec<Cert>,
    pub tokens: Vec<TokenAlg>,
    /// `fips140ComplianceMode` of the policy that selects the workload.
    pub fips_mode: Option<String>,
}

impl Snapshot {
    pub fn of(m: &Model, key: &WorkloadKey) -> Self {
        let mut entries: Vec<Entry> = Vec::new();
        if let Some(w) = m.workloads.get(key) {
            entries.extend(
                w.edges
                    .iter()
                    .map(|(k, e)| (Some(k.peer.clone()), e.posture.clone(), e.mark)),
            );
            let postures = w.accepted.keys().chain(w.outbound.keys());
            entries.extend(postures.map(|p| (None, p.clone(), None)));
        }
        sort(&mut entries);
        let c = &m.cluster;
        let mut tokens: BTreeSet<TokenAlg> = BTreeSet::new();
        if c.workload_pods(key).any(|p| p.sa_token) {
            tokens.extend(c.cluster_tokens.iter().cloned());
        }
        if let Some(w) = m.workloads.get(key) {
            tokens.extend(w.jwt_algs.keys().map(|alg| TokenAlg {
                issuer: String::new(),
                alg: alg.clone(),
                algorithm: registry::jose(alg).and_then(|j| j.algorithm.clone()),
            }));
        }
        Snapshot {
            key: key.clone(),
            entries,
            certs: {
                let mut certs = c.workload_certs(key);
                if let Some(w) = m.workloads.get(key) {
                    for (fp, seen) in &w.seen_certs {
                        if let Some(c) = certs.iter_mut().find(|c| &c.summary.sha256 == fp) {
                            c.leaf |= seen.cert.leaf;
                        } else if certs.len() < MAX_CERTS {
                            certs.push(seen.cert.clone());
                        }
                    }
                }
                certs
            },
            peer_certs: m.workloads.get(key).map_or_else(Vec::new, |w| {
                w.peer_certs.values().map(|s| s.cert.clone()).collect()
            }),
            tokens: tokens.into_iter().collect(),
            fips_mode: c.workload_policy(key).map(|p| {
                if p.fips_mode.is_empty() {
                    "Standard".to_owned()
                } else {
                    p.fips_mode.clone()
                }
            }),
        }
    }

    /// `minObservedKemQuantumLevel`: the lowest KEM level of the accepted postures and edges.
    pub fn min_kem_level(&self) -> u8 {
        self.own_entries()
            .map(|e| e.1.kem_level())
            .min()
            .unwrap_or(0)
    }

    /// `minOutboundKemQuantumLevel`: the lowest KEM level of the connections that leave the cluster.
    pub fn outbound_kem_level(&self) -> Option<u8> {
        let outbound = self.entries.iter().filter(|e| is_outbound(e));
        outbound.map(|e| e.1.kem_level()).min()
    }

    /// The entries that set the levels of the workload. An external server decides what it accepts.
    fn own_entries(&self) -> impl Iterator<Item = &Entry> {
        self.entries.iter().filter(|e| !is_outbound(e))
    }

    /// The signature level: the minimum over the served chains and the token
    /// algorithms. 0 when nothing is known, because then nothing proves a quantum level.
    pub fn signature_level(&self) -> u8 {
        let certs = self.certs.iter().map(|c| &c.summary).flat_map(|c| {
            [
                c.key_algorithm().map_or(0, |a| a.quantum_level),
                sig_algorithm(c, &self.certs).map_or(0, |a| a.quantum_level),
            ]
        });
        let wire = self
            .own_entries()
            .filter(|e| !e.1.cert_sig_oid.is_empty())
            .map(|e| registry::algorithm_by_oid(&e.1.cert_sig_oid).map_or(0, |a| a.quantum_level));
        let host_keys = self
            .own_entries()
            .filter(|e| !e.1.ssh_host_key_alg.is_empty())
            .map(|e| host_key_facts(&e.1.ssh_host_key_alg).0);
        let tokens = self.tokens.iter().map(|t| {
            t.algorithm
                .as_deref()
                .and_then(registry::algorithm)
                .map_or(0, |a| a.quantum_level)
        });
        certs
            .chain(wire)
            .chain(host_keys)
            .chain(tokens)
            .min()
            .unwrap_or(0)
    }

    /// The signature level of the served leaf certificates, for the ratchet marks.
    pub fn served_signature_level(&self) -> Option<u8> {
        self.certs
            .iter()
            .filter(|c| c.leaf)
            .map(|Cert { summary: c, .. }| {
                c.key_algorithm()
                    .map_or(0, |a| a.quantum_level)
                    .min(sig_algorithm(c, &self.certs).map_or(0, |a| a.quantum_level))
            })
            .min()
    }

    /// Every registry algorithm in the posture with its sunset class and key size, and the
    /// negotiated group codepoints, for `CryptoSunsetRule` matching.
    pub fn sunset_facts(&self) -> (Vec<(String, Option<u32>)>, BTreeSet<u16>) {
        let mut classes = Vec::new();
        let mut groups = BTreeSet::new();
        for (_, p, _) in &self.entries {
            if p.transport == Transport::Ssh {
                if let Some(k) = registry::ssh_kex(&p.ssh_kex) {
                    classes.push((k.sunset_class.clone(), None));
                }
                if let Some(c) = host_key_facts(&p.ssh_host_key_alg).1 {
                    classes.push((c, None));
                }
            } else if let Some(g) = registry::group(p.named_group) {
                groups.insert(g.codepoint);
                classes.push((g.sunset_class.clone(), None));
            }
        }
        for Cert { summary: c, .. } in &self.certs {
            let bits = c.rsa_modulus_bits;
            for a in [c.key_algorithm(), sig_algorithm(c, &self.certs)]
                .into_iter()
                .flatten()
            {
                if let Some(s) = &a.sunset_class {
                    classes.push((s.clone(), bits));
                }
            }
            if let Some(x) = registry::x509_oid(&c.signature_algorithm_oid) {
                classes.push((x.key_family.clone(), None));
            }
        }
        for t in &self.tokens {
            match t.algorithm.as_deref().and_then(registry::algorithm) {
                Some(a) => classes.extend(a.sunset_class.clone().map(|s| (s, None))),
                None => classes.extend(
                    registry::jose(&t.alg)
                        .and_then(|j| j.key_family.clone())
                        .map(|f| (f, None)),
                ),
            }
        }
        (classes, groups)
    }
}

/// The quantum level and sunset class of an SSH host key algorithm. RSA and unknown names are
/// classical; a composite takes the level of its ML-DSA part.
fn host_key_facts(name: &str) -> (u8, Option<String>) {
    let Some(k) = registry::ssh_host_key(name) else {
        return (0, None);
    };
    if let Some(a) = k.algorithm.as_deref().and_then(registry::algorithm) {
        return (a.quantum_level, a.sunset_class.clone());
    }
    if !k.constituents.is_empty() {
        let q = k
            .constituents
            .iter()
            .filter_map(|id| registry::algorithm(id))
            .map(|a| a.quantum_level)
            .max()
            .unwrap_or(0);
        return (q, Some("CompositeMLDSA".into()));
    }
    (0, k.key_family.clone())
}

/// The signature algorithm of a certificate: by OID, or the key algorithm of its issuer for
/// OIDs such as `ecdsa-with-SHA256` that depend on the issuer key.
fn sig_algorithm(c: &CertSummary, all: &[Cert]) -> Option<&'static Algorithm> {
    registry::algorithm_by_oid(&c.signature_algorithm_oid).or_else(|| {
        all.iter()
            .map(|i| &i.summary)
            .find(|i| i.subject == c.issuer)
            .and_then(CertSummary::key_algorithm)
    })
}

/// A synthesized document.
#[derive(Clone, Debug)]
pub struct Document {
    /// Compact JSON, at most [`MAX_DOCUMENT_BYTES`].
    pub json: Vec<u8>,
    /// `sha256:<64 hex digits>`
    pub digest: String,
    pub timestamp: String,
}

fn property(name: &str, value: &str) -> Property {
    Property::new(name, value)
}

fn crypto_component(
    bom_ref: &str,
    name: &str,
    props: CryptoProperties,
    properties: Vec<Property>,
) -> Component {
    let mut c = Component::new(
        Classification::CryptographicAsset,
        name,
        "",
        Some(bom_ref.to_owned()),
    );
    c.version = None;
    c.crypto_properties = Some(props);
    if !properties.is_empty() {
        c.properties = Some(Properties(properties));
    }
    c
}

fn functions(primitive: &str) -> Vec<CryptoFunction> {
    use CryptoFunction::*;
    match primitive {
        "kem" | "combiner" => vec![Keygen, Encapsulate, Decapsulate],
        "key-agree" => vec![Keygen, Keyderive],
        "signature" => vec![Sign, Verify],
        "ae" => vec![Encrypt, Decrypt],
        _ => vec![],
    }
}

fn algorithm_component(a: &Algorithm) -> Component {
    let mut props = CryptoProperties::new(CryptoAssetType::Algorithm);
    props.oid = a.oid.clone();
    props.algorithm_properties = Some(AlgorithmProperties {
        primitive: Some(CryptoPrimitive::new_unchecked(&a.primitive)),
        algorithm_family: a.family.clone(),
        parameter_set_identifier: a.parameter_set.clone(),
        elliptic_curve: a.curve.clone(),
        mode: a.mode.as_deref().map(CryptoMode::new_unchecked),
        crypto_functions: Some(functions(&a.primitive)).filter(|f| !f.is_empty()),
        classical_security_level: Some(a.classical_level.into()),
        nist_quantum_security_level: Some(a.quantum_level.into()),
        ..AlgorithmProperties::default()
    });
    crypto_component(&format!("algorithm/{}", a.id), &a.name, props, vec![])
}

/// An algorithm component that the registry does not describe, such as a draft group.
fn bare_algorithm(
    bom_ref: &str,
    name: &str,
    primitive: &str,
    classical: Option<u16>,
    quantum: u8,
    properties: Vec<Property>,
) -> Component {
    let mut props = CryptoProperties::new(CryptoAssetType::Algorithm);
    props.algorithm_properties = Some(AlgorithmProperties {
        primitive: Some(CryptoPrimitive::new_unchecked(primitive)),
        crypto_functions: Some(functions(primitive)).filter(|f| !f.is_empty()),
        classical_security_level: classical.map(u32::from),
        nist_quantum_security_level: Some(quantum.into()),
        ..AlgorithmProperties::default()
    });
    crypto_component(bom_ref, name, props, properties)
}

/// The components of one document, keyed by bom-ref, and the dependencies.
#[derive(Default)]
struct Graph {
    components: BTreeMap<String, Component>,
    deps: BTreeMap<String, BTreeSet<String>>,
}

impl Graph {
    fn algorithm(&mut self, a: &Algorithm) -> String {
        let r = format!("algorithm/{}", a.id);
        self.components
            .entry(r.clone())
            .or_insert_with(|| algorithm_component(a));
        r
    }

    fn depend(&mut self, from: &str, to: impl IntoIterator<Item = String>) {
        self.deps.entry(from.to_owned()).or_default().extend(to);
    }

    /// The component of a key exchange with registry constituents: the constituent itself, or
    /// a combiner that depends on its constituents through top-level `dependencies`, because
    /// the schema allows `relatedCryptographicAssets` on no algorithm.
    fn key_exchange(
        &mut self,
        name: &str,
        constituents: &[String],
        classical: u16,
        quantum: u8,
        mut properties: Vec<Property>,
    ) -> String {
        let parts: Vec<&Algorithm> = constituents
            .iter()
            .filter_map(|id| registry::algorithm(id))
            .collect();
        if let [single] = parts.as_slice() {
            return self.algorithm(single);
        }
        let r = format!("algorithm/{}", name.to_lowercase());
        let primitive = if parts.is_empty() && quantum == 0 && !name.contains("Kyber") {
            "key-agree"
        } else {
            "combiner"
        };
        properties.sort_by(|a, b| a.name.cmp(&b.name));
        self.components.entry(r.clone()).or_insert_with(|| {
            bare_algorithm(&r, name, primitive, Some(classical), quantum, properties)
        });
        let refs: Vec<String> = parts.iter().map(|a| self.algorithm(a)).collect();
        if !refs.is_empty() {
            self.depend(&r, refs);
        }
        r
    }

    fn group(&mut self, codepoint: u16) -> String {
        let cp = format!("0x{codepoint:04X}");
        match registry::group(codepoint) {
            Some(g) => {
                let mut props = vec![property("epitaxy:tls:namedGroup", &cp)];
                if let Some(order) = &g.secret_order {
                    props.push(property("epitaxy:hybrid:secretOrder", order));
                }
                self.key_exchange(
                    &g.name,
                    &g.constituents,
                    g.classical_level,
                    g.quantum_level,
                    props,
                )
            }
            None => {
                let r = format!("algorithm/group-{}", cp.to_lowercase());
                self.components.entry(r.clone()).or_insert_with(|| {
                    bare_algorithm(
                        &r,
                        &cp,
                        "unknown",
                        None,
                        0,
                        vec![property("epitaxy:tls:namedGroup", &cp)],
                    )
                });
                r
            }
        }
    }

    /// The component of an SSH host key algorithm: the registry algorithm, or a signature
    /// component for a composite (depending on its constituents) or an RSA key of unknown size.
    fn host_key(&mut self, name: &str) -> String {
        let hk = registry::ssh_host_key(name);
        if let Some(a) = hk
            .and_then(|k| k.algorithm.as_deref())
            .and_then(registry::algorithm)
        {
            return self.algorithm(a);
        }
        let r = format!("algorithm/ssh-{}", name.to_lowercase());
        let parts: Vec<&Algorithm> = hk
            .into_iter()
            .flat_map(|k| &k.constituents)
            .filter_map(|id| registry::algorithm(id))
            .collect();
        let (classical, quantum) = match parts.as_slice() {
            [] => (None, 0),
            p => (
                p.iter().map(|a| a.classical_level).min(),
                p.iter().map(|a| a.quantum_level).max().unwrap_or(0),
            ),
        };
        let props = vec![property("epitaxy:ssh:hostKeyAlgorithm", name)];
        self.components
            .entry(r.clone())
            .or_insert_with(|| bare_algorithm(&r, name, "signature", classical, quantum, props));
        let refs: Vec<String> = parts.iter().map(|a| self.algorithm(a)).collect();
        if !refs.is_empty() {
            self.depend(&r, refs);
        }
        r
    }

    fn certificate(&mut self, cert: &Cert, all: &[Cert], peer: bool) -> String {
        let c = &cert.summary;
        let hex = hex(&c.sha256);
        let r = format!("certificate/{}", &hex[..16]);
        if self.components.contains_key(&r) {
            return r;
        }
        let mut related = Vec::new();
        let mut deps = Vec::new();
        for (kind, alg) in [
            ("signatureAlgorithm", sig_algorithm(c, all)),
            ("publicKeyAlgorithm", c.key_algorithm()),
        ] {
            if let Some(a) = alg {
                let ar = self.algorithm(a);
                related.push(RelatedCryptographicAsset {
                    asset_type: Some(kind.to_owned()),
                    reference: Some(BomReference::new(&ar)),
                });
                deps.push(ar);
            }
        }
        let mut ext = Vec::new();
        if let Some(ku) = c.key_usage {
            ext.push(CertificateExtension::Common {
                name: CommonCertificateExtensionName::KeyUsage,
                value: key_usage_names(ku),
            });
        }
        if c.is_ca {
            ext.push(CertificateExtension::Common {
                name: CommonCertificateExtensionName::BasicConstraints,
                value: "CA:TRUE".to_owned(),
            });
        }
        if !c.alt_names.is_empty() {
            ext.push(CertificateExtension::Common {
                name: CommonCertificateExtensionName::SubjectAlternativeName,
                value: c.alt_names.join(","),
            });
        }
        let mut props = CryptoProperties::new(CryptoAssetType::Certificate);
        props.certificate_properties = Some(CertificateProperties {
            serial_number: Some(hex_of(&c.serial)),
            subject_name: Some(c.subject.clone()).filter(|s| !s.is_empty()),
            issuer_name: Some(c.issuer.clone()),
            not_valid_before: DateTime::try_from(crate::rfc3339(c.not_before)).ok(),
            not_valid_after: DateTime::try_from(crate::rfc3339(c.not_after)).ok(),
            certificate_format: Some("X.509".to_owned()),
            fingerprint: Some(Hash {
                alg: HashAlgorithm::SHA_256,
                content: HashValue(hex),
            }),
            certificate_extensions: Some(ext).filter(|e| !e.is_empty()),
            related_cryptographic_assets: Some(related).filter(|r| !r.is_empty()),
            ..CertificateProperties::default()
        });
        let mut cert_props = vec![property("epitaxy:certificate:source", cert.source.name())];
        if peer {
            cert_props.push(property("epitaxy:certificate:role", "peer"));
        }
        // RFC 10073 section 5.2 restricts the KeyUsage of composite ML-DSA keys; peers reject others.
        match c.check_composite_key_usage() {
            Ok(()) => {}
            Err(wire::x509::KeyUsageError::Forbidden(bits)) => {
                cert_props.push(property(
                    "epitaxy:certificate:keyUsageViolation",
                    &format!("forbidden 0x{bits:03x}"),
                ));
            }
            Err(wire::x509::KeyUsageError::NoSignatureBit) => {
                cert_props.push(property(
                    "epitaxy:certificate:keyUsageViolation",
                    "no signature bit",
                ));
            }
        }
        let name = match c.display_name() {
            "" => &r,
            name => name,
        };
        self.components
            .insert(r.clone(), crypto_component(&r, name, props, cert_props));
        if !deps.is_empty() {
            self.depend(&r, deps);
        }
        r
    }
}

fn sha256(s: &str) -> String {
    let sum = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, s.as_bytes());
    hex(sum.as_ref())
}

fn hex(b: &[u8]) -> String {
    b.iter().fold(String::new(), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

fn hex_of(serial: &[u8]) -> String {
    let trimmed = match serial {
        [0, rest @ ..] if !rest.is_empty() => rest,
        s => s,
    };
    hex(trimmed)
}

const KEY_USAGE: [&str; 9] = [
    "digitalSignature",
    "nonRepudiation",
    "keyEncipherment",
    "dataEncipherment",
    "keyAgreement",
    "keyCertSign",
    "cRLSign",
    "encipherOnly",
    "decipherOnly",
];

fn key_usage_names(ku: u16) -> String {
    KEY_USAGE
        .iter()
        .enumerate()
        .filter(|(i, _)| ku & (1 << i) != 0)
        .map(|(_, n)| *n)
        .collect::<Vec<_>>()
        .join(",")
}

fn tunnel_name(t: Tunnel) -> &'static str {
    match t {
        Tunnel::None => "none",
        Tunnel::Hbone => "hbone",
        Tunnel::Wireguard => "wireguard",
    }
}

fn role_name(r: Role) -> &'static str {
    match r {
        Role::Server => "server",
        Role::Client => "client",
        Role::Unspecified => "unspecified",
    }
}

fn tls_name(v: u16) -> String {
    match v {
        0x0304 => "1.3".into(),
        0x0303 => "1.2".into(),
        0x0302 => "1.1".into(),
        0x0301 => "1.0".into(),
        v => format!("0x{v:04X}"),
    }
}

/// QUIC version 1 (RFC 9000) and version 2 (RFC 9369) by number, others in hexadecimal.
fn quic_name(v: u32) -> String {
    match v {
        0 => String::new(),
        1 => "1".into(),
        0x6b33_43cf => "2".into(),
        v => format!("0x{v:08x}"),
    }
}

fn quic_value(s: &str) -> u32 {
    match s {
        "1" => 1,
        "2" => 0x6b33_43cf,
        s => s
            .strip_prefix("0x")
            .and_then(|h| u32::from_str_radix(h, 16).ok())
            .unwrap_or(0),
    }
}

fn tls_value(s: &str) -> u16 {
    match s {
        "1.3" => 0x0304,
        "1.2" => 0x0303,
        "1.1" => 0x0302,
        "1.0" => 0x0301,
        s => s
            .strip_prefix("0x")
            .and_then(|h| u16::from_str_radix(h, 16).ok())
            .unwrap_or(0),
    }
}

/// Builds the CBOM of a snapshot at `now`.
pub fn document(s: &Snapshot, now: Secs) -> Result<Document, String> {
    let mut g = Graph::default();
    let workload_ref = s.key.bom_ref();
    // Certificate components first, with their source; protocols then reference them.
    for c in &s.certs {
        g.certificate(c, &s.certs, false);
    }
    let peers: Vec<String> = s
        .peer_certs
        .iter()
        .map(|c| g.certificate(c, &s.peer_certs, true))
        .collect();
    let leaves: Vec<&Cert> = s.certs.iter().filter(|c| c.leaf).collect();
    // The leaf key decides the TLS 1.3 SignatureScheme of an ML-DSA or EdDSA certificate.
    let schemes: BTreeSet<String> = leaves
        .iter()
        .filter_map(|c| c.summary.key_algorithm())
        .flat_map(|a| {
            (0x0400..=0x0906u16).filter_map(move |cp| {
                registry::signature_scheme(cp)
                    .filter(|sch| sch.algorithm.as_deref() == Some(a.id.as_str()))
                    .map(|sch| sch.name.clone())
            })
        })
        .collect();
    let mut protocols = Vec::new();
    for (n, (peer, p, mark)) in s.entries.iter().enumerate() {
        let r = format!("protocol/{}/{}", s.key.name, n + 1);
        let mut related = Vec::new();
        let mut deps = Vec::new();
        let mut props = vec![
            property("epitaxy:role", role_name(p.role)),
            property("epitaxy:tunnel", tunnel_name(p.tunnel)),
        ];
        if let Some(peer) = peer {
            props.push(property("epitaxy:edge:peer", peer));
        }
        if let Some(mode) = &s.fips_mode {
            props.push(property("epitaxy:fips:mode", mode));
            if mode == "StrictSp80056C" {
                props.push(property("epitaxy:fips:pqStrengthClaimed", "false"));
            }
        }
        if let Some(m) = mark {
            props.push(property("epitaxy:ratchet:kemLevel", &m.kem.to_string()));
            props.push(property(
                "epitaxy:ratchet:tlsVersion",
                &format!("0x{:04X}", m.tls),
            ));
            if let Some(sig) = m.sig {
                props.push(property("epitaxy:ratchet:signatureLevel", &sig.to_string()));
            }
        }
        let mut pp = ProtocolProperties::default();
        let name;
        if p.transport == Transport::Ssh {
            name = "SSH-2.0".to_owned();
            pp.protocol_type = Some(ProtocolType::Ssh);
            pp.version = Some("2.0".into());
            if !p.ssh_kex.is_empty() {
                props.push(property("epitaxy:ssh:kex", &p.ssh_kex));
                let kr = match registry::ssh_kex(&p.ssh_kex) {
                    Some(k) => g.key_exchange(
                        &k.name,
                        &k.constituents,
                        k.classical_level,
                        k.quantum_level,
                        vec![property("epitaxy:ssh:kex", &k.name)],
                    ),
                    None => {
                        let r = format!("algorithm/ssh-{}", p.ssh_kex.to_lowercase());
                        g.components.entry(r.clone()).or_insert_with(|| {
                            bare_algorithm(
                                &r,
                                &p.ssh_kex,
                                "unknown",
                                None,
                                0,
                                vec![property("epitaxy:ssh:kex", &p.ssh_kex)],
                            )
                        });
                        r
                    }
                };
                related.push(("algorithm", kr.clone()));
                deps.push(kr);
            }
            if !p.ssh_host_key_alg.is_empty() {
                props.push(property(
                    "epitaxy:ssh:hostKeyAlgorithm",
                    &p.ssh_host_key_alg,
                ));
                let hr = g.host_key(&p.ssh_host_key_alg);
                related.push(("signature", hr.clone()));
                deps.push(hr);
            }
        } else {
            let quic = p.transport == Transport::Quic;
            name = if quic {
                "QUIC".to_owned()
            } else {
                format!("TLSv{}", tls_name(p.tls_version))
            };
            pp.protocol_type = Some(if quic {
                ProtocolType::Quic
            } else {
                ProtocolType::Tls
            });
            pp.version = Some(if quic {
                quic_name(p.quic_version)
            } else {
                tls_name(p.tls_version)
            })
            .filter(|v| !v.is_empty());
            let suite = registry::cipher_suite(p.cipher_suite);
            let suite_algs: Vec<String> = suite
                .map(|cs| {
                    cs.algorithms
                        .iter()
                        .filter_map(|id| registry::algorithm(id))
                        .map(|a| g.algorithm(a))
                        .collect()
                })
                .unwrap_or_default();
            deps.extend(suite_algs.iter().cloned());
            let mut tls_groups = Vec::new();
            if p.named_group != 0 {
                props.push(property(
                    "epitaxy:tls:namedGroup",
                    &format!("0x{:04X}", p.named_group),
                ));
                let gr = g.group(p.named_group);
                tls_groups.push(
                    registry::group(p.named_group)
                        .map_or_else(|| format!("0x{:04X}", p.named_group), |x| x.name.clone()),
                );
                related.push(("algorithm", gr.clone()));
                deps.push(gr);
            }
            let server = p.role == Role::Server;
            pp.cipher_suites = Some(vec![CipherSuite {
                name: Some(
                    suite.map_or_else(|| format!("0x{:04X}", p.cipher_suite), |cs| cs.name.clone()),
                ),
                algorithms: Some(suite_algs.iter().map(BomReference::new).collect())
                    .filter(|v: &Vec<_>| !v.is_empty()),
                identifiers: Some(vec![
                    format!("0x{:02X}", p.cipher_suite >> 8),
                    format!("0x{:02X}", p.cipher_suite & 0xff),
                ]),
                tls_groups: Some(tls_groups).filter(|v| !v.is_empty()),
                tls_signature_schemes: Some(schemes.iter().cloned().collect())
                    .filter(|v: &Vec<_>| server && !v.is_empty()),
            }]);
            if !p.cert_sig_oid.is_empty() {
                props.push(property("epitaxy:cert:signatureAlgorithm", &p.cert_sig_oid));
            }
            if server {
                let served: Vec<&&Cert> = leaves
                    .iter()
                    .filter(|c| {
                        p.cert_sig_oid.is_empty()
                            || c.summary.signature_algorithm_oid == p.cert_sig_oid
                    })
                    .collect();
                for c in &served {
                    let cr = g.certificate(c, &s.certs, false);
                    related.push(("certificate", cr.clone()));
                    deps.push(cr);
                }
                if served.is_empty()
                    && let Some(a) = registry::algorithm_by_oid(&p.cert_sig_oid)
                {
                    let ar = g.algorithm(a);
                    related.push(("signatureAlgorithm", ar.clone()));
                    deps.push(ar);
                }
            }
        }
        related.sort();
        related.dedup();
        pp.related_cryptographic_assets = Some(
            related
                .into_iter()
                .map(|(t, r)| RelatedCryptographicAsset {
                    asset_type: Some(t.to_owned()),
                    reference: Some(BomReference::new(r)),
                })
                .collect(),
        )
        .filter(|v: &Vec<_>| !v.is_empty());
        let mut cp = CryptoProperties::new(CryptoAssetType::Protocol);
        cp.protocol_properties = Some(pp);
        props.sort_by_cached_key(|p| (p.name.clone(), p.value.to_string()));
        g.components
            .insert(r.clone(), crypto_component(&r, &name, cp, props));
        g.depend(&r, deps);
        protocols.push(r);
    }
    let mut workload_deps = protocols;
    workload_deps.extend(peers);
    for t in &s.tokens {
        let r = match t.algorithm.as_deref().and_then(registry::algorithm) {
            Some(a) => g.algorithm(a),
            None => {
                let r = format!("algorithm/jose-{}", t.alg.to_lowercase());
                g.components.entry(r.clone()).or_insert_with(|| {
                    bare_algorithm(
                        &r,
                        &t.alg,
                        "signature",
                        None,
                        0,
                        vec![property("epitaxy:token:alg", &t.alg)],
                    )
                });
                r
            }
        };
        workload_deps.push(r);
    }
    g.depend(&workload_ref, workload_deps);

    let components: Vec<Component> = g.components.into_values().collect();
    let dependencies: Vec<Dependency> = g
        .deps
        .into_iter()
        .map(|(r, d)| Dependency {
            dependency_ref: r,
            dependencies: d.into_iter().collect(),
            provides: vec![],
        })
        .collect();

    let timestamp = crate::rfc3339(i64::try_from(now).unwrap_or(i64::MAX));
    let mut meta_component = Component::new(
        Classification::Application,
        &s.key.name,
        "",
        Some(workload_ref.clone()),
    );
    meta_component.version = None;
    meta_component.group = Some(NormalizedString::new(&s.key.namespace));
    let mut bom = Bom {
        spec_version: SpecVersion::V1_7,
        metadata: Some(Metadata {
            timestamp: Some(DateTime::try_from(timestamp.clone()).map_err(|e| e.to_string())?),
            component: Some(meta_component),
            ..Metadata::default()
        }),
        components: Some(Components(components)),
        dependencies: Some(Dependencies(dependencies)),
        ..Bom::default()
    };
    let digest = posture_digest(&to_value(bom.clone())?)?;
    let mut props = vec![
        property("epitaxy:workload:kind", &s.key.kind),
        property("epitaxy:posture:digest", &digest),
    ];
    props.extend(s.tokens.iter().map(|t| {
        let issuer = if t.issuer.is_empty() {
            "workload"
        } else {
            &t.issuer
        };
        property("epitaxy:token:alg", &format!("{} {issuer}", t.alg))
    }));
    if let Some(c) = bom.metadata.as_mut().and_then(|m| m.component.as_mut()) {
        c.properties = Some(Properties(props));
    }
    let json = serde_json::to_vec(&to_value(bom)?).map_err(|e| e.to_string())?;
    if json.len() > MAX_DOCUMENT_BYTES {
        return Err(format!(
            "document has {} bytes, the limit is {MAX_DOCUMENT_BYTES}",
            json.len()
        ));
    }
    Ok(Document {
        json,
        digest,
        timestamp,
    })
}

fn to_value(bom: Bom) -> Result<Value, String> {
    let mut out = Vec::new();
    bom.output_as_json(&mut out, SpecVersion::V1_7)
        .map_err(|e| e.to_string())?;
    serde_json::from_slice(&out).map_err(|e| e.to_string())
}

/// SHA-256 over the RFC 8785 form of `{"components": [...], "dependencies": [...]}`, with both
/// arrays sorted by `bom-ref` and `ref`. Metadata and timestamps stay out, so the digest changes
/// only with the posture.
pub fn posture_digest(doc: &Value) -> Result<String, String> {
    let sorted = |field: &str, key: &str| -> Value {
        let mut items = doc
            .get(field)
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        items.sort_by(|a, b| {
            a.get(key)
                .and_then(Value::as_str)
                .cmp(&b.get(key).and_then(Value::as_str))
        });
        Value::Array(items)
    };
    let obj = serde_json::json!({
        "components": sorted("components", "bom-ref"),
        "dependencies": sorted("dependencies", "ref"),
    });
    let mut canonical = String::new();
    jcs(&obj, &mut canonical)?;
    Ok(format!("sha256:{}", sha256(&canonical)))
}

/// RFC 8785 for documents without floating point numbers. Keys sort by UTF-16 code units.
pub fn jcs(v: &Value, out: &mut String) -> Result<(), String> {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) if n.is_i64() || n.is_u64() => {
            let _ = write!(out, "{n}");
        }
        Value::Number(n) => return Err(format!("number {n} is not an integer")),
        Value::String(s) => string(s, out),
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                jcs(x, out)?;
            }
            out.push(']');
        }
        Value::Object(o) => {
            let mut keys: Vec<&String> = o.keys().collect();
            keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (i, k) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                string(k, out);
                out.push(':');
                jcs(&o[k], out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// The workload, posture digest and protocol entries of a published document, for a new
/// leader.
pub fn parse(doc: &[u8]) -> Result<(String, String, Vec<Entry>), String> {
    let v: Value = serde_json::from_slice(doc).map_err(|e| format!("parse CBOM: {e}"))?;
    let meta = &v["metadata"]["component"];
    let workload = meta["bom-ref"].as_str().unwrap_or_default().to_owned();
    let digest = props(meta)
        .get("epitaxy:posture:digest")
        .cloned()
        .unwrap_or_default();
    let mut entries = Vec::new();
    for c in v["components"].as_array().into_iter().flatten() {
        let cp = &c["cryptoProperties"];
        if cp["assetType"] != "protocol" {
            continue;
        }
        let pp = &cp["protocolProperties"];
        let pr = props(c);
        let get = |k: &str| pr.get(k).cloned().unwrap_or_default();
        let transport = match pp["type"].as_str() {
            Some("ssh") => Transport::Ssh,
            Some("quic") => Transport::Quic,
            _ => Transport::TcpTls,
        };
        let hexval = |s: &str| {
            s.strip_prefix("0x")
                .and_then(|h| u16::from_str_radix(h, 16).ok())
        };
        let suite = &pp["cipherSuites"][0]["identifiers"];
        let cipher = match (
            suite[0].as_str().and_then(hexval),
            suite[1].as_str().and_then(hexval),
        ) {
            (Some(a), Some(b)) => a << 8 | b,
            _ => 0,
        };
        let tls_version = match transport {
            Transport::Quic => 0x0304,
            Transport::Ssh => 0,
            _ => tls_value(pp["version"].as_str().unwrap_or_default()),
        };
        let posture = Posture {
            transport,
            role: match get("epitaxy:role").as_str() {
                "server" => Role::Server,
                "client" => Role::Client,
                _ => Role::Unspecified,
            },
            tls_version,
            cipher_suite: cipher,
            named_group: hexval(&get("epitaxy:tls:namedGroup")).unwrap_or(0),
            tunnel: match get("epitaxy:tunnel").as_str() {
                "hbone" => Tunnel::Hbone,
                "wireguard" => Tunnel::Wireguard,
                _ => Tunnel::None,
            },
            cert_sig_oid: get("epitaxy:cert:signatureAlgorithm"),
            ssh_kex: get("epitaxy:ssh:kex"),
            ssh_host_key_alg: get("epitaxy:ssh:hostKeyAlgorithm"),
            quic_version: if transport == Transport::Quic {
                quic_value(pp["version"].as_str().unwrap_or_default())
            } else {
                0
            },
        };
        let mark = pr
            .get("epitaxy:ratchet:kemLevel")
            .and_then(|k| k.parse().ok())
            .map(|kem| Mark {
                kem,
                sig: pr
                    .get("epitaxy:ratchet:signatureLevel")
                    .and_then(|s| s.parse().ok()),
                tls: hexval(&get("epitaxy:ratchet:tlsVersion")).unwrap_or(0),
            });
        entries.push((pr.get("epitaxy:edge:peer").cloned(), posture, mark));
    }
    sort(&mut entries);
    Ok((workload, digest, entries))
}

fn props(c: &Value) -> BTreeMap<String, String> {
    c["properties"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|p| {
            Some((
                p["name"].as_str()?.to_owned(),
                p["value"].as_str()?.to_owned(),
            ))
        })
        .collect()
}

#[cfg(test)]
mod tests;
