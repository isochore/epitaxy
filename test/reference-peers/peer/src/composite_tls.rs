// SPDX-License-Identifier: Apache-2.0

//! Composite ML-DSA authentication in TLS 1.3 on rustls. rustls lets a crypto provider add
//! signature verification algorithms and signing keys, so no TLS code changes.
//!
//! draft-ietf-tls-composite-mldsa-00 defines the SignatureScheme names but leaves the values TBD.
//! These peers use the private-use range 0xFE00 to 0xFFFF of the IANA registry: 0xFE10 plus the TBD
//! number. rustls reads a TLS 1.3 codepoint as a TLS 1.2 hash and signature byte pair and drops
//! second bytes 0x00 to 0x02 (anonymous, RSA, DSA), so 0xFE00 plus the TBD number would not work.
//! Only peers that agree on this table interoperate.

use std::net::TcpStream;
use std::path::Path;
use std::sync::{Arc, LazyLock};

use rustls::client::WebPkiServerVerifier;
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms, aws_lc_rs};
use rustls::pki_types::{
    AlgorithmIdentifier, CertificateDer, InvalidSignature, PrivateKeyDer, PrivatePkcs8KeyDer,
    ServerName, SignatureVerificationAlgorithm, SubjectPublicKeyInfoDer,
};
use rustls::server::WebPkiClientVerifier;
use rustls::sign::{CertifiedKey, Signer, SigningKey, SingleCertAndKey};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection,
    SignatureAlgorithm, SignatureScheme, StreamOwned,
};
use serde_json::{Value, json};

use crate::composite::{self, CompositeAlg, CompositeKey};
use crate::{ConnectArgs, finish_client, finish_server, pem};

/// draft-ietf-tls-composite-mldsa-00 section 2 order: TBD1 to TBD7 for the composites that
/// the agent implements.
const SCHEMES: [(&str, u16); 7] = [
    ("id-MLDSA44-ECDSA-P256-SHA256", 0xFE11),
    ("id-MLDSA65-ECDSA-P256-SHA512", 0xFE12),
    ("id-MLDSA65-ECDSA-P384-SHA512", 0xFE13),
    ("id-MLDSA87-ECDSA-P384-SHA512", 0xFE14),
    ("id-MLDSA87-ECDSA-P521-SHA512", 0xFE15),
    ("id-MLDSA44-Ed25519-SHA512", 0xFE16),
    ("id-MLDSA65-Ed25519-SHA512", 0xFE17),
];

fn scheme(alg: CompositeAlg) -> SignatureScheme {
    let (_, v) = SCHEMES
        .iter()
        .find(|(n, _)| *n == alg.name)
        .expect("every supported composite has a scheme");
    SignatureScheme::Unknown(*v)
}

#[derive(Debug)]
struct CompositeVerifier {
    alg: CompositeAlg,
    id: AlgorithmIdentifier,
}

impl SignatureVerificationAlgorithm for CompositeVerifier {
    /// Verifies certificate signatures and CertificateVerify with an empty context, as
    /// draft-ietf-tls-composite-mldsa-00 section 2 and RFC 10073 section 5 require.
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        composite::verify(self.alg, public_key, message, signature, &[])
            .map_err(|_| InvalidSignature)
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        self.id
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.id
    }

    fn fips(&self) -> bool {
        false
    }
}

/// The aws-lc-rs provider with the composite algorithms added to certificate path validation
/// and to the CertificateVerify schemes. rustls takes `'static` tables, so they are built once.
static PROVIDER: LazyLock<Arc<CryptoProvider>> = LazyLock::new(|| {
    let mut p = aws_lc_rs::default_provider();
    let verifiers: &'static [CompositeVerifier] = Vec::leak(
        SCHEMES
            .iter()
            .map(|(name, _)| {
                let alg = CompositeAlg::by_name(name).expect("a supported composite");
                // The contents of the AlgorithmIdentifier SEQUENCE: the OID with absent parameters.
                let id = AlgorithmIdentifier::from_slice(Vec::leak(
                    alg.algorithm_identifier()[2..].to_vec(),
                ));
                CompositeVerifier { alg, id }
            })
            .collect(),
    );
    let base = p.signature_verification_algorithms;
    let mut all = base.all.to_vec();
    let mut mapping = base.mapping.to_vec();
    for v in verifiers {
        all.push(v);
        mapping.push((
            scheme(v.alg),
            Vec::leak(vec![v as &dyn SignatureVerificationAlgorithm]),
        ));
    }
    p.signature_verification_algorithms = WebPkiSupportedAlgorithms {
        all: Vec::leak(all),
        mapping: Vec::leak(mapping),
    };
    Arc::new(p)
});

fn provider(composite: bool) -> Arc<CryptoProvider> {
    if composite {
        PROVIDER.clone()
    } else {
        Arc::new(aws_lc_rs::default_provider())
    }
}

#[derive(Debug)]
struct CompositeSigningKey(Arc<CompositeKey>);

impl SigningKey for CompositeSigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        let s = scheme(self.0.alg);
        offered
            .contains(&s)
            .then(|| Box::new(CompositeSigner(self.0.clone(), s)) as Box<dyn Signer>)
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(SubjectPublicKeyInfoDer::from(self.0.spki()))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::Unknown(0)
    }
}

#[derive(Debug)]
struct CompositeSigner(Arc<CompositeKey>, SignatureScheme);

impl Signer for CompositeSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        self.0.sign(message, &[]).map_err(rustls::Error::General)
    }

    fn scheme(&self) -> SignatureScheme {
        self.1
    }
}

/// A certified key from a PEM chain and a PKCS #8 key: Composite ML-DSA, or any key that the
/// aws-lc-rs provider loads (ML-DSA, ECDSA, Ed25519, RSA).
fn certified_key(chain: &Path, key: &Path) -> Result<Arc<CertifiedKey>, String> {
    let certs: Vec<CertificateDer<'static>> = pem::certificates(chain)?
        .into_iter()
        .map(CertificateDer::from)
        .collect();
    if certs.is_empty() {
        return Err(format!("{}: no certificates", chain.display()));
    }
    let der = pem::private_key(key)?;
    let signing: Arc<dyn SigningKey> = match CompositeKey::from_pkcs8(&der) {
        Ok(k) => Arc::new(CompositeSigningKey(Arc::new(k))),
        Err(_) => PROVIDER
            .key_provider
            .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der.to_vec())))
            .map_err(|e| format!("{}: {e}", key.display()))?,
    };
    Ok(Arc::new(CertifiedKey::new(certs, signing)))
}

fn roots(certificates: Vec<Vec<u8>>) -> Result<Arc<RootCertStore>, String> {
    let mut roots = RootCertStore::empty();
    for c in certificates {
        roots
            .add(CertificateDer::from(c))
            .map_err(|e| format!("trust anchor: {e}"))?;
    }
    Ok(Arc::new(roots))
}

pub struct Server(Arc<ServerConfig>);

impl Server {
    pub fn new(chain: &Path, key: &Path, client_ca: Option<&Path>) -> Result<Self, String> {
        let b = ServerConfig::builder_with_provider(provider(true))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| e.to_string())?;
        let b = match client_ca {
            Some(ca) => b.with_client_cert_verifier(
                WebPkiClientVerifier::builder_with_provider(
                    roots(pem::certificates(ca)?)?,
                    provider(true),
                )
                .build()
                .map_err(|e| e.to_string())?,
            ),
            None => b.with_no_client_auth(),
        };
        Ok(Self(Arc::new(b.with_cert_resolver(Arc::new(
            SingleCertAndKey::from(certified_key(chain, key)?),
        )))))
    }
}

impl crate::Server for Server {
    fn handshake(&self, tcp: TcpStream) -> Result<Value, String> {
        let conn = ServerConnection::new(self.0.clone()).map_err(|e| e.to_string())?;
        let mut s = StreamOwned::new(conn, tcp);
        while s.conn.is_handshaking() {
            s.conn
                .complete_io(&mut s.sock)
                .map_err(|e| format!("handshake: {e}"))?;
        }
        let report = json!({
            "ok": true,
            "group": s.conn.negotiated_key_exchange_group().map(|g| format!("{:?}", g.name())),
            "clientChainLength": s.conn.peer_certificates().map_or(0, |c| c.len()),
        });
        finish_server(&mut s)?;
        s.conn.send_close_notify();
        s.conn.complete_io(&mut s.sock).map_err(|e| e.to_string())?;
        Ok(report)
    }
}

pub fn connect(a: &ConnectArgs, tcp: TcpStream) -> Result<Value, String> {
    let p = provider(!a.without_composite);
    let verifier = WebPkiServerVerifier::builder_with_provider(
        roots(pem::trust_bundle(&a.trust_bundle)?)?,
        p.clone(),
    )
    .build()
    .map_err(|e| e.to_string())?;
    let b = ClientConfig::builder_with_provider(p)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .with_webpki_verifier(verifier);
    let config = match (&a.cert, &a.key) {
        (Some(c), Some(k)) => {
            b.with_client_cert_resolver(Arc::new(SingleCertAndKey::from(certified_key(c, k)?)))
        }
        _ => b.with_no_client_auth(),
    };
    let name = ServerName::try_from(a.server_name.clone()).map_err(|e| e.to_string())?;
    let conn = ClientConnection::new(Arc::new(config), name).map_err(|e| e.to_string())?;
    let mut s = StreamOwned::new(conn, tcp);
    while s.conn.is_handshaking() {
        s.conn
            .complete_io(&mut s.sock)
            .map_err(|e| format!("handshake: {e}"))?;
    }
    let chain = s
        .conn
        .peer_certificates()
        .map(|c| c.iter().map(|c| c.len()).collect::<Vec<_>>())
        .unwrap_or_default();
    let leaf_key = s
        .conn
        .peer_certificates()
        .and_then(|c| pem::key_algorithm(c.first()?));
    let group = s
        .conn
        .negotiated_key_exchange_group()
        .map(|g| format!("{:?}", g.name()));
    let reply = finish_client(&mut s)?;
    Ok(
        json!({"leafKey": leaf_key, "group": group, "chainLength": chain.len(), "certificateBytes": chain.iter().sum::<usize>(), "reply": reply.trim()}),
    )
}
