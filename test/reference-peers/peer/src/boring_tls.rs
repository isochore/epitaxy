// SPDX-License-Identifier: Apache-2.0

//! Trust Anchor Identifiers and Merkle Tree Certificates on BoringSSL. BoringSSL implements the
//! trust_anchors extension, credential selection by trust anchor ID and the empty extension in the
//! first CertificateEntry (draft-ietf-tls-trust-anchor-ids-08 sections 5.4 to 5.6) for server
//! certificates. A custom verify callback checks Merkle Tree certificates against the trust bundle.

use std::net::TcpStream;
use std::path::Path;
use std::sync::{Arc, Mutex};

use boring::crypto_buffer::CryptoBuffer;
use boring::pkey::PKey;
use boring::ssl::{
    SslAlert, SslConnector, SslContext, SslContextBuilder, SslCredential, SslMethod, SslRef,
    SslVerifyError, SslVerifyMode, SslVersion, TrustAnchorIdList,
};
use boring::stack::Stack;
use boring::x509::store::X509StoreBuilder;
use boring::x509::verify::X509VerifyFlags;
use boring::x509::{X509, X509StoreContext};
use foreign_types::ForeignType;
use serde_json::{Value, json};

use crate::{ConnectArgs, Feature, finish_client, finish_server, mtc, pem};

const GROUPS: &str = "X25519MLKEM768:X25519";

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

pub struct Server(SslContext);

impl Server {
    /// Adds one credential per path of the credential list, each with its
    /// CertificatePropertyList and issuer matching, in file order, then the fallback chain
    /// without issuer matching (draft-ietf-tls-trust-anchor-ids-08 section 5.4.1).
    pub fn new(credentials: &Path, key: &Path, fallback: Option<&Path>) -> Result<Self, String> {
        let pkey = PKey::private_key_from_pkcs8(&pem::private_key(key)?)
            .map_err(|e| format!("{}: {e}", key.display()))?;
        let mut b = SslContextBuilder::new(SslMethod::tls()).map_err(err)?;
        b.set_min_proto_version(Some(SslVersion::TLS1_3))
            .map_err(err)?;
        b.set_curves_list(GROUPS).map_err(err)?;
        let add = |b: &mut SslContextBuilder,
                   chain: &[Vec<u8>],
                   properties: Option<&[u8]>|
         -> Result<(), String> {
            let mut c = SslCredential::new_x509().map_err(err)?;
            let buffers = chain
                .iter()
                .map(|c| CryptoBuffer::copy_from_slice(c))
                .collect::<Result<Vec<_>, _>>()
                .map_err(err)?;
            c.set_cert_chain(&buffers).map_err(err)?;
            c.set_private_key(&pkey).map_err(err)?;
            let c = c.build();
            if let Some(p) = properties {
                let p = CryptoBuffer::copy_from_slice(p).map_err(err)?;
                set_properties(&c, &p)?;
            }
            b.add_credential(&c).map_err(err)
        };
        if fallback.is_none() || credentials.exists() {
            for p in pem::credential_list(credentials)? {
                add(&mut b, &p.chain, Some(&p.properties))?;
            }
        }
        if let Some(f) = fallback {
            add(&mut b, &pem::certificates(f)?, None)?;
        }
        Ok(Self(b.build()))
    }
}

/// `SSL_CREDENTIAL_set1_certificate_properties` and `SSL_CREDENTIAL_set_must_match_issuer`,
/// which the boring crate does not wrap.
#[allow(unsafe_code)]
fn set_properties(c: &SslCredential, properties: &CryptoBuffer) -> Result<(), String> {
    // SAFETY: both pointers come from live owned objects. BoringSSL copies what it keeps and
    // takes its own reference to the buffer.
    let ok = unsafe {
        boring_sys::SSL_CREDENTIAL_set1_certificate_properties(c.as_ptr(), properties.as_ptr())
    };
    if ok != 1 {
        return Err("invalid CertificatePropertyList".into());
    }
    // SAFETY: as above.
    unsafe { boring_sys::SSL_CREDENTIAL_set_must_match_issuer(c.as_ptr(), 1) };
    Ok(())
}

impl crate::Server for Server {
    fn handshake(&self, tcp: TcpStream) -> Result<Value, String> {
        let ssl = boring::ssl::Ssl::new(&self.0).map_err(err)?;
        let mut s = ssl.accept(tcp).map_err(|e| format!("handshake: {e}"))?;
        let report = json!({"ok": true, "group": s.ssl().curve_name()});
        finish_server(&mut s)?;
        // The client reads to the end, so a missing close_notify only shortens the log.
        let _ = s.shutdown();
        Ok(report)
    }
}

#[derive(Default)]
struct Verification {
    matched: bool,
    available: Vec<String>,
    chain: Vec<usize>,
    leaf_key: Option<String>,
    landmark: Option<bool>,
    trusted_subtree: Option<bool>,
    error: Option<String>,
}

pub fn connect(a: &ConnectArgs, tcp: TcpStream) -> Result<Value, String> {
    let mut bundle = pem::trust_bundle(&a.trust_bundle)?;
    if a.tls == Feature::Mtc {
        bundle = mtc::expand(&bundle)?;
    }
    let mut b = SslConnector::builder(SslMethod::tls()).map_err(err)?;
    b.set_min_proto_version(Some(SslVersion::TLS1_3))
        .map_err(err)?;
    b.set_curves_list(GROUPS).map_err(err)?;
    let (ids, rp) = match a.tls {
        Feature::Mtc => {
            let rp = mtc::RelyingParty::new(&bundle, std::time::SystemTime::now())?;
            (rp.trust_anchor_ids(), Some(rp))
        }
        _ => (
            bundle
                .iter()
                .filter_map(|c| pem::trust_anchor_id(c))
                .collect(),
            None,
        ),
    };
    if !a.no_trust_anchors {
        let list = TrustAnchorIdList::new(&ids).map_err(err)?;
        b.set_requested_trust_anchors(&list).map_err(err)?;
    }
    let mut store = X509StoreBuilder::new().map_err(err)?;
    for c in &bundle {
        store
            .add_cert(X509::from_der(c).map_err(err)?)
            .map_err(err)?;
    }
    // Short-lived intermediates in the bundle are trust anchors (section 9.5).
    let mut flags = X509VerifyFlags::PARTIAL_CHAIN;
    if a.native_verify {
        flags |=
            X509VerifyFlags::from_bits_retain(boring_sys::X509_V_FLAG_USE_MTC_DRAFT_PLANTS_07 as _);
    }
    store.set_flags(flags);
    let store = Arc::new(store.build());
    let result = Arc::new(Mutex::new(Verification::default()));
    let (r, name, use_rp) = (
        result.clone(),
        a.server_name.clone(),
        rp.map(Arc::new).filter(|_| !a.native_verify),
    );
    b.set_custom_verify_callback(SslVerifyMode::PEER, move |ssl| {
        let mut v = r.lock().expect("no panic holds the lock");
        let outcome = verify(ssl, &store, &name, use_rp.as_deref(), &mut v);
        if let Err(e) = &outcome {
            v.error = Some(e.clone());
        }
        outcome.map_err(|_| SslVerifyError::Invalid(SslAlert::BAD_CERTIFICATE))
    });
    let mut s = b
        .build()
        .configure()
        .map(|mut c| {
            c.set_verify_hostname(false);
            c
        })
        .map_err(err)?
        .connect(&a.server_name, tcp)
        .map_err(|e| {
            let v = result.lock().expect("no panic holds the lock");
            format!(
                "handshake: {e}{}",
                v.error
                    .as_ref()
                    .map(|e| format!(": {e}"))
                    .unwrap_or_default()
            )
        })?;
    let group = s.ssl().curve_name();
    let reply = finish_client(&mut s)?;
    let v = result.lock().expect("no panic holds the lock");
    Ok(json!({
        "group": group,
        "leafKey": v.leaf_key,
        "requestedTrustAnchors": if a.no_trust_anchors { vec![] } else { ids.iter().map(|i| pem::dotted(i)).collect() },
        "matchedTrustAnchor": v.matched,
        "availableTrustAnchors": v.available,
        "chainLength": v.chain.len(),
        "certificateBytes": v.chain.iter().sum::<usize>(),
        "landmarkRelative": v.landmark,
        "trustedSubtree": v.trusted_subtree,
        "reply": reply.trim(),
    }))
}

/// Runs during the handshake, where `SSL_peer_matched_trust_anchor` and the server's available
/// trust anchors are readable.
fn verify(
    ssl: &mut SslRef,
    store: &boring::x509::store::X509Store,
    name: &str,
    rp: Option<&mtc::RelyingParty>,
    v: &mut Verification,
) -> Result<(), String> {
    v.matched = ssl.peer_matched_trust_anchor();
    v.available = ssl
        .peer_available_trust_anchors_bytes()
        .map(pem::split_id_list)
        .unwrap_or_default();
    let chain = ssl.peer_cert_chain().ok_or("no peer certificates")?;
    let ders = chain
        .iter()
        .map(|c| c.to_der())
        .collect::<Result<Vec<_>, _>>()
        .map_err(err)?;
    v.chain = ders.iter().map(Vec::len).collect();
    v.leaf_key = pem::key_algorithm(&ders[0]);
    // A server that moves to Merkle Tree certificates still has X.509 certificates in its baseline.
    if let Some(rp) = rp.filter(|_| mtc::is_merkle_tree(&ders[0])) {
        let r = rp.verify(&ders[0], name, std::time::SystemTime::now())?;
        (v.landmark, v.trusted_subtree) = (Some(r.landmark_relative), Some(r.trusted_subtree));
        return Ok(());
    }
    let leaf = X509::from_der(&ders[0]).map_err(err)?;
    let mut rest = Stack::new().map_err(err)?;
    for d in &ders[1..] {
        rest.push(X509::from_der(d).map_err(err)?).map_err(err)?;
    }
    let mut ctx = X509StoreContext::new().map_err(err)?;
    let ok = ctx
        .init(store, &leaf, &rest, |c| {
            c.verify_param_mut().set_host(name)?;
            c.verify_cert().map(|ok| (ok, c.verify_result()))
        })
        .map_err(err)?;
    if !ok.0 {
        return Err(format!("certificate verification: {:?}", ok.1));
    }
    Ok(())
}
