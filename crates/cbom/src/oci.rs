// SPDX-License-Identifier: Apache-2.0

//! OCI publication: the artifact manifest, the in-toto statement in a
//! Sigstore bundle with a DSSE signature, and the referrer manifest, through the OCI
//! distribution API 1.1 with the referrers tag fallback. `internal/apiserver/publish_test.go`
//! is the reference implementation of the same contract.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair, ML_DSA_44,
    ML_DSA_44_SIGNING, ML_DSA_65, ML_DSA_65_SIGNING, ML_DSA_87, ML_DSA_87_SIGNING, PqdsaKeyPair,
    UnparsedPublicKey, VerificationAlgorithm,
};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use hyper::{Method, Request, StatusCode, header};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, SubjectPublicKeyInfoDer};
use serde_json::{Value, json};

use crate::cbom::Document;

pub const MEDIA_CYCLONEDX: &str = "application/vnd.cyclonedx+json";
pub const MEDIA_BUNDLE: &str = "application/vnd.dev.sigstore.bundle.v0.3+json";
pub const MEDIA_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
pub const MEDIA_INDEX: &str = "application/vnd.oci.image.index.v1+json";
pub const MEDIA_EMPTY: &str = "application/vnd.oci.empty.v1+json";
pub const PAYLOAD_IN_TOTO: &str = "application/vnd.in-toto+json";
pub const PREDICATE_CYCLONEDX: &str = "https://cyclonedx.org/bom";
/// The key hint of the bundle on its referrer manifest. A referrers list shows the annotations,
/// so one request tells whether a key signed an artifact.
const ANNOTATION_KEY: &str = "io.github.isochore.epitaxy.cbom.signing-key";

/// Bounds on registry answers: the registry is outside the trust boundary.
const MAX_RESPONSE: usize = 8 << 20;
const TIMEOUT: Duration = Duration::from_secs(30);
/// Attestations of one key that the engine reads for one document.
const MAX_ATTESTATIONS: usize = 8;

pub type Error = String;

/// The DSSE signing key of Secret `epitaxy-cbom-signing`, key `key.pem`: ECDSA P-256 in PKCS#8
/// or SEC1 PEM (the default, and the only key that cosign verifies), or ML-DSA-44, -65 or -87 in
/// PKCS#8 PEM, signed in pure mode with an empty context. cosign 3.1.7 rejects ML-DSA keys for
/// these bundles; `epitaxy-apiserver` verifies both.
pub struct Signer {
    key: Key,
    public: PublicKey,
}

/// A public key that verifies attestations.
#[derive(Clone)]
pub struct PublicKey {
    spki: Vec<u8>,
    hint: String,
}

impl PublicKey {
    fn new(spki: Vec<u8>) -> Self {
        let hint = STANDARD.encode(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &spki));
        Self { spki, hint }
    }

    /// The keys of `cosign.pub` in ConfigMap `epitaxy-cbom-signing-pub`.
    pub fn from_pem(pem: &[u8]) -> Result<Vec<Self>, Error> {
        SubjectPublicKeyInfoDer::pem_slice_iter(pem)
            .map(|k| k.map(|k| Self::new(k.to_vec())))
            .collect::<Result<_, _>>()
            .map_err(|e| format!("public key PEM: {e}"))
    }

    /// Whether `bundle` is an attestation by this key of the artifact with the digest `subject`.
    fn verifies(&self, bundle: &[u8], subject: &str) -> bool {
        let bundle: Value = serde_json::from_slice(bundle).unwrap_or_default();
        let envelope = &bundle["dsseEnvelope"];
        let decode = |v: &Value| STANDARD.decode(v.as_str().unwrap_or_default());
        let (Ok(statement), Ok(sig)) = (
            decode(&envelope["payload"]),
            decode(&envelope["signatures"][0]["sig"]),
        ) else {
            return false;
        };
        let algorithms: [&dyn VerificationAlgorithm; 4] =
            [&ECDSA_P256_SHA256_ASN1, &ML_DSA_44, &ML_DSA_65, &ML_DSA_87];
        let pae = pae(&statement);
        if envelope["payloadType"] != PAYLOAD_IN_TOTO
            || !algorithms.into_iter().any(|a| {
                let key = UnparsedPublicKey::new(a, &self.spki);
                key.verify(&pae, &sig).is_ok()
            })
        {
            return false;
        }
        let statement: Value = serde_json::from_slice(&statement).unwrap_or_default();
        let subjects = statement["subject"].as_array();
        statement["predicateType"] == PREDICATE_CYCLONEDX
            && subjects.into_iter().flatten().any(|s| {
                let hex = s["digest"]["sha256"].as_str();
                hex.is_some() && hex == subject.strip_prefix("sha256:")
            })
    }
}

/// The bytes that a DSSE signature covers.
fn pae(statement: &[u8]) -> Vec<u8> {
    let (kind, len) = (PAYLOAD_IN_TOTO.len(), statement.len());
    let mut pae = format!("DSSEv1 {kind} {PAYLOAD_IN_TOTO} {len} ").into_bytes();
    pae.extend_from_slice(statement);
    pae
}

enum Key {
    Ecdsa(EcdsaKeyPair),
    MlDsa(PqdsaKeyPair),
}

impl Signer {
    pub fn from_pem(pem: &[u8]) -> Result<Self, Error> {
        let der =
            PrivateKeyDer::from_pem_slice(pem).map_err(|e| format!("signing key PEM: {e}"))?;
        let der = der.secret_der();
        let key = match EcdsaKeyPair::from_private_key_der(&ECDSA_P256_SHA256_ASN1_SIGNING, der) {
            Ok(k) => Key::Ecdsa(k),
            Err(_) => [&ML_DSA_65_SIGNING, &ML_DSA_44_SIGNING, &ML_DSA_87_SIGNING]
                .into_iter()
                .find_map(|alg| PqdsaKeyPair::from_pkcs8(alg, der).ok())
                .map(Key::MlDsa)
                .ok_or("the signing key is not an ECDSA P-256 or ML-DSA private key")?,
        };
        let spki = match &key {
            Key::Ecdsa(k) => k.public_key().as_der().map(|d| d.as_ref().to_vec()),
            Key::MlDsa(k) => k.public_key().as_der().map(|d| d.as_ref().to_vec()),
        }
        .map_err(|_| "encode the public key".to_owned())?;
        let public = PublicKey::new(spki);
        Ok(Self { key, public })
    }

    /// Base64 of the SHA-256 of the public key: the key hint of the bundles.
    pub fn hint(&self) -> &str {
        &self.public.hint
    }

    pub fn public(&self) -> &PublicKey {
        &self.public
    }

    /// PEM `PUBLIC KEY` of the key, the form of ConfigMap `epitaxy-cbom-signing-pub`.
    pub fn public_pem(&self) -> String {
        let b64 = STANDARD.encode(&self.public.spki);
        let lines: Vec<&str> = b64
            .as_bytes()
            .chunks(64)
            .map(|c| std::str::from_utf8(c).unwrap_or_default())
            .collect();
        format!(
            "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
            lines.join("\n")
        )
    }

    /// The Sigstore bundle v0.3 with a DSSE envelope over `statement`.
    pub fn bundle(&self, statement: &[u8]) -> Result<Vec<u8>, Error> {
        let pae = pae(statement);
        let sig = match &self.key {
            Key::Ecdsa(k) => k
                .sign(&aws_lc_rs::rand::SystemRandom::new(), &pae)
                .map(|s| s.as_ref().to_vec()),
            Key::MlDsa(k) => {
                // ML-DSA-87 signatures, the largest, have 4,627 bytes.
                let mut sig = vec![0; 4627];
                k.sign(&pae, &mut sig).map(|n| {
                    sig.truncate(n);
                    sig
                })
            }
        }
        .map_err(|_| "sign the DSSE envelope".to_owned())?;
        serde_json::to_vec(&json!({
            "mediaType": MEDIA_BUNDLE,
            "verificationMaterial": {"publicKey": {"hint": self.hint()}},
            "dsseEnvelope": {
                "payload": STANDARD.encode(statement),
                "payloadType": PAYLOAD_IN_TOTO,
                "signatures": [{"sig": STANDARD.encode(&sig)}],
            },
        }))
        .map_err(|e| e.to_string())
    }
}

pub fn sha256(b: &[u8]) -> String {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b);
    format!(
        "sha256:{}",
        d.as_ref()
            .iter()
            .map(|x| format!("{x:02x}"))
            .collect::<String>()
    )
}

/// The path component grammar of the OCI distribution specification:
/// `[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*`. A registry answers 404 to any other name.
fn path_component(s: &str) -> bool {
    let alnum = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit();
    s.starts_with(alnum)
        && s.ends_with(alnum)
        && s.split(alnum)
            .all(|sep| matches!(sep, "" | "." | "_" | "__") || sep.bytes().all(|b| b == b'-'))
}

/// A repository: `host[:port]` and the path below `/v2/`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Repository {
    pub host: String,
    pub path: String,
}

impl Repository {
    /// `<--oci-repository>/<cluster>/<namespace>/<kind>-<name>` . OCI paths are
    /// lowercase, so the kind is lowercased.
    pub fn for_workload(
        base: &str,
        cluster: &str,
        namespace: &str,
        kind: &str,
        name: &str,
    ) -> Result<Self, Error> {
        let (host, prefix) = base.split_once('/').unwrap_or((base, ""));
        let ns = if namespace.is_empty() {
            // No namespace has a dot in its name, and a repository path cannot start with "_".
            "epitaxy.host"
        } else {
            namespace
        };
        let path = [
            prefix,
            cluster,
            ns,
            &format!("{}-{name}", kind.to_lowercase()),
        ]
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("/");
        if host.is_empty() || !path.split('/').all(path_component) {
            return Err(format!("{host}/{path} is not a valid OCI repository"));
        }
        Ok(Self {
            host: host.to_owned(),
            path,
        })
    }

    pub fn name(&self) -> String {
        format!("{}/{}", self.host, self.path)
    }

    fn url(&self, rest: &str) -> String {
        format!("https://{}/v2/{}/{rest}", self.host, self.path)
    }
}

/// Basic credentials of a `kubernetes.io/dockerconfigjson` Secret for `host`.
pub fn docker_auth(config: &[u8], host: &str) -> Result<Option<(String, String)>, Error> {
    let v: Value =
        serde_json::from_slice(config).map_err(|e| format!("registry credential: {e}"))?;
    let Some(a) = [host.to_owned(), format!("https://{host}")]
        .iter()
        .find_map(|k| v["auths"].get(k))
    else {
        return Ok(None);
    };
    if let (Some(u), Some(p)) = (a["username"].as_str(), a["password"].as_str()) {
        return Ok(Some((u.into(), p.into())));
    }
    let raw = STANDARD
        .decode(a["auth"].as_str().unwrap_or_default())
        .map_err(|e| format!("registry credential auth: {e}"))?;
    let s = String::from_utf8(raw).map_err(|e| format!("registry credential auth: {e}"))?;
    Ok(s.split_once(':').map(|(u, p)| (u.to_owned(), p.to_owned())))
}

type Https = hyper_rustls::HttpsConnector<HttpConnector>;
pub type HttpsClient = Client<Https, Full<Bytes>>;

/// An HTTPS client that trusts the system roots and the PEM certificates in `ca`.
pub fn https_client(ca: Option<&[u8]>) -> Result<HttpsClient, Error> {
    let mut roots = rustls::RootCertStore::empty();
    for c in rustls_native_certs::load_native_certs().certs {
        let _ = roots.add(c);
    }
    if let Some(pem) = ca {
        for c in CertificateDer::pem_slice_iter(pem) {
            roots
                .add(c.map_err(|e| format!("CA file: {e}"))?)
                .map_err(|e| format!("CA file: {e}"))?;
        }
    }
    let tls = rustls::ClientConfig::builder_with_provider(
        rustls::crypto::aws_lc_rs::default_provider().into(),
    )
    .with_safe_default_protocol_versions()
    .map_err(|e| e.to_string())?
    .with_root_certificates(roots)
    .with_no_client_auth();
    let https = hyper_rustls::HttpsConnectorBuilder::new()
        .with_tls_config(tls)
        .https_only()
        .enable_http1()
        .build();
    Ok(Client::builder(TokioExecutor::new()).build(https))
}

/// GET of a JSON document of at most 1 MiB over HTTPS, for OIDC discovery.
pub async fn get_json(client: &HttpsClient, url: &str) -> Result<Value, Error> {
    let req = Request::get(url)
        .body(Full::new(Bytes::new()))
        .map_err(|e| e.to_string())?;
    let resp = tokio::time::timeout(TIMEOUT, client.request(req))
        .await
        .map_err(|_| format!("GET {url}: timeout"))?
        .map_err(|e| format!("GET {url}: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("GET {url}: {}", resp.status()));
    }
    let body = Limited::new(resp.into_body(), 1 << 20)
        .collect()
        .await
        .map_err(|e| format!("GET {url}: {e}"))?
        .to_bytes();
    serde_json::from_slice(&body).map_err(|e| format!("GET {url}: {e}"))
}

/// A client of one registry with Basic or Bearer token authentication.
pub struct Registry {
    host: String,
    client: HttpsClient,
    basic: Option<(String, String)>,
    tokens: Mutex<HashMap<String, String>>,
}

/// The descriptor of the manifest `m` with the bytes `raw`.
fn descriptor(raw: &[u8], m: &Value, media: &str) -> Value {
    let mut d = json!({"mediaType": media, "digest": sha256(raw), "size": raw.len()});
    for field in ["artifactType", "annotations"] {
        if let Some(v) = m.get(field) {
            d[field] = v.clone();
        }
    }
    d
}

struct Reply {
    status: StatusCode,
    headers: header::HeaderMap,
    body: Bytes,
}

impl Registry {
    /// `basic` is the credential for `host`, and the client sends requests to no other registry.
    pub fn new(
        host: &str,
        ca: Option<&[u8]>,
        basic: Option<(String, String)>,
    ) -> Result<Self, Error> {
        Ok(Self {
            host: host.to_owned(),
            client: https_client(ca)?,
            basic,
            tokens: Mutex::new(HashMap::new()),
        })
    }

    async fn once(
        &self,
        method: &Method,
        url: &str,
        headers: &[(&str, String)],
        body: &Bytes,
        auth: Option<String>,
    ) -> Result<Reply, Error> {
        let mut b = Request::builder().method(method.clone()).uri(url);
        for (k, v) in headers {
            b = b.header(*k, v);
        }
        if let Some(a) = auth {
            b = b.header(header::AUTHORIZATION, a);
        }
        let req = b.body(Full::new(body.clone())).map_err(|e| e.to_string())?;
        let resp = tokio::time::timeout(TIMEOUT, self.client.request(req))
            .await
            .map_err(|_| format!("{method} {url}: timeout"))?
            .map_err(|e| format!("{method} {url}: {e}"))?;
        let (parts, body) = resp.into_parts();
        let body = Limited::new(body, MAX_RESPONSE)
            .collect()
            .await
            .map_err(|e| format!("{method} {url}: body: {e}"))?
            .to_bytes();
        Ok(Reply {
            status: parts.status,
            headers: parts.headers,
            body,
        })
    }

    fn basic_header(&self) -> Option<String> {
        self.basic
            .as_ref()
            .map(|(u, p)| format!("Basic {}", STANDARD.encode(format!("{u}:{p}"))))
    }

    /// Sends a request and answers one authentication challenge (distribution token auth). Only
    /// the configured registry gets the credential and names the token realm. The client follows
    /// no redirect.
    async fn send(
        &self,
        method: Method,
        url: &str,
        headers: &[(&str, String)],
        body: Bytes,
        scope: &str,
    ) -> Result<Reply, Error> {
        if !url.starts_with(&format!("https://{}/", self.host)) {
            return Err(format!(
                "{method} {url}: the host is not the configured registry {}",
                self.host
            ));
        }
        let cached = self
            .tokens
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(scope)
            .cloned();
        let r = self
            .once(
                &method,
                url,
                headers,
                &body,
                cached.clone().or_else(|| self.basic_header()),
            )
            .await?;
        if r.status != StatusCode::UNAUTHORIZED {
            return Ok(r);
        }
        let challenge = r
            .headers
            .get(header::WWW_AUTHENTICATE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_owned();
        let auth = if challenge.to_ascii_lowercase().starts_with("bearer ") {
            format!("Bearer {}", self.token(&challenge, scope).await?)
        } else if let Some(b) = self.basic_header().filter(|_| cached.is_some()) {
            b
        } else {
            return Err(format!(
                "{method} {url}: registry refused the credential ({challenge})"
            ));
        };
        self.tokens
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(scope.to_owned(), auth.clone());
        self.once(&method, url, headers, &body, Some(auth)).await
    }

    async fn token(&self, challenge: &str, scope: &str) -> Result<String, Error> {
        let params: HashMap<String, String> = challenge[7..]
            .split(',')
            .filter_map(|kv| kv.trim().split_once('='))
            .map(|(k, v)| (k.to_ascii_lowercase(), v.trim_matches('"').to_owned()))
            .collect();
        let realm = params
            .get("realm")
            .filter(|r| r.starts_with("https://"))
            .ok_or("token realm is not https")?;
        let enc = |s: &str| {
            s.bytes()
                .map(|b| {
                    if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
                        (b as char).to_string()
                    } else {
                        format!("%{b:02X}")
                    }
                })
                .collect::<String>()
        };
        let mut url = format!("{realm}?scope={}", enc(scope));
        if let Some(s) = params.get("service") {
            url.push_str(&format!("&service={}", enc(s)));
        }
        let r = self
            .once(&Method::GET, &url, &[], &Bytes::new(), self.basic_header())
            .await?;
        if !r.status.is_success() {
            return Err(format!("token from {realm}: {}", r.status));
        }
        let v: Value =
            serde_json::from_slice(&r.body).map_err(|e| format!("token from {realm}: {e}"))?;
        v["token"]
            .as_str()
            .or(v["access_token"].as_str())
            .map(str::to_owned)
            .ok_or_else(|| format!("no token from {realm}"))
    }

    async fn blob(&self, repo: &Repository, data: Bytes, media: &str) -> Result<Value, Error> {
        let digest = sha256(&data);
        let scope = format!("repository:{}:pull,push", repo.path);
        let d = json!({"mediaType": media, "digest": digest, "size": data.len()});
        let head = self
            .send(
                Method::HEAD,
                &repo.url(&format!("blobs/{digest}")),
                &[],
                Bytes::new(),
                &scope,
            )
            .await?;
        if head.status == StatusCode::OK {
            return Ok(d);
        }
        let start = self
            .send(
                Method::POST,
                &repo.url("blobs/uploads/"),
                &[("content-length", "0".into())],
                Bytes::new(),
                &scope,
            )
            .await?;
        let loc = start
            .headers
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .filter(|_| start.status == StatusCode::ACCEPTED)
            .ok_or_else(|| format!("start blob upload to {}: {}", repo.name(), start.status))?;
        let mut url = if loc.starts_with('/') {
            format!("https://{}{loc}", repo.host)
        } else {
            loc.to_owned()
        };
        url.push(if url.contains('?') { '&' } else { '?' });
        url.push_str(&format!("digest={}", digest.replace(':', "%3A")));
        let headers = [
            ("content-type", "application/octet-stream".into()),
            ("content-length", data.len().to_string()),
        ];
        let put = self.send(Method::PUT, &url, &headers, data, &scope).await?;
        if put.status != StatusCode::CREATED {
            return Err(format!(
                "upload blob {digest} to {}: {}",
                repo.name(),
                put.status
            ));
        }
        Ok(d)
    }

    /// Pushes a manifest by tag or digest and returns its descriptor and whether the registry
    /// processed its subject (header `OCI-Subject`).
    async fn manifest(
        &self,
        repo: &Repository,
        reference: Option<&str>,
        m: &Value,
        media: &str,
    ) -> Result<(Value, bool), Error> {
        let raw = Bytes::from(serde_json::to_vec(m).map_err(|e| e.to_string())?);
        let d = descriptor(&raw, m, media);
        let digest = d["digest"].as_str().unwrap_or_default();
        let scope = format!("repository:{}:pull,push", repo.path);
        let r = self
            .send(
                Method::PUT,
                &repo.url(&format!("manifests/{}", reference.unwrap_or(digest))),
                &[("content-type", media.into())],
                raw,
                &scope,
            )
            .await?;
        if r.status != StatusCode::CREATED {
            return Err(format!(
                "push manifest to {}: {} {}",
                repo.name(),
                r.status,
                String::from_utf8_lossy(&r.body)
            ));
        }
        Ok((d, r.headers.contains_key("oci-subject")))
    }

    /// Publishes `doc` and its attestation (blobs, artifact manifest, bundle, referrer) and returns
    /// `<repository>@sha256:<manifest digest>` and whether the registry has the referrers API.
    pub async fn publish(
        &self,
        repo: &Repository,
        signer: &Signer,
        doc: &Document,
    ) -> Result<(String, bool), Error> {
        let empty = self
            .blob(repo, Bytes::from_static(b"{}"), MEDIA_EMPTY)
            .await?;
        let layer = self
            .blob(repo, Bytes::from(doc.json.clone()), MEDIA_CYCLONEDX)
            .await?;
        let artifact = json!({
            "schemaVersion": 2,
            "mediaType": MEDIA_MANIFEST,
            "artifactType": MEDIA_CYCLONEDX,
            "config": empty,
            "layers": [layer],
            "annotations": {"org.opencontainers.image.created": doc.timestamp},
        });
        let tag = &doc.digest["sha256:".len()..];
        let (subject, _) = self
            .manifest(repo, Some(tag), &artifact, MEDIA_MANIFEST)
            .await?;
        let api = self
            .attest(repo, signer, &subject, &doc.json, &doc.timestamp)
            .await?;
        let digest = subject["digest"].as_str().unwrap_or_default();
        Ok((format!("{}@{digest}", repo.name()), api))
    }

    /// Signs the document `json` of the artifact `subject` and attaches the attestation. Returns
    /// whether the registry has the referrers API.
    async fn attest(
        &self,
        repo: &Repository,
        signer: &Signer,
        subject: &Value,
        json: &[u8],
        created: &str,
    ) -> Result<bool, Error> {
        let empty = self
            .blob(repo, Bytes::from_static(b"{}"), MEDIA_EMPTY)
            .await?;
        let subject_digest = subject["digest"].as_str().unwrap_or_default();
        let predicate: Value = serde_json::from_slice(json).map_err(|e| e.to_string())?;
        let statement = serde_json::to_vec(&json!({
            "_type": "https://in-toto.io/Statement/v1",
            "subject": [{"name": repo.name(), "digest": {"sha256": &subject_digest["sha256:".len()..]}}],
            "predicateType": PREDICATE_CYCLONEDX,
            "predicate": predicate,
        }))
        .map_err(|e| e.to_string())?;
        let bundle = self
            .blob(repo, Bytes::from(signer.bundle(&statement)?), MEDIA_BUNDLE)
            .await?;
        let referrer = json!({
            "schemaVersion": 2,
            "mediaType": MEDIA_MANIFEST,
            "artifactType": MEDIA_BUNDLE,
            "config": empty,
            "layers": [bundle],
            "subject": subject,
            "annotations": {
                "dev.sigstore.bundle.content": "dsse-envelope",
                "dev.sigstore.bundle.predicateType": PREDICATE_CYCLONEDX,
                "org.opencontainers.image.created": created,
                ANNOTATION_KEY: signer.hint(),
            },
        });
        let (desc, processed) = self.manifest(repo, None, &referrer, MEDIA_MANIFEST).await?;
        if processed {
            return Ok(true);
        }
        let (mut index, api) = self.referrers(repo, subject_digest).await?;
        if api {
            return Ok(true);
        }
        // Without the API, the client keeps the index of the referrers tag schema.
        let list = index
            .get_mut("manifests")
            .and_then(Value::as_array_mut)
            .ok_or_else(|| format!("the referrers index of {subject_digest} has no manifests"))?;
        if !list.iter().any(|m| m["digest"] == desc["digest"]) {
            list.push(desc);
        }
        let tag = subject_digest.replace(':', "-");
        self.manifest(repo, Some(&tag), &index, MEDIA_INDEX).await?;
        Ok(false)
    }

    /// The index of the referrers of `subject`, and whether it comes from the referrers API.
    /// Else it comes from the tag `sha256-<hex>` of the distribution specification 1.1.
    async fn referrers(&self, repo: &Repository, subject: &str) -> Result<(Value, bool), Error> {
        let scope = format!("repository:{}:pull", repo.path);
        let index = |b: &[u8]| {
            serde_json::from_slice::<Value>(b)
                .map_err(|e| format!("referrers index of {subject}: {e}"))
        };
        let get = async |path: String| {
            let accept = [("accept", MEDIA_INDEX.into())];
            self.send(Method::GET, &repo.url(&path), &accept, Bytes::new(), &scope)
                .await
        };
        let r = get(format!("referrers/{subject}")).await?;
        let media = r
            .headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok());
        if r.status == StatusCode::OK && media.is_some_and(|t| t.starts_with(MEDIA_INDEX)) {
            return Ok((index(&r.body)?, true));
        }
        let r = get(format!("manifests/{}", subject.replace(':', "-"))).await?;
        match r.status {
            StatusCode::OK => Ok((index(&r.body)?, false)),
            StatusCode::NOT_FOUND => Ok((
                json!({"schemaVersion": 2, "mediaType": MEDIA_INDEX, "manifests": []}),
                false,
            )),
            s => Err(format!("get the referrers index of {subject}: {s}")),
        }
    }

    /// The key hint of the first of `keys` with an attestation of the artifact at `uri` that
    /// verifies. The annotation is not signed and only selects the candidates: a registry that
    /// lies about it can only withhold the attestation, as it can anyway.
    pub async fn attested_by(
        &self,
        uri: &str,
        keys: &[PublicKey],
    ) -> Result<Option<String>, Error> {
        let (repo, digest) = parse_uri(uri)?;
        let bundles: Vec<(String, String)> = {
            let (index, _) = self.referrers(&repo, digest).await?;
            let list = index["manifests"].as_array().into_iter().flatten();
            list.filter(|m| m["artifactType"] == MEDIA_BUNDLE)
                .filter_map(|m| {
                    let hint = m["annotations"][ANNOTATION_KEY].as_str()?;
                    Some((hint.to_owned(), m["digest"].as_str()?.to_owned()))
                })
                .collect()
        };
        for key in keys {
            let of_key = bundles.iter().filter(|(hint, _)| *hint == key.hint);
            for (_, d) in of_key.take(MAX_ATTESTATIONS) {
                let referrer = format!("{}@{d}", repo.name());
                let (_, bundle) = self.fetch(&referrer, MEDIA_BUNDLE).await?;
                if key.verifies(&bundle, digest) {
                    return Ok(Some(key.hint.clone()));
                }
            }
        }
        Ok(None)
    }

    /// Attaches an attestation of `signer` to the artifact at `uri`. The digest in `uri` binds the
    /// document. The caller must know that the engine made it.
    pub async fn attest_again(
        &self,
        uri: &str,
        signer: &Signer,
        created: &str,
    ) -> Result<(), Error> {
        let (repo, _) = parse_uri(uri)?;
        let (subject, json) = self.fetch(uri, MEDIA_CYCLONEDX).await?;
        self.attest(&repo, signer, &subject, &json, created)
            .await
            .map(|_| ())
    }

    /// Fetches the CycloneDX layer of the artifact at `uri` and checks both digests.
    pub async fn fetch_document(&self, uri: &str) -> Result<Vec<u8>, Error> {
        Ok(self.fetch(uri, MEDIA_CYCLONEDX).await?.1)
    }

    /// The descriptor and the first layer of the artifact at `uri`, which has the type `media`.
    async fn fetch(&self, uri: &str, media: &str) -> Result<(Value, Vec<u8>), Error> {
        let (repo, digest) = parse_uri(uri)?;
        let scope = format!("repository:{}:pull", repo.path);
        let m = self
            .send(
                Method::GET,
                &repo.url(&format!("manifests/{digest}")),
                &[("accept", MEDIA_MANIFEST.into())],
                Bytes::new(),
                &scope,
            )
            .await?;
        if m.status != StatusCode::OK || sha256(&m.body) != digest {
            return Err(format!(
                "manifest {uri}: status {} or digest mismatch",
                m.status
            ));
        }
        let v: Value =
            serde_json::from_slice(&m.body).map_err(|e| format!("manifest {uri}: {e}"))?;
        let layer = v["layers"][0]["digest"]
            .as_str()
            .filter(|_| v["artifactType"] == media)
            .ok_or_else(|| format!("{uri} is not an artifact of type {media}"))?;
        let b = self
            .send(
                Method::GET,
                &repo.url(&format!("blobs/{layer}")),
                &[],
                Bytes::new(),
                &scope,
            )
            .await?;
        if b.status != StatusCode::OK || sha256(&b.body) != layer {
            return Err(format!(
                "layer {layer}: status {} or digest mismatch",
                b.status
            ));
        }
        Ok((descriptor(&m.body, &v, MEDIA_MANIFEST), b.body.to_vec()))
    }
}

/// Splits `<host>/<path>@<digest>`.
fn parse_uri(uri: &str) -> Result<(Repository, &str), Error> {
    let (name, digest) = uri
        .split_once('@')
        .ok_or_else(|| format!("{uri} has no digest"))?;
    let (host, path) = name
        .split_once('/')
        .ok_or_else(|| format!("{uri} has no repository"))?;
    let repo = Repository {
        host: host.into(),
        path: path.into(),
    };
    Ok((repo, digest))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::engine::lock;
    use hyper::Response;
    use std::sync::Arc;

    type Answer = (u16, &'static str, String, Bytes);

    /// An HTTPS registry in memory, without the referrers API.
    #[derive(Default)]
    pub struct FakeRegistry {
        pub host: String,
        pub ca: String,
        /// Media type and body by path.
        pub objects: Mutex<HashMap<String, (String, Bytes)>>,
        /// Answers that replace the registry: status, header name, header value and body by path.
        pub fixed: Mutex<HashMap<String, Answer>>,
        /// The `WWW-Authenticate` header for a request without `Bearer t`.
        challenge: Mutex<Option<String>>,
        /// `<method> <path> <Authorization>` of each request.
        pub requests: Mutex<Vec<String>>,
    }

    impl FakeRegistry {
        pub async fn start() -> Arc<Self> {
            let cert = rcgen::generate_simple_self_signed(["127.0.0.1".to_owned()]).unwrap();
            let key = PrivateKeyDer::from_pem_slice(cert.signing_key.serialize_pem().as_bytes());
            let tls = rustls::ServerConfig::builder_with_provider(proto::channel::provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert.cert.der().clone()], key.unwrap())
                .unwrap();
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let registry = Arc::new(Self {
                host: l.local_addr().unwrap().to_string(),
                ca: cert.cert.pem(),
                ..Self::default()
            });
            let r = registry.clone();
            let accepted = tokio_stream::wrappers::TcpListenerStream::new(l);
            let mut incoming = Box::pin(proto::channel::tls_incoming(accepted, Arc::new(tls)));
            tokio::spawn(async move {
                while let Some(stream) = tokio_stream::StreamExt::next(&mut incoming).await {
                    let r = r.clone();
                    let service = hyper::service::service_fn(move |q| {
                        let r = r.clone();
                        async move { Ok::<_, std::convert::Infallible>(r.answer(q).await) }
                    });
                    let stream = hyper_util::rt::TokioIo::new(stream.unwrap());
                    let server = hyper::server::conn::http1::Builder::new();
                    tokio::spawn(server.serve_connection(stream, service));
                }
            });
            registry
        }

        async fn answer(&self, q: Request<hyper::body::Incoming>) -> Response<Full<Bytes>> {
            let (head, body) = q.into_parts();
            let body = body.collect().await.unwrap().to_bytes();
            let path = head.uri.path().to_owned();
            let auth = head.headers.get(header::AUTHORIZATION);
            let auth = auth.map_or("-", |v| v.to_str().unwrap()).to_owned();
            lock(&self.requests).push(format!("{} {path} {auth}", head.method));
            let reply = |status: u16, name: &str, value: &str, body: Bytes| {
                let r = Response::builder().status(status).header(name, value);
                r.body(Full::new(body)).unwrap()
            };
            if let Some((status, name, value, body)) = lock(&self.fixed).get(&path) {
                return reply(*status, name, value, body.clone());
            }
            if let Some(c) = lock(&self.challenge).as_deref()
                && auth != "Bearer t"
            {
                return reply(401, "www-authenticate", c, Bytes::new());
            }
            let mut objects = lock(&self.objects);
            match (head.method.as_str(), path.strip_suffix("/uploads/x")) {
                ("POST", _) => reply(202, "location", &format!("{path}x"), body),
                ("PUT", Some(blobs)) => {
                    objects.insert(format!("{blobs}/{}", sha256(&body)), (String::new(), body));
                    reply(201, "x", "x", Bytes::new())
                }
                ("PUT", None) => {
                    let media = head.headers[header::CONTENT_TYPE].to_str().unwrap();
                    let manifests = path.rsplit_once('/').unwrap().0;
                    let digest = format!("{manifests}/{}", sha256(&body));
                    objects.insert(digest, (media.to_owned(), body.clone()));
                    objects.insert(path.clone(), (media.to_owned(), body));
                    reply(201, "x", "x", Bytes::new())
                }
                _ => match objects.get(&path) {
                    Some((media, body)) => reply(200, "content-type", media, body.clone()),
                    None => reply(404, "x", "x", Bytes::new()),
                },
            }
        }

        pub fn client(&self, ca: &str) -> Registry {
            let basic = Some(("u".to_owned(), "p".to_owned()));
            Registry::new(&self.host, Some(ca.as_bytes()), basic).unwrap()
        }

        pub fn repository(&self) -> Repository {
            Repository::for_workload(&self.host, "c", "shop", "Deployment", "api").unwrap()
        }
    }

    pub fn signing_key() -> String {
        let random = aws_lc_rs::rand::SystemRandom::new();
        let key = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &random);
        let key = STANDARD.encode(key.unwrap());
        format!("-----BEGIN PRIVATE KEY-----\n{key}\n-----END PRIVATE KEY-----\n")
    }

    fn document() -> Document {
        let snapshot = crate::cbom::Snapshot {
            key: crate::model::WorkloadKey::new("shop", "Deployment", "api"),
            ..Default::default()
        };
        crate::cbom::document(&snapshot, 0).unwrap()
    }

    #[tokio::test]
    async fn the_credential_goes_only_to_the_configured_registry() {
        let (own, other) = (FakeRegistry::start().await, FakeRegistry::start().await);
        let ca = format!("{}{}", own.ca, other.ca);
        let registry = own.client(&ca);
        let signer = Signer::from_pem(signing_key().as_bytes()).unwrap();
        let doc = document();
        let publish = async || registry.publish(&own.repository(), &signer, &doc).await;
        let (uri, _) = publish().await.unwrap();
        assert_eq!(registry.fetch_document(&uri).await.unwrap(), doc.json);
        let basic = "Basic dTpw";
        assert!(lock(&own.requests).iter().all(|r| r.ends_with(basic)));

        let moved = uri.replace(&own.host, &other.host);
        assert!(registry.fetch_document(&moved).await.is_err());
        assert_eq!(*lock(&other.requests), [""; 0]);
        let blob = format!("/v2/{}/blobs/", own.repository().path);
        let elsewhere = format!("https://{}/x", other.host);
        lock(&own.objects).clear();
        let upload = (202, "location", elsewhere.clone(), Bytes::new());
        lock(&own.fixed).insert(format!("{blob}uploads/"), upload);
        assert!(publish().await.is_err(), "upload to another host");
        lock(&own.fixed).clear();
        let digest = uri.split_once('@').unwrap().1;
        let manifest = format!("/v2/{}/manifests/{digest}", own.repository().path);
        lock(&own.fixed).insert(manifest, (307, "location", elsewhere, Bytes::new()));
        assert!(registry.fetch_document(&uri).await.is_err(), "redirect");
        assert_eq!(*lock(&other.requests), [""; 0]);

        // The token service of a registry often has another host.
        lock(&own.fixed).clear();
        lock(&own.requests).clear();
        let token = Bytes::from_static(br#"{"token":"t"}"#);
        lock(&other.fixed).insert("/token".into(), (200, "x", "x".into(), token));
        let challenge = format!(r#"Bearer realm="https://{}/token",service="r""#, other.host);
        *lock(&own.challenge) = Some(challenge);
        publish().await.unwrap();
        assert!(
            lock(&other.requests)
                .iter()
                .all(|r| r == "GET /token Basic dTpw")
        );
        assert!(lock(&own.requests).last().unwrap().ends_with("Bearer t"));
        assert!(registry.fetch_document(&moved).await.is_err());
        assert!(!lock(&other.requests).iter().any(|r| r.contains("/v2/")));
    }

    #[tokio::test]
    async fn an_index_of_another_json_type_is_an_error() {
        let store = FakeRegistry::start().await;
        let registry = store.client(&store.ca);
        let signer = Signer::from_pem(signing_key().as_bytes()).unwrap();
        let (repo, doc) = (store.repository(), document());
        let (uri, _) = registry.publish(&repo, &signer, &doc).await.unwrap();
        let tag = uri.split_once('@').unwrap().1.replace(':', "-");
        for body in ["[]", "1", "\"x\"", "null", "{}", r#"{"manifests":{}}"#] {
            let answer = (200, "content-type", MEDIA_INDEX.to_owned(), body.into());
            let path = format!("/v2/{}/manifests/{tag}", repo.path);
            lock(&store.fixed).insert(path, answer);
            let published = registry.publish(&repo, &signer, &doc).await;
            assert!(published.unwrap_err().contains("no manifests"), "{body}");
            let keys = std::slice::from_ref(signer.public());
            assert_eq!(registry.attested_by(&uri, keys).await, Ok(None), "{body}");
        }
    }

    #[test]
    fn repository_names() {
        let r = Repository::for_workload(
            "registry.example:5000/epitaxy",
            "prod",
            "shop",
            "Deployment",
            "api",
        )
        .unwrap();
        assert_eq!(
            r.name(),
            "registry.example:5000/epitaxy/prod/shop/deployment-api"
        );
        assert_eq!(
            Repository::for_workload("r.io", "prod", "", "Host", "node-1")
                .unwrap()
                .path,
            "prod/epitaxy.host/host-node-1"
        );
        for cluster in ["Prod", "_prod", "prod-", "a..b", "a._b", "a/b/"] {
            assert!(
                Repository::for_workload("r.io", cluster, "shop", "Deployment", "api").is_err(),
                "{cluster}"
            );
        }
    }

    #[test]
    fn docker_config() {
        let cfg = br#"{"auths":{"r.io:5000":{"auth":"dTpwOng="},"https://q.io":{"username":"a","password":"b"}}}"#;
        assert_eq!(
            docker_auth(cfg, "r.io:5000").unwrap(),
            Some(("u".into(), "p:x".into()))
        );
        assert_eq!(
            docker_auth(cfg, "q.io").unwrap(),
            Some(("a".into(), "b".into()))
        );
        assert_eq!(docker_auth(cfg, "other").unwrap(), None);
    }

    #[test]
    fn dsse_signature_verifies() {
        let ecdsa = EcdsaKeyPair::generate_pkcs8(
            &ECDSA_P256_SHA256_ASN1_SIGNING,
            &aws_lc_rs::rand::SystemRandom::new(),
        )
        .unwrap();
        let ecdsa_pub = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, ecdsa.as_ref())
            .unwrap()
            .public_key()
            .as_ref()
            .to_vec();
        let mldsa = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
        let mldsa_pub = mldsa.public_key().as_ref().to_vec();
        let cases: [(Vec<u8>, &dyn VerificationAlgorithm, Vec<u8>); 2] = [
            (ecdsa.as_ref().to_vec(), &ECDSA_P256_SHA256_ASN1, ecdsa_pub),
            (
                mldsa.to_pkcs8v1().unwrap().as_ref().to_vec(),
                &ML_DSA_65,
                mldsa_pub,
            ),
        ];
        for (pkcs8, alg, public) in cases {
            let pem = format!(
                "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
                STANDARD.encode(&pkcs8)
            );
            let s = Signer::from_pem(pem.as_bytes()).unwrap();
            let b: Value = serde_json::from_slice(&s.bundle(b"{\"a\":1}").unwrap()).unwrap();
            let env = &b["dsseEnvelope"];
            let payload = STANDARD.decode(env["payload"].as_str().unwrap()).unwrap();
            assert_eq!(payload, b"{\"a\":1}");
            let sig = STANDARD
                .decode(env["signatures"][0]["sig"].as_str().unwrap())
                .unwrap();
            let pae = "DSSEv1 28 application/vnd.in-toto+json 7 {\"a\":1}";
            UnparsedPublicKey::new(alg, &public)
                .verify(pae.as_bytes(), &sig)
                .unwrap();
            assert!(s.public_pem().starts_with("-----BEGIN PUBLIC KEY-----\n"));

            let keys = PublicKey::from_pem(s.public_pem().repeat(2).as_bytes()).unwrap();
            assert_eq!((keys.len(), &keys[1].hint), (2, &s.public().hint));
            let statement = |predicate: &str| json!({"predicateType": predicate, "subject": [{"digest": {"sha256": "aa"}}]});
            let good = statement(PREDICATE_CYCLONEDX).to_string();
            let good = s.bundle(good.as_bytes()).unwrap();
            let other = s.bundle(statement("x").to_string().as_bytes()).unwrap();
            let mut forged: Value = serde_json::from_slice(&good).unwrap();
            forged["dsseEnvelope"]["payload"] =
                serde_json::from_slice::<Value>(&other).unwrap()["dsseEnvelope"]["payload"].clone();
            let stranger = Signer::from_pem(signing_key().as_bytes()).unwrap();
            assert!(keys[1].verifies(&good, "sha256:aa"));
            assert!(!keys[1].verifies(&good, "sha256:bb"), "another artifact");
            assert!(!keys[1].verifies(&other, "sha256:aa"), "another predicate");
            assert!(!keys[1].verifies(forged.to_string().as_bytes(), "sha256:aa"));
            assert!(!stranger.public().verifies(&good, "sha256:aa"));
            assert!(!keys[1].verifies(b"[]", "sha256:aa"));
        }
        assert!(
            Signer::from_pem(b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n")
                .is_err()
        );
    }
}
