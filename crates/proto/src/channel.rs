// SPDX-License-Identifier: Apache-2.0

//! Authenticated channel setup, shared by the Rust servers and clients.
//!
//! - [`client_config`] and [`server_config`] build rustls configurations with TLS 1.3 and the single
//!   key exchange group `X25519MLKEM768`. They read the CA file, or the certificate and key files,
//!   at each handshake and rebuild their state when the content changes. A Secret or ConfigMap
//!   volume update therefore takes effect without a restart.
//! - [`connect`] dials `host:port` or `unix:<path>` over TLS and returns a tonic channel.
//! - [`tls_incoming`] turns a stream of accepted sockets into TLS streams for
//!   `tonic::transport::Server::serve_with_incoming`. Failed handshakes are logged and dropped.
//! - [`TokenFile`] is a tonic interceptor that reads the projected ServiceAccount token from its
//!   file for each call, so the kubelet rotation reaches the next call.
//! - [`Authenticator`] validates the bearer token of a call with TokenReview for one audience and
//!   returns the pod that the token is bound to, with the `spec.nodeName` of that pod.

use std::collections::BTreeMap;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hyper_util::rt::TokioIo;
use k8s_openapi::api::authentication::v1::{TokenReview, TokenReviewSpec};
use k8s_openapi::api::core::v1::Pod;
use kube::api::{Api, PostParams};
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{ClientHello, ResolvesServerCert, WebPkiClientVerifier};
use rustls::sign::CertifiedKey;
use rustls::{DigitallySignedStruct, DistinguishedName, RootCertStore, SignatureScheme};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpStream, UnixStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_stream::{Stream, StreamExt};
use tonic::metadata::MetadataMap;
use tonic::transport::{Channel, Endpoint};
use tonic::{Request, Status};

/// Upper bound for a bearer token. Projected tokens are about 1 KiB.
const MAX_TOKEN_BYTES: usize = 16 * 1024;
/// Upper bound for the TLS handshake, and on the client side also for the dial before it. The
/// address of a deleted pod does not answer, and the kernel waits more than two minutes for it.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// The operator refuses a client that pings more often than each 10 s.
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(20);
const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(10);

/// The rustls provider of every Valence channel: aws-lc-rs with `X25519MLKEM768` only.
pub fn provider() -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        kx_groups: vec![aws_lc_rs::kx_group::X25519MLKEM768],
        ..aws_lc_rs::default_provider()
    })
}

/// Client configuration that trusts the CA certificates in `ca_file` (PEM).
pub fn client_config(ca_file: impl Into<PathBuf>) -> Result<rustls::ClientConfig, rustls::Error> {
    let verifier = ReloadingVerifier {
        path: ca_file.into(),
        provider: provider(),
        current: Mutex::new(None),
    };
    verifier.current()?;
    let mut config = rustls::ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec()];
    Ok(config)
}

/// Server configuration that presents the chain in `cert_file` with the key in `key_file` (PEM).
/// Clients authenticate with bearer tokens, so the server requests no client certificate.
pub fn server_config(
    cert_file: impl Into<PathBuf>,
    key_file: impl Into<PathBuf>,
) -> Result<rustls::ServerConfig, rustls::Error> {
    let resolver = ReloadingCert {
        cert: cert_file.into(),
        key: key_file.into(),
        provider: provider(),
        current: Mutex::new(None),
    };
    resolver.current()?;
    let mut config = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(resolver));
    config.alpn_protocols = vec![b"h2".to_vec()];
    Ok(config)
}

/// Server configuration that also requires a client certificate that chains to the CA
/// certificates in `client_ca_file`, as the OTLP receiver of the CBOM engine does for Envoy
/// with the telemetry client certificates. The CA file is read again when its content changes.
pub fn server_config_mtls(
    cert_file: impl Into<PathBuf>,
    key_file: impl Into<PathBuf>,
    client_ca_file: impl Into<PathBuf>,
) -> Result<rustls::ServerConfig, rustls::Error> {
    let resolver = ReloadingCert {
        cert: cert_file.into(),
        key: key_file.into(),
        provider: provider(),
        current: Mutex::new(None),
    };
    resolver.current()?;
    let verifier = ReloadingClientVerifier {
        path: client_ca_file.into(),
        provider: provider(),
        current: Mutex::new(None),
    };
    verifier.current()?;
    let mut config = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(Arc::new(verifier))
        .with_cert_resolver(Arc::new(resolver));
    config.alpn_protocols = vec![b"h2".to_vec()];
    Ok(config)
}

/// Dials `addr` (`host:port` or `unix:<path>`) and verifies the server certificate for
/// `server_name`. HTTP/2 pings end the calls of a peer that disappeared without a TCP reset.
pub async fn connect(
    addr: &str,
    server_name: &str,
    tls: Arc<rustls::ClientConfig>,
) -> Result<Channel, BoxError> {
    let name = ServerName::try_from(server_name.to_owned())?;
    let target = addr.to_owned();
    let connector = TlsConnector::from(tls);
    // The connector dials and runs TLS, so tonic must not add its own TLS for an https URI.
    Endpoint::from_static("http://valence.invalid")
        .http2_keep_alive_interval(KEEPALIVE_INTERVAL)
        .keep_alive_timeout(KEEPALIVE_TIMEOUT)
        .connect_with_connector(tower::service_fn(move |_| {
            let (target, name, connector) = (target.clone(), name.clone(), connector.clone());
            let dial = async move {
                let tls = match target.strip_prefix("unix:") {
                    Some(path) => Box::new(
                        connector
                            .connect(name, UnixStream::connect(path).await?)
                            .await?,
                    ) as Box<dyn Io>,
                    None => Box::new(
                        connector
                            .connect(name, TcpStream::connect(&target).await?)
                            .await?,
                    ),
                };
                Ok::<_, std::io::Error>(TokioIo::new(tls))
            };
            async { tokio::time::timeout(HANDSHAKE_TIMEOUT, dial).await? }
        }))
        .await
        .map_err(Into::into)
}

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

trait Io: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Io for T {}

/// Runs the TLS handshake for each accepted socket in its own task and yields the streams that
/// complete it.
pub fn tls_incoming<S, IO>(
    accepted: S,
    tls: Arc<rustls::ServerConfig>,
) -> impl Stream<Item = std::io::Result<tokio_rustls::server::TlsStream<IO>>>
where
    S: Stream<Item = std::io::Result<IO>> + Send + 'static,
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (tx, rx) = tokio::sync::mpsc::channel(16);
    let acceptor = TlsAcceptor::from(tls);
    tokio::spawn(async move {
        let mut accepted = std::pin::pin!(accepted);
        while let Some(io) = accepted.next().await {
            let io = match io {
                Ok(io) => io,
                Err(e) => {
                    if tx.send(Err(e)).await.is_err() {
                        return;
                    }
                    continue;
                }
            };
            let (acceptor, tx) = (acceptor.clone(), tx.clone());
            tokio::spawn(async move {
                match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(io)).await {
                    Ok(Ok(stream)) => _ = tx.send(Ok(stream)).await,
                    Ok(Err(e)) => tracing::debug!(error = %e, "TLS handshake failed"),
                    Err(_) => tracing::debug!("TLS handshake timed out"),
                }
            });
        }
    });
    tokio_stream::wrappers::ReceiverStream::new(rx)
}

/// Attaches the projected ServiceAccount token in `path` as `authorization: Bearer`.
#[derive(Clone, Debug)]
pub struct TokenFile(pub PathBuf);

impl TokenFile {
    /// Reads the current token. The kubelet replaces the file before the token expires.
    pub fn read(&self) -> std::io::Result<String> {
        let token = std::fs::read_to_string(&self.0)?.trim().to_owned();
        if token.is_empty() || token.len() > MAX_TOKEN_BYTES {
            return Err(std::io::Error::other(format!(
                "token file {} has no valid token",
                self.0.display()
            )));
        }
        Ok(token)
    }
}

impl tonic::service::Interceptor for TokenFile {
    fn call(&mut self, mut req: Request<()>) -> Result<Request<()>, Status> {
        let token = self
            .read()
            .map_err(|e| Status::unauthenticated(e.to_string()))?;
        let value = format!("Bearer {token}")
            .parse()
            .map_err(|_| Status::unauthenticated("token is not a valid header value"))?;
        req.metadata_mut().insert("authorization", value);
        Ok(req)
    }
}

/// The pod that a bound ServiceAccount token belongs to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoundPod {
    pub namespace: String,
    pub name: String,
    pub uid: String,
    pub service_account: String,
    pub node_name: String,
}

/// Validates bearer tokens with TokenReview for one audience.
#[derive(Clone)]
pub struct Authenticator {
    client: kube::Client,
    audience: String,
}

impl Authenticator {
    pub fn new(client: kube::Client, audience: impl Into<String>) -> Self {
        Self {
            client,
            audience: audience.into(),
        }
    }

    /// Authenticates the `authorization: Bearer` token of a call.
    pub async fn authenticate(&self, metadata: &MetadataMap) -> Result<BoundPod, Status> {
        let header = metadata
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| Status::unauthenticated("missing bearer token"))?;
        let token = header
            .get(..7)
            .filter(|p| p.eq_ignore_ascii_case("bearer "))
            .map(|_| &header[7..])
            .ok_or_else(|| Status::unauthenticated("authorization is not a bearer token"))?;
        self.review(token).await
    }

    /// Reviews `token` and reads the pod that it is bound to.
    pub async fn review(&self, token: &str) -> Result<BoundPod, Status> {
        if token.is_empty() || token.len() > MAX_TOKEN_BYTES {
            return Err(Status::unauthenticated("token is empty or too long"));
        }
        let review = TokenReview {
            spec: TokenReviewSpec {
                token: token.to_owned(),
                audiences: Some(vec![self.audience.clone()]),
            },
            ..Default::default()
        };
        let status = Api::<TokenReview>::all(self.client.clone())
            .create(&PostParams::default(), &review)
            .await
            .map_err(|e| Status::unavailable(format!("TokenReview failed: {e}")))?
            .status
            .unwrap_or_default();
        if status.authenticated != Some(true) {
            return Err(Status::unauthenticated(format!(
                "token rejected: {}",
                status.error.unwrap_or_default()
            )));
        }
        if !status
            .audiences
            .unwrap_or_default()
            .contains(&self.audience)
        {
            return Err(Status::unauthenticated(format!(
                "token is not for audience {}",
                self.audience
            )));
        }
        let user = status.user.unwrap_or_default();
        let extra = user.extra.unwrap_or_default();
        let (namespace, service_account) = user
            .username
            .as_deref()
            .and_then(|u| u.strip_prefix("system:serviceaccount:"))
            .and_then(|u| u.split_once(':'))
            .ok_or_else(|| {
                Status::permission_denied("token does not belong to a ServiceAccount")
            })?;
        let name = single(&extra, "authentication.kubernetes.io/pod-name")?;
        let uid = single(&extra, "authentication.kubernetes.io/pod-uid")?;
        let pod = Api::<Pod>::namespaced(self.client.clone(), namespace)
            .get_opt(&name)
            .await
            .map_err(|e| Status::unavailable(format!("read pod {namespace}/{name}: {e}")))?
            .ok_or_else(|| {
                Status::unauthenticated(format!("pod {namespace}/{name} does not exist"))
            })?;
        if pod.metadata.uid.as_deref() != Some(uid.as_str()) {
            return Err(Status::unauthenticated(format!(
                "pod {namespace}/{name} has a different UID"
            )));
        }
        let node_name = pod.spec.and_then(|s| s.node_name).ok_or_else(|| {
            Status::unauthenticated(format!("pod {namespace}/{name} is not scheduled"))
        })?;
        Ok(BoundPod {
            namespace: namespace.to_owned(),
            name,
            uid,
            service_account: service_account.to_owned(),
            node_name,
        })
    }
}

fn single(extra: &BTreeMap<String, Vec<String>>, key: &str) -> Result<String, Status> {
    match extra.get(key).map(Vec::as_slice) {
        Some([v]) if !v.is_empty() => Ok(v.clone()),
        _ => Err(Status::permission_denied("token is not bound to a pod")),
    }
}

fn fingerprint(parts: &[&[u8]]) -> u64 {
    let mut h = DefaultHasher::new();
    parts.hash(&mut h);
    h.finish()
}

fn read(path: &Path) -> Result<Vec<u8>, rustls::Error> {
    std::fs::read(path).map_err(|e| rustls::Error::General(format!("read {}: {e}", path.display())))
}

#[derive(Debug)]
struct ReloadingVerifier {
    path: PathBuf,
    provider: Arc<CryptoProvider>,
    current: Mutex<Option<(u64, Arc<WebPkiServerVerifier>)>>,
}

impl ReloadingVerifier {
    fn current(&self) -> Result<Arc<WebPkiServerVerifier>, rustls::Error> {
        let pem = read(&self.path)?;
        let fp = fingerprint(&[&pem]);
        let mut current = self.current.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((f, v)) = current.as_ref()
            && *f == fp
        {
            return Ok(v.clone());
        }
        let mut roots = RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(&pem) {
            let cert = cert.map_err(|e| {
                rustls::Error::General(format!("parse {}: {e}", self.path.display()))
            })?;
            roots.add(cert)?;
        }
        let verifier =
            WebPkiServerVerifier::builder_with_provider(Arc::new(roots), self.provider.clone())
                .build()
                .map_err(|e| {
                    rustls::Error::General(format!("trust {}: {e}", self.path.display()))
                })?;
        *current = Some((fp, verifier.clone()));
        Ok(verifier)
    }
}

impl ServerCertVerifier for ReloadingVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.current()?
            .verify_server_cert(end_entity, intermediates, server_name, ocsp, now)
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 is disabled".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn roots(path: &Path) -> Result<RootCertStore, rustls::Error> {
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(&read(path)?) {
        let cert =
            cert.map_err(|e| rustls::Error::General(format!("parse {}: {e}", path.display())))?;
        roots.add(cert)?;
    }
    Ok(roots)
}

#[derive(Debug)]
struct ReloadingClientVerifier {
    path: PathBuf,
    provider: Arc<CryptoProvider>,
    current: Mutex<Option<(u64, Arc<dyn ClientCertVerifier>)>>,
}

impl ReloadingClientVerifier {
    fn current(&self) -> Result<Arc<dyn ClientCertVerifier>, rustls::Error> {
        let fp = fingerprint(&[&read(&self.path)?]);
        let mut current = self.current.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((f, v)) = current.as_ref()
            && *f == fp
        {
            return Ok(v.clone());
        }
        let verifier = WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots(&self.path)?),
            self.provider.clone(),
        )
        .build()
        .map_err(|e| rustls::Error::General(format!("trust {}: {e}", self.path.display())))?;
        *current = Some((fp, verifier.clone()));
        Ok(verifier)
    }
}

impl ClientCertVerifier for ReloadingClientVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        self.current()?
            .verify_client_cert(end_entity, intermediates, now)
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 is disabled".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[derive(Debug)]
struct ReloadingCert {
    cert: PathBuf,
    key: PathBuf,
    provider: Arc<CryptoProvider>,
    current: Mutex<Option<(u64, Arc<CertifiedKey>)>>,
}

impl ReloadingCert {
    fn current(&self) -> Result<Arc<CertifiedKey>, rustls::Error> {
        let (cert, key) = (read(&self.cert)?, zeroize::Zeroizing::new(read(&self.key)?));
        let fp = fingerprint(&[&cert, &key]);
        let mut current = self.current.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((f, k)) = current.as_ref()
            && *f == fp
        {
            return Ok(k.clone());
        }
        let chain = CertificateDer::pem_slice_iter(&cert)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| rustls::Error::General(format!("parse {}: {e}", self.cert.display())))?;
        let key = PrivateKeyDer::from_pem_slice(&key)
            .map_err(|e| rustls::Error::General(format!("parse {}: {e}", self.key.display())))?;
        let certified = Arc::new(CertifiedKey::from_der(chain, key, &self.provider)?);
        *current = Some((fp, certified.clone()));
        Ok(certified)
    }
}

impl ResolvesServerCert for ReloadingCert {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.current()
            .inspect_err(|e| tracing::error!(error = %e, "load server certificate"))
            .ok()
    }
}
