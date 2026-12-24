// SPDX-License-Identifier: Apache-2.0

//! Test support: a CA on aws-lc-rs that verifies and signs CSRs, and an in-process `AgentSync`
//! server that speaks the real protobuf and stands in for the operator.

#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use aws_lc_rs::signature::{self, UnparsedPublicKey, VerificationAlgorithm};
use proto::agility::v1::agent_sync_server::{AgentSync, AgentSyncServer};
use proto::agility::v1::*;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, IsCa, Issuer, KeyPair, PublicKeyData,
    SanType,
};
use tokio::sync::{Notify, mpsc, watch};
use tokio_stream::wrappers::{ReceiverStream, TcpListenerStream};
use tonic::{Request, Response, Status, Streaming};
use x509_parser::prelude::*;

pub struct Csr {
    pub spki: Vec<u8>,
    pub key: Vec<u8>,
    pub alg: &'static rcgen::SignatureAlgorithm,
    pub sans: Vec<String>,
    pub critical: bool,
}

impl PublicKeyData for Csr {
    fn subject_public_key_info(&self) -> Vec<u8> {
        self.spki.clone()
    }
    fn der_bytes(&self) -> &[u8] {
        &self.key
    }
    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        self.alg
    }
}

/// Parses a CSR and verifies its signature with aws-lc-rs, because x509-parser has no ML-DSA.
pub fn parse_csr(pem: &str) -> Result<Csr, String> {
    let (_, p) = parse_x509_pem(pem.as_bytes()).map_err(|e| e.to_string())?;
    let (_, csr) = X509CertificationRequest::from_der(&p.contents).map_err(|e| e.to_string())?;
    let info = &csr.certification_request_info;
    let (verify, alg): (
        &dyn VerificationAlgorithm,
        &'static rcgen::SignatureAlgorithm,
    ) = match csr.signature_algorithm.algorithm.to_id_string().as_str() {
        "1.2.840.10045.4.3.2" => (
            &signature::ECDSA_P256_SHA256_ASN1,
            &rcgen::PKCS_ECDSA_P256_SHA256,
        ),
        "2.16.840.1.101.3.4.3.17" => (&signature::ML_DSA_44, &rcgen::PKCS_ML_DSA_44),
        "2.16.840.1.101.3.4.3.18" => (&signature::ML_DSA_65, &rcgen::PKCS_ML_DSA_65),
        "2.16.840.1.101.3.4.3.19" => (&signature::ML_DSA_87, &rcgen::PKCS_ML_DSA_87),
        other => return Err(format!("unexpected signature algorithm {other}")),
    };
    UnparsedPublicKey::new(verify, &info.subject_pki.subject_public_key.data)
        .verify(info.raw, &csr.signature_value.data)
        .map_err(|_| "bad CSR signature".to_owned())?;
    if info.subject.iter().count() != 0 {
        return Err("subject is not empty".into());
    }
    let mut sans = Vec::new();
    for ext in csr.requested_extensions().into_iter().flatten() {
        match ext {
            ParsedExtension::SubjectAlternativeName(san) => {
                sans.extend(san.general_names.iter().map(|n| match n {
                    GeneralName::URI(u) => format!("URI:{u}"),
                    GeneralName::DNSName(d) => format!("DNS:{d}"),
                    other => format!("{other:?}"),
                }))
            }
            other => return Err(format!("unexpected extension {other:?}")),
        }
    }
    let mut critical = false;
    for attr in info.attributes() {
        if let ParsedCriAttribute::ExtensionRequest(req) = attr.parsed_attribute() {
            critical = req.extensions.iter().all(|e| e.critical);
        }
    }
    Ok(Csr {
        spki: info.subject_pki.raw.to_vec(),
        key: info.subject_pki.subject_public_key.data.to_vec(),
        alg,
        sans,
        critical,
    })
}

/// A small CA on aws-lc-rs.
pub struct TestCa {
    pub issuer: Issuer<'static, KeyPair>,
    pub pem: String,
    key_pem: String,
    params: CertificateParams,
}

impl TestCa {
    pub fn new(alg: &'static rcgen::SignatureAlgorithm) -> Self {
        let mut params = CertificateParams::new(Vec::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "epitaxy test CA");
        let key = KeyPair::generate_for(alg).unwrap();
        let pem = params.self_signed(&key).unwrap().pem();
        let key_pem = key.serialize_pem();
        Self {
            issuer: Issuer::new(params.clone(), key),
            pem,
            key_pem,
            params,
        }
    }

    /// The same CA, for a second fake operator: Envoy resumes a ticket of another node only when
    /// both nodes present certificates of the same issuer.
    pub fn copy(&self) -> Self {
        let key = KeyPair::from_pem(&self.key_pem).unwrap();
        let (pem, key_pem, params) = (self.pem.clone(), self.key_pem.clone(), self.params.clone());
        Self {
            issuer: Issuer::new(params.clone(), key),
            pem,
            key_pem,
            params,
        }
    }

    /// Issues a certificate with the SANs of a verified CSR.
    pub fn sign(&self, csr_pem: &str, lifetime: Duration) -> Result<(String, SystemTime), String> {
        let csr = parse_csr(csr_pem)?;
        let mut params = CertificateParams::default();
        params.distinguished_name = DistinguishedName::new();
        let now = SystemTime::now();
        let not_after = now + lifetime;
        params.not_before = (now - Duration::from_secs(60)).into();
        params.not_after = not_after.into();
        for n in &csr.sans {
            params
                .subject_alt_names
                .push(match n.split_once(':').unwrap() {
                    ("URI", u) => SanType::URI(u.try_into().unwrap()),
                    ("DNS", d) => SanType::DnsName(d.try_into().unwrap()),
                    _ => return Err(format!("unexpected SAN {n}")),
                });
        }
        Ok((
            params
                .signed_by(&csr, &self.issuer)
                .map_err(|e| e.to_string())?
                .pem(),
            not_after,
        ))
    }

    /// A TLS server certificate and key for `name`.
    pub fn server(&self, name: &str) -> (String, String) {
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = CertificateParams::new(vec![name.to_owned()])
            .unwrap()
            .signed_by(&key, &self.issuer)
            .unwrap();
        (cert.pem(), key.serialize_pem())
    }
}

pub fn write(dir: &Path, name: &str, content: &str) -> PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, content).unwrap();
    p
}

struct State {
    ca: TestCa,
    pqc_ca: TestCa,
    issuing: AtomicBool,
    lifetime: Mutex<Duration>,
    inbox: mpsc::UnboundedSender<AgentMessage>,
    outbox: Mutex<Option<mpsc::Sender<Result<OperatorMessage, Status>>>>,
    disconnect: Notify,
    hellos: watch::Sender<Vec<AgentHello>>,
    issued: Mutex<Vec<IssueRequest>>,
    review: Option<proto::channel::Authenticator>,
}

/// An `AgentSync` server for tests. It signs issue requests itself while `issuing` is on.
pub struct FakeOperator {
    state: Arc<State>,
    inbox: tokio::sync::Mutex<mpsc::UnboundedReceiver<AgentMessage>>,
    pub addr: String,
    pub server_name: String,
    pub ca_file: PathBuf,
    pub token_file: PathBuf,
}

impl FakeOperator {
    /// Listens on `bind` (for example 127.0.0.1:0) and writes the trust and token files to `dir`.
    pub async fn start(dir: &Path, bind: &str) -> Self {
        Self::start_with(dir, bind, None).await
    }

    /// With `review`, the server checks the bearer token with TokenReview, as the operator does.
    pub async fn start_with(
        dir: &Path,
        bind: &str,
        review: Option<proto::channel::Authenticator>,
    ) -> Self {
        Self::start_inner(dir, bind, review, None).await
    }

    /// A second fake operator with the workload CAs of `other`, as one cluster has.
    pub async fn start_like(dir: &Path, bind: &str, other: &FakeOperator) -> Self {
        Self::start_inner(
            dir,
            bind,
            None,
            Some((other.state.ca.copy(), other.state.pqc_ca.copy())),
        )
        .await
    }

    async fn start_inner(
        dir: &Path,
        bind: &str,
        review: Option<proto::channel::Authenticator>,
        cas: Option<(TestCa, TestCa)>,
    ) -> Self {
        let (ca, pqc_ca) = cas.unwrap_or_else(|| {
            (
                TestCa::new(&rcgen::PKCS_ECDSA_P256_SHA256),
                TestCa::new(&rcgen::PKCS_ML_DSA_65),
            )
        });
        let tls_ca = TestCa::new(&rcgen::PKCS_ECDSA_P256_SHA256);
        let server_name = "epitaxy-operator.epitaxy-system.svc".to_owned();
        let (crt, key) = tls_ca.server(&server_name);
        let ca_file = write(dir, "operator-ca.crt", &tls_ca.pem);
        let (crt, key) = (
            write(dir, "operator.crt", &crt),
            write(dir, "operator.key", &key),
        );
        let token_file = write(dir, "operator-token", "operator-token-1");
        let (tx, rx) = mpsc::unbounded_channel();
        let state = Arc::new(State {
            ca,
            pqc_ca,
            issuing: AtomicBool::new(true),
            lifetime: Mutex::new(Duration::from_secs(3600)),
            inbox: tx,
            outbox: Mutex::new(None),
            disconnect: Notify::new(),
            hellos: watch::channel(Vec::new()).0,
            issued: Mutex::default(),
            review,
        });
        let tls = Arc::new(proto::channel::server_config(crt, key).unwrap());
        let listener = tokio::net::TcpListener::bind(bind).await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let svc = AgentSyncServer::new(Svc(state.clone()));
        tokio::spawn(
            tonic::transport::Server::builder()
                .add_service(svc)
                .serve_with_incoming(proto::channel::tls_incoming(
                    TcpListenerStream::new(listener),
                    tls,
                )),
        );
        Self {
            state,
            inbox: tokio::sync::Mutex::new(rx),
            addr,
            server_name,
            ca_file,
            token_file,
        }
    }

    pub fn set_issuing(&self, on: bool) {
        self.state.issuing.store(on, Ordering::SeqCst);
    }

    pub fn set_lifetime(&self, d: Duration) {
        *self.state.lifetime.lock().unwrap() = d;
    }

    pub fn trust(&self) -> String {
        format!("{}{}", self.state.ca.pem, self.state.pqc_ca.pem)
    }

    pub fn hellos(&self) -> Vec<AgentHello> {
        self.state.hellos.borrow().clone()
    }

    /// Waits until the agent has opened `n` streams.
    pub async fn wait_hellos(&self, n: usize) -> AgentHello {
        let mut rx = self.state.hellos.subscribe();
        let h = tokio::time::timeout(Duration::from_secs(60), rx.wait_for(|h| h.len() >= n))
            .await
            .expect("hello in time")
            .unwrap();
        h[n - 1].clone()
    }

    pub fn issued(&self) -> Vec<IssueRequest> {
        self.state.issued.lock().unwrap().clone()
    }

    pub async fn send(&self, msg: operator_message::Msg) {
        let tx = self
            .state
            .outbox
            .lock()
            .unwrap()
            .clone()
            .expect("agent connected");
        tx.send(Ok(OperatorMessage { msg: Some(msg) }))
            .await
            .unwrap();
    }

    /// Sends the full binding state of one policy. The agent does not acknowledge it; a later
    /// message on the same stream sees it applied.
    pub async fn bindings(&self, namespace: &str, name: &str, pods: Vec<PodBinding>) {
        let b = PodBindings {
            policy_namespace: namespace.into(),
            policy_name: name.into(),
            pods,
        };
        self.send(operator_message::Msg::PodBindings(b)).await;
    }

    pub async fn directive(&self, d: StageDirective) -> StageAck {
        let generation = d.generation;
        self.send(operator_message::Msg::StageDirective(d)).await;
        loop {
            if let agent_message::Msg::StageAck(a) = self.recv().await
                && a.generation == generation
            {
                return a;
            }
        }
    }

    /// The next message other than a hello or an issue request that the fake signed.
    pub async fn recv(&self) -> agent_message::Msg {
        let m = tokio::time::timeout(Duration::from_secs(90), self.inbox.lock().await.recv())
            .await
            .expect("agent message in time")
            .expect("operator inbox open");
        m.msg.expect("message has a body")
    }

    /// Closes the current stream, as an operator restart does.
    pub fn disconnect(&self) {
        self.state.outbox.lock().unwrap().take();
        self.state.disconnect.notify_waiters();
    }
}

struct Svc(Arc<State>);

#[tonic::async_trait]
impl AgentSync for Svc {
    type SyncStream = ReceiverStream<Result<OperatorMessage, Status>>;

    async fn sync(
        &self,
        req: Request<Streaming<AgentMessage>>,
    ) -> Result<Response<Self::SyncStream>, Status> {
        match &self.0.review {
            Some(a) => _ = a.authenticate(req.metadata()).await?,
            None => {
                let auth = req
                    .metadata()
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or_default();
                if !auth.starts_with("Bearer operator-token") {
                    return Err(Status::unauthenticated("no token"));
                }
            }
        }
        let mut s = req.into_inner();
        let first = s.message().await?.and_then(|m| m.msg);
        let Some(agent_message::Msg::Hello(h)) = first else {
            return Err(Status::failed_precondition(
                "first message is not AgentHello",
            ));
        };
        let (tx, rx) = mpsc::channel(64);
        *self.0.outbox.lock().unwrap() = Some(tx.clone());
        self.0.hellos.send_modify(|v| v.push(h));
        let state = self.0.clone();
        tokio::spawn(async move {
            loop {
                let m = tokio::select! {
                    m = s.message() => m,
                    _ = state.disconnect.notified() => return,
                };
                let Ok(Some(AgentMessage { msg: Some(m) })) = m else {
                    return;
                };
                match m {
                    agent_message::Msg::IssueRequest(r) if state.issuing.load(Ordering::SeqCst) => {
                        state.issued.lock().unwrap().push(r.clone());
                        let ca = if r.slot() == CredentialSlot::Pqc {
                            &state.pqc_ca
                        } else {
                            &state.ca
                        };
                        let lifetime = *state.lifetime.lock().unwrap();
                        let resp = match ca.sign(&r.csr_pem, lifetime) {
                            Ok((chain, not_after)) => IssueResponse {
                                request_id: r.request_id,
                                pod_uid: r.pod_uid,
                                slot: r.slot,
                                certificate_chain_pem: format!("{chain}{}", ca.pem),
                                trust_bundle_pem: format!("{}{}", state.ca.pem, state.pqc_ca.pem),
                                not_after: Some(not_after.into()),
                                error: String::new(),
                            },
                            Err(e) => IssueResponse {
                                request_id: r.request_id,
                                error: e,
                                ..Default::default()
                            },
                        };
                        if tx
                            .send(Ok(OperatorMessage {
                                msg: Some(operator_message::Msg::IssueResponse(resp)),
                            }))
                            .await
                            .is_err()
                        {
                            return;
                        }
                    }
                    agent_message::Msg::IssueRequest(_) => {}
                    agent_message::Msg::Hello(h) => state.hellos.send_modify(|v| v.push(h)),
                    other => _ = state.inbox.send(AgentMessage { msg: Some(other) }),
                }
            }
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }
}

pub fn digest(n: u8) -> Vec<u8> {
    vec![n; 32]
}

pub fn plan(policy: (&str, &str), canary: CredentialSlot) -> SdsResourcePlan {
    let name = |c: &str| format!("epitaxy/{}/{}/{c}", policy.0, policy.1);
    SdsResourcePlan {
        resources: vec![
            SdsResource {
                name: name("baseline"),
                slot: CredentialSlot::Classical.into(),
                fallback_slot: CredentialSlot::Classical.into(),
            },
            SdsResource {
                name: name("canary"),
                slot: canary.into(),
                fallback_slot: CredentialSlot::Classical.into(),
            },
        ],
    }
}

/// An SDS subscription to one resource, as Envoy opens it, that ACKs every response.
pub struct SdsWatch {
    tx: mpsc::Sender<envoy_types::pb::envoy::service::discovery::v3::DiscoveryRequest>,
    rx: Streaming<envoy_types::pb::envoy::service::discovery::v3::DiscoveryResponse>,
    name: String,
}

pub type Secret = envoy_types::pb::envoy::extensions::transport_sockets::tls::v3::Secret;

/// A plaintext gRPC channel to a Unix socket. It connects through `/proc/self/fd`, because
/// kubelet paths exceed the `sun_path` limit.
pub async fn uds(socket: &Path) -> tonic::transport::Channel {
    use std::os::fd::AsRawFd;
    let dir = Arc::new(std::fs::File::open(socket.parent().unwrap()).unwrap());
    let name = socket.file_name().unwrap().to_owned();
    tonic::transport::Endpoint::from_static("http://uds")
        .connect_with_connector(tower::service_fn(move |_| {
            let path = PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd())).join(&name);
            async move {
                Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(
                    tokio::net::UnixStream::connect(path).await?,
                ))
            }
        }))
        .await
        .unwrap()
}

impl SdsWatch {
    pub async fn open(socket: &Path, name: &str) -> Self {
        use envoy_types::pb::envoy::service::discovery::v3::DiscoveryRequest;
        use envoy_types::pb::envoy::service::secret::v3::secret_discovery_service_client::SecretDiscoveryServiceClient;
        let ch = uds(socket).await;
        let (tx, rx) = mpsc::channel(8);
        let mut r = DiscoveryRequest::default();
        r.type_url = credential_agent::sds::SECRET_TYPE.into();
        r.resource_names = vec![name.into()];
        tx.send(r).await.unwrap();
        let rx = SecretDiscoveryServiceClient::new(ch)
            .stream_secrets(ReceiverStream::new(rx))
            .await
            .unwrap()
            .into_inner();
        Self {
            tx,
            rx,
            name: name.into(),
        }
    }

    /// The next pushed version of the resource.
    pub async fn next(&mut self) -> Secret {
        use envoy_types::pb::envoy::service::discovery::v3::DiscoveryRequest;
        use prost::Message;
        let resp = tokio::time::timeout(Duration::from_secs(90), self.rx.message())
            .await
            .expect("SDS push in time")
            .unwrap()
            .expect("SDS stream open");
        let mut ack = DiscoveryRequest::default();
        ack.type_url = resp.type_url.clone();
        ack.resource_names = vec![self.name.clone()];
        ack.version_info = resp.version_info.clone();
        ack.response_nonce = resp.nonce.clone();
        self.tx.send(ack).await.unwrap();
        assert_eq!(resp.resources.len(), 1);
        Secret::decode(resp.resources[0].value.as_slice()).unwrap()
    }
}

/// The PEM chain of a `TlsCertificate` secret.
pub fn chain(s: &Secret) -> String {
    use envoy_types::pb::envoy::config::core::v3::data_source::Specifier;
    use envoy_types::pb::envoy::extensions::transport_sockets::tls::v3::secret::Type;
    match &s.r#type {
        Some(Type::TlsCertificate(c)) => match c
            .certificate_chain
            .as_ref()
            .and_then(|d| d.specifier.as_ref())
        {
            Some(Specifier::InlineBytes(b)) => String::from_utf8(b.clone()).unwrap(),
            _ => panic!("no inline chain"),
        },
        _ => panic!("{} is not a certificate", s.name),
    }
}

/// The keys of a `TlsSessionTicketKeys` secret.
pub fn ticket_keys(s: &Secret) -> Vec<Vec<u8>> {
    use envoy_types::pb::envoy::config::core::v3::data_source::Specifier;
    use envoy_types::pb::envoy::extensions::transport_sockets::tls::v3::secret::Type;
    let Some(Type::SessionTicketKeys(t)) = &s.r#type else {
        panic!("{} has no ticket keys", s.name)
    };
    t.keys
        .iter()
        .map(|k| match &k.specifier {
            Some(Specifier::InlineBytes(b)) => b.clone(),
            _ => panic!("no inline key"),
        })
        .collect()
}

/// The public key algorithm OID of the leaf in a PEM chain.
pub fn leaf_alg(chain_pem: &str) -> String {
    let (_, p) = parse_x509_pem(chain_pem.as_bytes()).unwrap();
    let (_, c) = X509Certificate::from_der(&p.contents).unwrap();
    c.public_key().algorithm.algorithm.to_id_string()
}

pub const EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
pub const ML_DSA_65: &str = "2.16.840.1.101.3.4.3.18";
