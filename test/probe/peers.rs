// SPDX-License-Identifier: Apache-2.0

//! Test peers of the probe uplinks: a CA, an in-process `TelemetryIngest` server that
//! records every batch, and an in-process `NodeLocal` server that records every outcome.
//! The servers use the authenticated channel module and accept any bearer token.

#![allow(dead_code)]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use proto::agility::v1::agent_sync_server::{AgentSync, AgentSyncServer};
use proto::agility::v1::node_local_server::{NodeLocal, NodeLocalServer};
use proto::agility::v1::telemetry_ingest_server::{TelemetryIngest, TelemetryIngestServer};
use proto::agility::v1::{
    AgentMessage, CanaryOutcome, CryptoTelemetryBatch, OperatorMessage, TelemetryAck,
    operator_message,
};
use proto::channel;
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use tokio_stream::wrappers::{ReceiverStream, TcpListenerStream, UnixListenerStream};
use tonic::{Request, Response, Status, Streaming};

pub const ENGINE_NAME: &str = "epitaxy-cbom-engine.epitaxy-system.svc";
pub const AGENT_NAME: &str = "epitaxy-credential-agent.epitaxy-system.svc";
pub const OPERATOR_NAME: &str = "epitaxy-operator.epitaxy-system.svc";

/// A CA and server certificates for both names, written to `dir`.
pub struct Pki {
    pub ca: PathBuf,
    pub cert: PathBuf,
    pub key: PathBuf,
    pub token: PathBuf,
    issuer: Issuer<'static, KeyPair>,
    dir: PathBuf,
}

impl Pki {
    pub fn new(dir: &Path) -> Self {
        let mut ca = CertificateParams::new(Vec::new()).unwrap();
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca.distinguished_name
            .push(rcgen::DnType::CommonName, "epitaxy probe test CA");
        let ca_key = KeyPair::generate().unwrap();
        let ca_pem = ca.self_signed(&ca_key).unwrap().pem();
        let issuer = Issuer::new(ca, ca_key);
        let key = KeyPair::generate().unwrap();
        let leaf = CertificateParams::new(vec![
            ENGINE_NAME.into(),
            AGENT_NAME.into(),
            OPERATOR_NAME.into(),
        ])
        .unwrap()
        .signed_by(&key, &issuer)
        .unwrap();
        let w = |name: &str, body: &str| {
            let p = dir.join(name);
            std::fs::write(&p, body).unwrap();
            p
        };
        Self {
            ca: w("ca.crt", &ca_pem),
            cert: w("tls.crt", &leaf.pem()),
            key: w("tls.key", &key.serialize_pem()),
            token: w("token", "test-token"),
            issuer,
            dir: dir.to_owned(),
        }
    }

    /// An ECDSA P-256 server certificate of this CA for DNS names and IP addresses.
    pub fn server(&self, name: &str, sans: &[&str]) -> (String, String) {
        let mut p = CertificateParams::new(Vec::new()).unwrap();
        for s in sans {
            p.subject_alt_names.push(match s.parse() {
                Ok(ip) => rcgen::SanType::IpAddress(ip),
                Err(_) => rcgen::SanType::DnsName((*s).try_into().unwrap()),
            });
        }
        let key = KeyPair::generate().unwrap();
        let crt = p.signed_by(&key, &self.issuer).unwrap();
        let (c, k) = (
            self.dir.join(format!("{name}.crt")),
            self.dir.join(format!("{name}.key")),
        );
        std::fs::write(&c, crt.pem()).unwrap();
        std::fs::write(&k, key.serialize_pem()).unwrap();
        (c.display().to_string(), k.display().to_string())
    }

    pub fn endpoint(&self, address: String, server_name: &str) -> probe::uplink::Endpoint {
        probe::uplink::Endpoint {
            address,
            server_name: server_name.into(),
            tls: Arc::new(channel::client_config(&self.ca).unwrap()),
            token: channel::TokenFile(self.token.clone()),
        }
    }
}

#[derive(Clone, Default)]
pub struct Engine {
    pub batches: Arc<Mutex<Vec<CryptoTelemetryBatch>>>,
    /// While set, the engine is away: it closes new connections at once, and every
    /// stream fails at its next message.
    pub down: Arc<std::sync::atomic::AtomicBool>,
}

#[tonic::async_trait]
impl TelemetryIngest for Engine {
    async fn report(
        &self,
        req: Request<Streaming<CryptoTelemetryBatch>>,
    ) -> Result<Response<TelemetryAck>, Status> {
        if req.metadata().get("authorization").is_none() {
            return Err(Status::unauthenticated("no token"));
        }
        let mut s = req.into_inner();
        let mut n = 0;
        while let Some(b) = s.message().await? {
            if self.down.load(std::sync::atomic::Ordering::Relaxed) {
                return Err(Status::unavailable("engine is away"));
            }
            n += b.flows.len() as u64;
            self.batches.lock().unwrap().push(b);
        }
        Ok(Response::new(TelemetryAck {
            accepted_flows: n,
            late_flows: 0,
        }))
    }
}

#[derive(Clone, Default)]
pub struct Agent {
    pub outcomes: Arc<Mutex<Vec<CanaryOutcome>>>,
}

#[tonic::async_trait]
impl NodeLocal for Agent {
    async fn outcomes(
        &self,
        req: Request<Streaming<CanaryOutcome>>,
    ) -> Result<Response<()>, Status> {
        let mut s = req.into_inner();
        while let Some(o) = s.message().await? {
            self.outcomes.lock().unwrap().push(o);
        }
        Ok(Response::new(()))
    }
}

impl Engine {
    /// Serves on `addr` until the returned handle is aborted.
    pub async fn serve(&self, pki: &Pki, addr: SocketAddr) -> tokio::task::JoinHandle<()> {
        let tls = Arc::new(channel::server_config(&pki.cert, &pki.key).unwrap());
        let l = tokio::net::TcpListener::bind(addr).await.unwrap();
        let svc = TelemetryIngestServer::new(self.clone());
        let down = self.down.clone();
        let accepted = tokio_stream::StreamExt::filter(TcpListenerStream::new(l), move |_| {
            !down.load(std::sync::atomic::Ordering::Relaxed)
        });
        tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(svc)
                .serve_with_incoming(channel::tls_incoming(accepted, tls))
                .await;
        })
    }
}

impl Agent {
    pub async fn serve(&self, pki: &Pki, sock: &Path) -> tokio::task::JoinHandle<()> {
        let tls = Arc::new(channel::server_config(&pki.cert, &pki.key).unwrap());
        let _ = std::fs::remove_file(sock);
        let l = tokio::net::UnixListener::bind(sock).unwrap();
        let svc = NodeLocalServer::new(self.clone());
        tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(svc)
                .serve_with_incoming(channel::tls_incoming(UnixListenerStream::new(l), tls))
                .await;
        })
    }
}

type Outbox = tokio::sync::mpsc::Sender<Result<OperatorMessage, Status>>;

/// An `AgentSync` server that stands in for the operator: it records what the agent
/// sends and forwards what the test sends. One agent stream at a time.
#[derive(Clone, Default)]
pub struct Operator {
    pub inbox: Arc<Mutex<Vec<AgentMessage>>>,
    outbox: Arc<Mutex<Option<Outbox>>>,
}

impl Operator {
    /// Serves on `addr` and returns the port.
    pub async fn serve(&self, pki: &Pki, addr: SocketAddr) -> u16 {
        let tls = Arc::new(channel::server_config(&pki.cert, &pki.key).unwrap());
        let l = tokio::net::TcpListener::bind(addr).await.unwrap();
        let port = l.local_addr().unwrap().port();
        let svc = AgentSyncServer::new(self.clone());
        tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(svc)
                .serve_with_incoming(channel::tls_incoming(TcpListenerStream::new(l), tls))
                .await;
        });
        port
    }

    pub async fn send(&self, msg: operator_message::Msg) {
        let tx = self
            .outbox
            .lock()
            .unwrap()
            .clone()
            .expect("agent connected");
        tx.send(Ok(OperatorMessage { msg: Some(msg) }))
            .await
            .unwrap();
    }
}

#[tonic::async_trait]
impl AgentSync for Operator {
    type SyncStream = ReceiverStream<Result<OperatorMessage, Status>>;

    async fn sync(
        &self,
        req: Request<Streaming<AgentMessage>>,
    ) -> Result<Response<Self::SyncStream>, Status> {
        let (tx, rx) = tokio::sync::mpsc::channel(16);
        *self.outbox.lock().unwrap() = Some(tx);
        let (inbox, mut s) = (self.inbox.clone(), req.into_inner());
        tokio::spawn(async move {
            while let Ok(Some(m)) = s.message().await {
                inbox.lock().unwrap().push(m);
            }
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }
}
