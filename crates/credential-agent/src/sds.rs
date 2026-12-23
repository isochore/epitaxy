// SPDX-License-Identifier: Apache-2.0

//! Envoy SDS v3 on the per-pod Unix socket.
//!
//! Envoy Gateway configures SDS secrets with `api_type: GRPC`, so Envoy opens state-of-the-world
//! `StreamSecrets` streams. The server answers only with the resources that a stream requests,
//! and only when they exist, because Envoy rejects an SDS response without its resource. A NACK
//! is logged and the server waits for new content.

use std::collections::BTreeMap;
use std::sync::Arc;

use envoy_types::pb::envoy::config::core::v3::{DataSource, data_source::Specifier};
use envoy_types::pb::envoy::extensions::transport_sockets::tls::v3::{
    CertificateValidationContext, Secret, TlsCertificate, TlsSessionTicketKeys, secret::Type,
};
use envoy_types::pb::envoy::service::discovery::v3::{
    DeltaDiscoveryRequest, DeltaDiscoveryResponse, DiscoveryRequest, DiscoveryResponse,
};
use envoy_types::pb::envoy::service::secret::v3::secret_discovery_service_server::{
    SecretDiscoveryService, SecretDiscoveryServiceServer,
};
use envoy_types::pb::google::protobuf::Any;
use prost::Message;
use tokio::sync::{mpsc, watch};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status, Streaming};
use zeroize::{Zeroize, Zeroizing};

pub const SECRET_TYPE: &str =
    "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.Secret";
const MAX_NAMES: usize = 16;
const MAX_NAME_LEN: usize = 512;

/// Encoded secrets by name, with a version that changes with the content.
#[derive(Clone, Default, PartialEq)]
pub struct Resources {
    pub version: u64,
    pub secrets: BTreeMap<String, Arc<Zeroizing<Vec<u8>>>>,
}

/// Replaces the secrets and bumps the version when they differ. Returns true on a change.
pub fn publish(
    tx: &watch::Sender<Resources>,
    secrets: BTreeMap<String, Arc<Zeroizing<Vec<u8>>>>,
) -> bool {
    tx.send_if_modified(|r| {
        if r.secrets == secrets {
            return false;
        }
        r.secrets = secrets;
        r.version += 1;
        true
    })
}

fn inline(b: &[u8]) -> Option<DataSource> {
    let mut d = DataSource::default();
    d.specifier = Some(Specifier::InlineBytes(b.to_vec()));
    Some(d)
}

fn encode(name: &str, t: Type) -> Arc<Zeroizing<Vec<u8>>> {
    let mut s = Secret::default();
    s.name = name.to_owned();
    s.r#type = Some(t);
    let out = Arc::new(Zeroizing::new(s.encode_to_vec()));
    if let Some(Type::TlsCertificate(c)) = &mut s.r#type
        && let Some(Specifier::InlineBytes(k)) =
            c.private_key.as_mut().and_then(|d| d.specifier.as_mut())
    {
        k.zeroize();
    }
    if let Some(Type::SessionTicketKeys(t)) = &mut s.r#type {
        for k in &mut t.keys {
            if let Some(Specifier::InlineBytes(k)) = k.specifier.as_mut() {
                k.zeroize();
            }
        }
    }
    out
}

pub fn tls_certificate(name: &str, chain_pem: &str, key_pem: &str) -> Arc<Zeroizing<Vec<u8>>> {
    let mut c = TlsCertificate::default();
    c.certificate_chain = inline(chain_pem.as_bytes());
    c.private_key = inline(key_pem.as_bytes());
    encode(name, Type::TlsCertificate(c))
}

pub fn session_ticket_keys(name: &str, keys: &[&[u8]]) -> Arc<Zeroizing<Vec<u8>>> {
    let mut t = TlsSessionTicketKeys::default();
    t.keys = keys.iter().filter_map(|k| inline(k)).collect();
    encode(name, Type::SessionTicketKeys(t))
}

pub fn validation_context(name: &str, trust_pem: &str) -> Arc<Zeroizing<Vec<u8>>> {
    let mut v = CertificateValidationContext::default();
    v.trusted_ca = inline(trust_pem.as_bytes());
    encode(name, Type::ValidationContext(v))
}

/// The SDS service of one volume.
pub struct Sds {
    resources: watch::Receiver<Resources>,
}

impl Sds {
    pub fn service(resources: watch::Receiver<Resources>) -> SecretDiscoveryServiceServer<Self> {
        SecretDiscoveryServiceServer::new(Self { resources })
    }
}

#[tonic::async_trait]
impl SecretDiscoveryService for Sds {
    type StreamSecretsStream = ReceiverStream<Result<DiscoveryResponse, Status>>;
    type DeltaSecretsStream = ReceiverStream<Result<DeltaDiscoveryResponse, Status>>;

    async fn stream_secrets(
        &self,
        req: Request<Streaming<DiscoveryRequest>>,
    ) -> Result<Response<Self::StreamSecretsStream>, Status> {
        let (tx, rx) = mpsc::channel(4);
        tokio::spawn(stream(req.into_inner(), self.resources.clone(), tx));
        Ok(Response::new(ReceiverStream::new(rx)))
    }

    async fn delta_secrets(
        &self,
        _: Request<Streaming<DeltaDiscoveryRequest>>,
    ) -> Result<Response<Self::DeltaSecretsStream>, Status> {
        Err(Status::unimplemented(
            "this server speaks state-of-the-world SDS",
        ))
    }

    async fn fetch_secrets(
        &self,
        _: Request<DiscoveryRequest>,
    ) -> Result<Response<DiscoveryResponse>, Status> {
        Err(Status::unimplemented("this server speaks streaming SDS"))
    }
}

async fn stream(
    mut requests: Streaming<DiscoveryRequest>,
    mut resources: watch::Receiver<Resources>,
    tx: mpsc::Sender<Result<DiscoveryResponse, Status>>,
) {
    let mut names: Vec<String> = Vec::new();
    let (mut nonce, mut last_nonce) = (0u64, String::new());
    let mut sent: Option<Vec<Arc<Zeroizing<Vec<u8>>>>> = None;
    loop {
        tokio::select! {
            r = requests.message() => match r {
                Ok(Some(r)) => {
                    if !r.type_url.is_empty() && r.type_url != SECRET_TYPE {
                        let _ = tx.send(Err(Status::invalid_argument(format!("type {} is not served", r.type_url)))).await;
                        return;
                    }
                    if r.resource_names.len() > MAX_NAMES || r.resource_names.iter().any(|n| n.len() > MAX_NAME_LEN) {
                        let _ = tx.send(Err(Status::invalid_argument("too many or too long resource names"))).await;
                        return;
                    }
                    if !r.response_nonce.is_empty() && r.response_nonce != last_nonce {
                        continue;
                    }
                    if let Some(e) = &r.error_detail {
                        tracing::warn!(names = ?r.resource_names, version = %r.version_info, error = %e.message, "Envoy rejected an SDS update");
                    }
                    names = r.resource_names;
                    names.sort();
                }
                Ok(None) => return,
                Err(e) => {
                    tracing::debug!(error = %e, "SDS stream closed");
                    return;
                }
            },
            changed = resources.changed() => if changed.is_err() {
                return;
            },
        }
        let current = resources.borrow_and_update().clone();
        let selected: Vec<_> = names
            .iter()
            .filter_map(|n| current.secrets.get(n).cloned())
            .collect();
        if selected.is_empty() || sent.as_ref() == Some(&selected) {
            continue;
        }
        nonce += 1;
        let mut resp = DiscoveryResponse::default();
        resp.version_info = current.version.to_string();
        resp.type_url = SECRET_TYPE.to_owned();
        resp.nonce = nonce.to_string();
        resp.resources = selected
            .iter()
            .map(|b| {
                let mut a = Any::default();
                a.type_url = SECRET_TYPE.to_owned();
                a.value = b.to_vec();
                a
            })
            .collect();
        if tx.send(Ok(resp)).await.is_err() {
            return;
        }
        last_nonce = nonce.to_string();
        sent = Some(selected);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use envoy_types::pb::envoy::service::secret::v3::secret_discovery_service_client::SecretDiscoveryServiceClient;
    use envoy_types::pb::google::rpc;

    fn req(names: &[&str], nonce: &str, nack: bool) -> DiscoveryRequest {
        let mut r = DiscoveryRequest::default();
        r.type_url = SECRET_TYPE.into();
        r.resource_names = names.iter().map(|n| n.to_string()).collect();
        r.response_nonce = nonce.into();
        if nack {
            let mut s = rpc::Status::default();
            s.message = "bad key".into();
            r.error_detail = Some(s);
        }
        r
    }

    fn names(resp: &DiscoveryResponse) -> Vec<String> {
        resp.resources
            .iter()
            .map(|a| Secret::decode(a.value.as_slice()).unwrap().name)
            .collect()
    }

    #[tokio::test]
    async fn sotw_versions_nonces_and_pushes() {
        let (res_tx, res_rx) = watch::channel(Resources::default());
        let (a, b) = ("valence/ns/p/baseline", "valence/ns/p/canary");
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("sds.sock");
        let listener = tokio::net::UnixListener::bind(&sock).unwrap();
        tokio::spawn(
            tonic::transport::Server::builder()
                .add_service(Sds::service(res_rx))
                .serve_with_incoming(tokio_stream::wrappers::UnixListenerStream::new(listener)),
        );
        let ch = tonic::transport::Endpoint::from_static("http://sds")
            .connect_with_connector(tower::service_fn(move |_| {
                let sock = sock.clone();
                async move {
                    Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(
                        tokio::net::UnixStream::connect(sock).await?,
                    ))
                }
            }))
            .await
            .unwrap();
        let mut client = SecretDiscoveryServiceClient::new(ch);
        let (req_tx, req_rx) = mpsc::channel(8);
        let mut resp = client
            .stream_secrets(ReceiverStream::new(req_rx))
            .await
            .unwrap()
            .into_inner();

        // No response before the resource exists, then the first push.
        req_tx
            .send(req(&[a, "valence/other/x/baseline"], "", false))
            .await
            .unwrap();
        publish(
            &res_tx,
            BTreeMap::from([(b.into(), tls_certificate(b, "chain", "key"))]),
        );
        publish(
            &res_tx,
            BTreeMap::from([
                (a.into(), tls_certificate(a, "chain-1", "key-1")),
                (b.into(), tls_certificate(b, "c", "k")),
            ]),
        );
        let r1 = resp.message().await.unwrap().unwrap();
        assert_eq!(
            (names(&r1), r1.nonce.as_str(), r1.type_url.as_str()),
            (vec![a.to_owned()], "1", SECRET_TYPE)
        );
        let Some(Type::TlsCertificate(c)) = Secret::decode(r1.resources[0].value.as_slice())
            .unwrap()
            .r#type
        else {
            panic!("not a certificate")
        };
        assert_eq!(
            c.private_key.unwrap().specifier,
            Some(Specifier::InlineBytes(b"key-1".to_vec()))
        );

        // ACK. A change of another resource sends nothing; a change of `a` pushes.
        req_tx.send(req(&[a], "1", false)).await.unwrap();
        publish(
            &res_tx,
            BTreeMap::from([
                (a.into(), tls_certificate(a, "chain-1", "key-1")),
                (b.into(), tls_certificate(b, "c2", "k2")),
            ]),
        );
        publish(
            &res_tx,
            BTreeMap::from([(a.into(), tls_certificate(a, "chain-2", "key-2"))]),
        );
        let r2 = resp.message().await.unwrap().unwrap();
        assert_eq!(r2.nonce, "2");
        assert!(r2.version_info.parse::<u64>().unwrap() > r1.version_info.parse().unwrap());

        // A NACK and a stale request do not trigger a resend of the same content.
        req_tx.send(req(&[a], "2", true)).await.unwrap();
        req_tx.send(req(&[a, b], "1", false)).await.unwrap();
        publish(
            &res_tx,
            BTreeMap::from([(a.into(), tls_certificate(a, "chain-3", "key-3"))]),
        );
        let r3 = resp.message().await.unwrap().unwrap();
        assert_eq!((names(&r3), r3.nonce.as_str()), (vec![a.to_owned()], "3"));

        // A request for another type ends the stream.
        let mut bad = req(&[a], "3", false);
        bad.type_url = "type.googleapis.com/envoy.config.cluster.v3.Cluster".into();
        req_tx.send(bad).await.unwrap();
        assert_eq!(
            resp.message().await.unwrap_err().code(),
            tonic::Code::InvalidArgument
        );
    }

    #[test]
    fn stek_and_trust_resources() {
        let s = Secret::decode(
            session_ticket_keys("valence/ns/p/stek", &[&[1; 80], &[2; 80]]).as_slice(),
        )
        .unwrap();
        let Some(Type::SessionTicketKeys(t)) = s.r#type else {
            panic!()
        };
        assert_eq!(t.keys.len(), 2);
        let s = Secret::decode(validation_context("valence/ns/p/trust", "ca").as_slice()).unwrap();
        assert!(matches!(s.r#type, Some(Type::ValidationContext(_))));
    }
}
