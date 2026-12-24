// SPDX-License-Identifier: Apache-2.0

use std::path::Path;
use std::sync::{Arc, Mutex};

use proto::agility::v1::CanaryOutcome;
use proto::agility::v1::node_local_client::NodeLocalClient;
use proto::agility::v1::node_local_server::{NodeLocal, NodeLocalServer};
use proto::channel::{self, TokenFile};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use rustls::pki_types::ServerName;
use tokio::net::{TcpListener, TcpStream};
use tokio_stream::wrappers::TcpListenerStream;
use tonic::{Request, Response, Status, Streaming};

struct Ca(Issuer<'static, KeyPair>);

impl Ca {
    fn new() -> (Self, String) {
        let mut params = CertificateParams::new(Vec::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let pem = params.self_signed(&key).unwrap().pem();
        (Ca(Issuer::new(params, key)), pem)
    }

    fn leaf(&self, name: &str) -> (String, String) {
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = CertificateParams::new(vec![name.to_owned()])
            .unwrap()
            .signed_by(&key, &self.0)
            .unwrap();
        (cert.pem(), key.serialize_pem())
    }
}

#[derive(Default, Clone)]
struct Recorder(Arc<Mutex<Vec<String>>>);

#[tonic::async_trait]
impl NodeLocal for Recorder {
    async fn outcomes(
        &self,
        req: Request<Streaming<CanaryOutcome>>,
    ) -> Result<Response<()>, Status> {
        let auth = req
            .metadata()
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        self.0.lock().unwrap().push(auth.to_owned());
        Ok(Response::new(()))
    }
}

fn write(dir: &Path, name: &str, content: &str) {
    let tmp = dir.join(format!(".{name}.tmp"));
    std::fs::write(&tmp, content).unwrap();
    std::fs::rename(tmp, dir.join(name)).unwrap();
}

async fn serve(dir: &Path) -> (String, Recorder) {
    let tls = Arc::new(channel::server_config(dir.join("tls.crt"), dir.join("tls.key")).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let rec = Recorder::default();
    let svc = NodeLocalServer::new(rec.clone());
    tokio::spawn(
        tonic::transport::Server::builder()
            .add_service(svc)
            .serve_with_incoming(channel::tls_incoming(TcpListenerStream::new(listener), tls)),
    );
    (addr, rec)
}

async fn call(
    addr: &str,
    ca: &Path,
    token: &Path,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let tls = Arc::new(channel::client_config(ca)?);
    let ch = channel::connect(addr, "agent.epitaxy-system.svc", tls).await?;
    let mut client = NodeLocalClient::with_interceptor(ch, TokenFile(token.to_owned()));
    client
        .outcomes(tokio_stream::iter(Vec::<CanaryOutcome>::new()))
        .await?;
    Ok(())
}

async fn raw_handshake(addr: &str, config: rustls::ClientConfig) -> Result<(), std::io::Error> {
    let tcp = TcpStream::connect(addr).await?;
    let name = ServerName::try_from("agent.epitaxy-system.svc").unwrap();
    tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(name, tcp)
        .await
        .map(|_| ())
}

fn roots(ca_pem: &str) -> rustls::RootCertStore {
    use rustls::pki_types::{CertificateDer, pem::PemObject};
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(ca_pem.as_bytes()).unwrap())
        .unwrap();
    roots
}

#[tokio::test]
async fn handshake_is_tls13_with_x25519mlkem768_only() {
    let dir = tempfile::tempdir().unwrap();
    let (ca, ca_pem) = Ca::new();
    let (crt, key) = ca.leaf("agent.epitaxy-system.svc");
    write(dir.path(), "ca.crt", &ca_pem);
    write(dir.path(), "tls.crt", &crt);
    write(dir.path(), "tls.key", &key);
    write(dir.path(), "token", "token-1\n");
    let (addr, rec) = serve(dir.path()).await;

    call(&addr, &dir.path().join("ca.crt"), &dir.path().join("token"))
        .await
        .unwrap();
    assert_eq!(*rec.0.lock().unwrap(), ["Bearer token-1"]);

    // The client side of the shared configuration negotiates the hybrid group.
    let tls = channel::client_config(dir.path().join("ca.crt")).unwrap();
    let tcp = TcpStream::connect(&addr).await.unwrap();
    let name = ServerName::try_from("agent.epitaxy-system.svc").unwrap();
    let stream = tokio_rustls::TlsConnector::from(Arc::new(tls))
        .connect(name, tcp)
        .await
        .unwrap();
    let conn = stream.get_ref().1;
    assert_eq!(
        conn.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );
    assert_eq!(
        conn.negotiated_key_exchange_group().unwrap().name(),
        rustls::NamedGroup::X25519MLKEM768
    );

    // A client without X25519MLKEM768 fails, and so does a TLS 1.2 client.
    let classical = rustls::crypto::CryptoProvider {
        kx_groups: vec![
            rustls::crypto::aws_lc_rs::kx_group::X25519,
            rustls::crypto::aws_lc_rs::kx_group::SECP256R1,
        ],
        ..rustls::crypto::aws_lc_rs::default_provider()
    };
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(classical))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots(&ca_pem))
        .with_no_client_auth();
    assert!(raw_handshake(&addr, config).await.is_err());
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS12])
    .unwrap()
    .with_root_certificates(roots(&ca_pem))
    .with_no_client_auth();
    assert!(raw_handshake(&addr, config).await.is_err());
}

#[tokio::test]
async fn files_reload_without_restart() {
    let dir = tempfile::tempdir().unwrap();
    let (ca1, ca1_pem) = Ca::new();
    let (crt, key) = ca1.leaf("agent.epitaxy-system.svc");
    write(dir.path(), "ca.crt", &ca1_pem);
    write(dir.path(), "tls.crt", &crt);
    write(dir.path(), "tls.key", &key);
    write(dir.path(), "token", "token-1");
    let (addr, rec) = serve(dir.path()).await;
    let (ca, token) = (dir.path().join("ca.crt"), dir.path().join("token"));
    call(&addr, &ca, &token).await.unwrap();

    // A second server keeps a certificate of the old CA.
    let old = tempfile::tempdir().unwrap();
    write(old.path(), "tls.crt", &crt);
    write(old.path(), "tls.key", &key);
    let (old_addr, _) = serve(old.path()).await;

    // Rotate the CA, the server certificate and the token in place.
    let (ca2, ca2_pem) = Ca::new();
    let (crt2, key2) = ca2.leaf("agent.epitaxy-system.svc");
    write(dir.path(), "ca.crt", &ca2_pem);
    write(dir.path(), "tls.crt", &crt2);
    write(dir.path(), "tls.key", &key2);
    write(dir.path(), "token", "token-2");
    call(&addr, &ca, &token).await.unwrap();
    assert_eq!(*rec.0.lock().unwrap(), ["Bearer token-1", "Bearer token-2"]);
    assert!(call(&old_addr, &ca, &token).await.is_err());

    // An unreadable token fails the call on the client side.
    std::fs::remove_file(&token).unwrap();
    assert!(call(&addr, &ca, &token).await.is_err());
}

/// A peer that does not answer, as the address of a deleted pod.
#[tokio::test]
async fn silent_peer_fails_the_dial_and_ends_open_calls() {
    let dir = tempfile::tempdir().unwrap();
    let (ca, ca_pem) = Ca::new();
    let (crt, key) = ca.leaf("agent.epitaxy-system.svc");
    write(dir.path(), "ca.crt", &ca_pem);
    write(dir.path(), "tls.crt", &crt);
    write(dir.path(), "tls.key", &key);
    write(dir.path(), "token", "token-1");
    let tls = Arc::new(channel::client_config(dir.path().join("ca.crt")).unwrap());

    // The proxy forwards one connection until `silent` turns true, and accepts no other one.
    let (server, _) = serve(dir.path()).await;
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = proxy.local_addr().unwrap().to_string();
    let (silent, mut stop) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        let (mut a, _) = proxy.accept().await.unwrap();
        let mut b = TcpStream::connect(server).await.unwrap();
        tokio::select! {
            _ = tokio::io::copy_bidirectional(&mut a, &mut b) => {}
            _ = stop.wait_for(|s| *s) => {}
        }
        std::future::pending::<()>().await;
        drop((proxy, a, b));
    });
    let ch = channel::connect(&addr, "agent.epitaxy-system.svc", tls.clone())
        .await
        .unwrap();
    let mut client = NodeLocalClient::new(ch);
    let empty = || tokio_stream::iter(Vec::<CanaryOutcome>::new());
    client.outcomes(empty()).await.unwrap();

    silent.send(true).unwrap();
    // The paused clock advances to the next timer when no task can run.
    tokio::time::pause();
    let limit = std::time::Duration::from_secs(60);
    let call = tokio::time::timeout(limit, client.outcomes(empty())).await;
    call.expect("the open call did not end").unwrap_err();
    let dial = channel::connect(&addr, "agent.epitaxy-system.svc", tls);
    let dial = tokio::time::timeout(limit, dial).await;
    dial.expect("the dial did not end").unwrap_err();
}

/// TokenReview against a real API server. `make test-agent-e2e` creates the kind cluster and sets
/// KUBECONFIG.
#[tokio::test]
#[ignore = "needs a Kubernetes API server in KUBECONFIG"]
async fn token_review_returns_bound_pod_and_node() {
    use k8s_openapi::api::authentication::v1::TokenRequest;
    use k8s_openapi::api::core::v1::{Namespace, Pod, ServiceAccount};
    use kube::api::{Api, DeleteParams, PostParams};
    use serde_json::json;

    fn obj<T: serde::de::DeserializeOwned>(v: serde_json::Value) -> T {
        serde_json::from_value(v).unwrap()
    }
    let client = kube::Client::try_default().await.unwrap();
    let ns = format!("channel-test-{}", std::process::id());
    let pp = PostParams::default();
    let namespaces: Api<Namespace> = Api::all(client.clone());
    namespaces
        .create(&pp, &obj(json!({"metadata": {"name": ns}})))
        .await
        .unwrap();
    let sas: Api<ServiceAccount> = Api::namespaced(client.clone(), &ns);
    sas.create(&pp, &obj(json!({"metadata": {"name": "probe"}})))
        .await
        .unwrap();
    let pods: Api<Pod> = Api::namespaced(client.clone(), &ns);
    let spec = json!({"serviceAccountName": "probe", "nodeName": "node-x",
                      "containers": [{"name": "c", "image": "registry.k8s.io/pause:3.10"}]});
    let pod = pods
        .create(&pp, &obj(json!({"metadata": {"name": "p"}, "spec": spec})))
        .await
        .unwrap();
    let uid = pod.metadata.uid.clone().unwrap();
    let token = async |aud: &str, bound: bool| -> String {
        let mut spec = json!({"audiences": [aud], "expirationSeconds": 600});
        if bound {
            spec["boundObjectRef"] =
                json!({"kind": "Pod", "apiVersion": "v1", "name": "p", "uid": uid});
        }
        let req: TokenRequest = obj(json!({"spec": spec}));
        let resp: TokenRequest = sas
            .create_subresource("token", "probe", &pp, &req)
            .await
            .unwrap();
        resp.status.unwrap().token.unwrap()
    };

    let auth = channel::Authenticator::new(client.clone(), "epitaxy-credential-agent");
    let bound = auth
        .review(&token("epitaxy-credential-agent", true).await)
        .await
        .unwrap();
    assert_eq!(
        bound,
        channel::BoundPod {
            namespace: ns.clone(),
            name: "p".into(),
            uid: uid.clone(),
            service_account: "probe".into(),
            node_name: "node-x".into(),
        }
    );
    let mut md = tonic::metadata::MetadataMap::new();
    md.insert(
        "authorization",
        format!("Bearer {}", token("epitaxy-credential-agent", true).await)
            .parse()
            .unwrap(),
    );
    assert_eq!(auth.authenticate(&md).await.unwrap().uid, uid);

    let err = auth
        .review(&token("epitaxy-operator", true).await)
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::Unauthenticated, "{err}");
    let err = auth
        .review(&token("epitaxy-credential-agent", false).await)
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::PermissionDenied, "{err}");
    let err = auth
        .authenticate(&tonic::metadata::MetadataMap::new())
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::Unauthenticated);

    // A bound token is invalid once its pod is gone.
    let stale = token("epitaxy-credential-agent", true).await;
    pods.delete(
        "p",
        &DeleteParams {
            grace_period_seconds: Some(0),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    kube::runtime::wait::await_condition(
        pods.clone(),
        "p",
        kube::runtime::wait::conditions::is_deleted(&uid),
    )
    .await
    .unwrap();
    assert_eq!(
        auth.review(&stale).await.unwrap_err().code(),
        tonic::Code::Unauthenticated
    );
    namespaces
        .delete(&ns, &DeleteParams::default())
        .await
        .unwrap();
}
