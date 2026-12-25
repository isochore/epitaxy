// SPDX-License-Identifier: Apache-2.0

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use cbom::engine::{Config, Engine, lock};
use cbom::grpc::{self, Feed, Ingest, Otlp};
use cbom::leader::Elector;
use cbom::metrics::{self, Metrics};
use cbom::model::{Limits, Model};
use cbom::{k8s, parse_duration};
use clap::Parser;
use proto::channel::{self, Authenticator, BoxError};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::transport::Server;

/// CycloneDX 1.7 live CBOM engine of Epitaxy: telemetry ingest, posture model, signed OCI
/// publication, WorkloadCryptoSummary status and the cohort feed.
#[derive(Parser)]
#[command(name = "epitaxy-cbom-engine", version)]
struct Args {
    /// Namespace of the engine, its Lease and its Secrets.
    #[arg(long, env = "POD_NAMESPACE", default_value = "epitaxy-system")]
    namespace: String,
    /// Holder identity in the Lease.
    #[arg(long, env = "POD_NAME")]
    pod_name: String,
    /// Name of the leader election Lease.
    #[arg(long, default_value = "epitaxy-cbom-engine")]
    lease_name: String,
    /// Path component of the OCI repositories: `<oci-repository>/<cluster>/<namespace>/<kind>-<name>`.
    #[arg(long, default_value = "default")]
    cluster_name: String,
    /// `host[:port]/path` of the CBOM repositories. Empty: the engine publishes no documents, and
    /// a new leader knows only the WorkloadCryptoSummary status.
    #[arg(long, default_value = "")]
    oci_repository: String,
    /// PEM CA certificates of the registry, in addition to the system roots.
    #[arg(long)]
    registry_ca_file: Option<PathBuf>,
    /// Secret with the CBOM signing key in `key.pem`: ECDSA P-256, or ML-DSA in PKCS#8. cosign
    /// 3.1.7 verifies only ECDSA; epitaxy-apiserver verifies both.
    #[arg(long, default_value = "epitaxy-cbom-signing")]
    signing_secret: String,
    /// Secret of type kubernetes.io/dockerconfigjson with the registry push credentials.
    #[arg(long, default_value = "epitaxy-cbom-registry")]
    registry_secret: String,
    /// Publish a changed posture after it is stable for this time.
    #[arg(long, default_value = "60s", value_parser = parse_duration)]
    cbom_debounce: Duration,
    /// Publish a changed posture at the latest this long after the first change.
    #[arg(long, default_value = "10m", value_parser = parse_duration)]
    cbom_max_delay: Duration,
    /// Drop a connection edge that had no traffic for this time.
    #[arg(long, default_value = "24h", value_parser = parse_duration)]
    edge_ttl: Duration,
    /// Time between status writes of one WorkloadCryptoSummary that did not change its CBOM.
    #[arg(long, default_value = "60s", value_parser = parse_duration)]
    summary_interval: Duration,
    /// Time span that the WorkloadCryptoSummary observations cover.
    #[arg(long, default_value = "10m", value_parser = parse_duration)]
    summary_window: Duration,
    /// How long a caller without a hybrid offer counts after its last connection. A policy with mode
    /// ProxyReject or SocketReset waits for this time without such a caller.
    #[arg(long, default_value = "24h", value_parser = parse_duration)]
    evidence_period: Duration,
    /// Maximum WorkloadCryptoSummary writes per second.
    #[arg(long, default_value_t = 10)]
    summary_qps: u32,
    /// How often the engine looks for optional APIs (policies, cert-manager, Cilium) that are not
    /// served yet.
    #[arg(long, default_value = "30s", value_parser = parse_duration)]
    api_discovery_interval: Duration,
    /// Maximum number of workloads in the model.
    #[arg(long, default_value_t = 10_000)]
    max_workloads: usize,
    /// Maximum number of connection edges in the model.
    #[arg(long, default_value_t = 200_000)]
    max_edges: usize,
    /// Further OIDC issuers whose JWKS algorithms the engine records.
    #[arg(long)]
    oidc_issuer: Vec<String>,
    /// SPIFFE trust domain of pod identities.
    #[arg(long, default_value = "cluster.local")]
    trust_domain: String,
    /// Namespace of the Envoy Gateway controller and its proxies.
    #[arg(long, default_value = "envoy-gateway-system")]
    envoy_gateway_namespace: String,
    /// The engine's own projected token, for its `alg` header.
    #[arg(
        long,
        default_value = "/var/run/secrets/kubernetes.io/serviceaccount/token"
    )]
    token_file: PathBuf,
    /// `<namespace>/<name>` of the ServiceAccount of epitaxy-probe, which may send telemetry.
    #[arg(long, default_value = "epitaxy-system/epitaxy-probe")]
    probe_service_account: String,
    /// `<namespace>/<name>` of the ServiceAccount of epitaxy-operator, which may read the cohort feed.
    #[arg(long, default_value = "epitaxy-system/epitaxy-operator")]
    operator_service_account: String,
    /// Address of the gRPC server for telemetry and the cohort feed.
    #[arg(long, default_value = "0.0.0.0:8443")]
    grpc_address: SocketAddr,
    /// Address of the OTLP receiver for Envoy access logs.
    #[arg(long, default_value = "0.0.0.0:4317")]
    otlp_address: SocketAddr,
    /// Address of `/metrics`, `/healthz` and `/readyz`.
    #[arg(long, default_value = "0.0.0.0:9090")]
    metrics_address: SocketAddr,
    /// Serving certificate of ports 8443 and 4317 from the Epitaxy internal CA.
    #[arg(long, default_value = "/etc/epitaxy/tls/tls.crt")]
    tls_cert_file: PathBuf,
    /// Key of the serving certificate.
    #[arg(long, default_value = "/etc/epitaxy/tls/tls.key")]
    tls_key_file: PathBuf,
    /// The internal CA, which issues the Envoy telemetry client certificates.
    #[arg(long, default_value = "/etc/epitaxy/ca/ca.crt")]
    ca_file: PathBuf,
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    match run(Args::parse()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!(error = %e, "epitaxy-cbom-engine failed");
            ExitCode::FAILURE
        }
    }
}

fn account(s: &str, flag: &str) -> Result<(String, String), BoxError> {
    let (ns, sa) = s
        .split_once('/')
        .ok_or_else(|| format!("{flag} is not <namespace>/<name>"))?;
    Ok((ns.to_owned(), sa.to_owned()))
}

/// Waits until a background task ends. None ends before the shutdown, so its end is a failure:
/// the process must stop, because the engine would keep the Lease without this function.
async fn ended(tasks: &mut JoinSet<()>) -> BoxError {
    format!("a background task stopped: {:?}", tasks.join_next().await).into()
}

/// Runs `work`, which can end early, as a task that ends only at the shutdown.
async fn until_shutdown(work: impl Future<Output = ()>, mut shutdown: watch::Receiver<bool>) {
    work.await;
    let _ = shutdown.wait_for(|s| *s).await;
}

async fn run(a: Args) -> Result<(), BoxError> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let metrics = Arc::new(Metrics::install());
    let kube = kube::Client::try_default().await?;
    let secs = |d: Duration| d.as_secs().max(1);
    let cfg = Config {
        namespace: a.namespace.clone(),
        probe_sa: account(&a.probe_service_account, "--probe-service-account")?,
        operator_sa: account(&a.operator_service_account, "--operator-service-account")?,
        cluster: a.cluster_name.clone(),
        oci_repository: a.oci_repository.clone(),
        registry_ca: a.registry_ca_file.as_ref().map(std::fs::read).transpose()?,
        signing_secret: a.signing_secret.clone(),
        registry_secret: a.registry_secret.clone(),
        debounce: secs(a.cbom_debounce),
        max_delay: secs(a.cbom_max_delay),
        summary_interval: secs(a.summary_interval),
        summary_qps: a.summary_qps,
    };
    let limits = Limits {
        max_workloads: a.max_workloads,
        max_edges: a.max_edges,
        edge_ttl: secs(a.edge_ttl),
        window: secs(a.summary_window),
        evidence_period: secs(a.evidence_period),
        ..Limits::default()
    };
    let mut model = Model::new(limits, &a.trust_domain);
    model.cluster.envoy_gateway_namespace = a.envoy_gateway_namespace.clone();
    let engine = Engine::new(cfg, model);
    let (shutdown_tx, shutdown) = watch::channel(false);
    let stopped = |mut rx: watch::Receiver<bool>| async move {
        let _ = rx.wait_for(|s| *s).await;
    };
    let (ready_tx, ready) = watch::channel(false);
    let mut tasks = JoinSet::new();
    tasks.spawn(metrics::serve(
        tokio::net::TcpListener::bind(a.metrics_address).await?,
        metrics.clone(),
        ready,
        shutdown.clone(),
    ));

    let elector = Elector::new(kube.clone(), &a.namespace, &a.lease_name, &a.pod_name);
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    // A follower is Ready, so rollouts and disruption budgets work, but it does not listen.
    // A client that reaches it gets a refused connection and tries again.
    ready_tx.send_replace(true);
    tracing::info!(identity = %a.pod_name, "epitaxy-cbom-engine waits for the Lease");
    let previous = tokio::select! {
        t = elector.acquire() => t,
        _ = term.recv() => return Ok(()),
        _ = tokio::signal::ctrl_c() => return Ok(()),
        e = ended(&mut tasks) => return Err(e),
    };
    tracing::info!(identity = %a.pod_name, "epitaxy-cbom-engine is the leader");

    let e = &engine;
    tasks.spawn(k8s::pods(e.clone(), kube.clone(), shutdown.clone()));
    tasks.spawn(k8s::namespaces(e.clone(), kube.clone(), shutdown.clone()));
    tasks.spawn(k8s::service_cidrs(
        e.clone(),
        kube.clone(),
        shutdown.clone(),
    ));
    tasks.spawn(k8s::webhooks(e.clone(), kube.clone(), shutdown.clone()));
    tasks.spawn(k8s::tokens(
        e.clone(),
        kube.clone(),
        a.token_file.clone(),
        a.oidc_issuer.clone(),
        shutdown.clone(),
    ));
    tasks.spawn(k8s::optional_watches(
        e.clone(),
        kube.clone(),
        a.api_discovery_interval,
        shutdown.clone(),
    ));
    let hydrated = async {
        // Flows are checked against the pods, so the leader serves after the first pod list.
        while !lock(&engine.model).cluster.synced {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        engine.hydrate(&kube, previous).await
    };
    // The restore of a large cluster takes longer than the lease duration.
    let mut held = std::pin::pin!(elector.hold());
    tokio::select! {
        r = hydrated => r?,
        _ = &mut held => return Err("lost the Lease".into()),
        e = ended(&mut tasks) => return Err(e),
        _ = term.recv() => {
            elector.release().await;
            return Ok(());
        }
    }
    engine.lead();
    let mut servers = JoinSet::new();
    let auth = Authenticator::new(kube.clone(), grpc::AUDIENCE);
    let tls = Arc::new(channel::server_config(&a.tls_cert_file, &a.tls_key_file)?);
    let incoming = channel::tls_incoming(
        TcpListenerStream::new(tokio::net::TcpListener::bind(a.grpc_address).await?),
        tls,
    );
    servers.spawn(
        Server::builder()
            .add_service(
                Ingest {
                    engine: engine.clone(),
                    auth: auth.clone(),
                }
                .service(),
            )
            .add_service(
                Feed {
                    engine: engine.clone(),
                    auth,
                }
                .service(),
            )
            .serve_with_incoming_shutdown(incoming, stopped(shutdown.clone())),
    );
    let mtls = Arc::new(channel::server_config_mtls(
        &a.tls_cert_file,
        &a.tls_key_file,
        &a.ca_file,
    )?);
    let incoming = channel::tls_incoming(
        TcpListenerStream::new(tokio::net::TcpListener::bind(a.otlp_address).await?),
        mtls,
    );
    servers.spawn(
        Server::builder()
            .add_service(
                Otlp {
                    engine: engine.clone(),
                }
                .service(),
            )
            .serve_with_incoming_shutdown(incoming, stopped(shutdown.clone())),
    );
    let restore = engine.clone().run_restore(kube.clone(), shutdown.clone());
    tasks.spawn(until_shutdown(restore, shutdown.clone()));
    tasks.spawn(engine.clone().run_slices(shutdown.clone()));
    let publisher = engine.clone().run_publisher(kube.clone(), shutdown.clone());
    tasks.spawn(until_shutdown(publisher, shutdown.clone()));
    let mut writer = tokio::spawn(engine.clone().run_writer(kube.clone(), shutdown.clone()));

    let lost = tokio::select! {
        _ = held => true,
        _ = term.recv() => false,
        _ = tokio::signal::ctrl_c() => false,
        r = servers.join_next() => return Err(format!("a server stopped: {r:?}").into()),
        e = ended(&mut tasks) => return Err(e),
        r = &mut writer => return Err(format!("the summary writer stopped: {r:?}").into()),
    };
    ready_tx.send_replace(false);
    engine.leading.store(false, Ordering::Release);
    if lost {
        // Another replica may lead already, so this one must not publish or write.
        return Err("lost the Lease".into());
    }
    // A graceful handover publishes what is pending, so the next leader restores every mark.
    let _ = tokio::time::timeout(Duration::from_secs(20), engine.publish_due(&kube, true)).await;
    shutdown_tx.send_replace(true);
    let _ = tokio::time::timeout(Duration::from_secs(5), writer).await;
    elector.release().await;
    let _ = tokio::time::timeout(Duration::from_secs(5), async {
        while tasks.join_next().await.is_some() {}
        while servers.join_next().await.is_some() {}
    })
    .await;
    metrics.shutdown();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn a_background_task_that_ends_or_panics_is_a_failure() {
        let (stop, shutdown) = watch::channel(false);
        let mut tasks = JoinSet::new();
        tasks.spawn(until_shutdown(async {}, shutdown.clone()));
        let hour = Duration::from_secs(3600);
        let early = tokio::time::timeout(hour, ended(&mut tasks)).await;
        assert!(early.is_err(), "finished work is not a failure");
        tasks.spawn(until_shutdown(async { panic!("dead") }, shutdown));
        let e = tokio::time::timeout(hour, ended(&mut tasks)).await.unwrap();
        assert!(e.to_string().contains("dead"), "{e}");
        tasks.spawn(async {});
        let e = tokio::time::timeout(hour, ended(&mut tasks)).await;
        assert!(e.is_ok());
        stop.send_replace(true);
        assert!(tasks.join_next().await.unwrap().is_ok());
    }
}
