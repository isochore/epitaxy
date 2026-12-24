// SPDX-License-Identifier: Apache-2.0

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use credential_agent::agent::{Agent, Config};
use credential_agent::csi::{self, pb};
use credential_agent::fence::write_atomic;
use credential_agent::metrics::{self, Metrics};
use credential_agent::sync::{self, SyncConfig, Uplink};
use credential_agent::{mount, nodelocal};
use proto::channel::{self, Authenticator, BoxError, TokenFile};
use tokio::sync::watch;
use tokio_stream::wrappers::UnixListenerStream;
use tonic::transport::Server;

/// Node agent of Valence: the csi.valence.isochore.github.io driver, per-pod Envoy SDS, the local fuse and the
/// generation fence.
#[derive(Parser)]
#[command(name = "valence-credential-agent", version)]
struct Args {
    /// Name of the node that the agent runs on.
    #[arg(long, env = "NODE_NAME")]
    node_name: String,
    /// Root directory of the kubelet.
    #[arg(long, default_value = "/var/lib/kubelet")]
    kubelet_dir: PathBuf,
    /// Directory for the state that the agent keeps across restarts.
    #[arg(long, default_value = "/var/lib/valence/agent")]
    state_dir: PathBuf,
    /// `host:port` or `unix:<path>` of the operator leader.
    #[arg(long, default_value = "valence-operator.valence-system.svc:8443")]
    operator_address: String,
    /// Name that the certificate of the operator must have.
    #[arg(long, default_value = "valence-operator.valence-system.svc")]
    operator_server_name: String,
    /// Projected ServiceAccount token with audience valence-operator.
    #[arg(long, default_value = "/var/run/secrets/valence/operator/token")]
    operator_token_file: PathBuf,
    /// Valence internal CA bundle.
    #[arg(long, default_value = "/etc/valence/ca/ca.crt")]
    ca_file: PathBuf,
    /// Serving certificate and key of the NodeLocal socket.
    #[arg(long, default_value = "/etc/valence/tls/tls.crt")]
    tls_cert_file: PathBuf,
    /// Key of the serving certificate of the NodeLocal socket.
    #[arg(long, default_value = "/etc/valence/tls/tls.key")]
    tls_key_file: PathBuf,
    /// Unix socket on which the probe reports handshake outcomes.
    #[arg(long, default_value = "/var/run/valence/agent.sock")]
    node_local_socket: PathBuf,
    /// `<namespace>/<name>` of the ServiceAccount of valence-probe.
    #[arg(long, default_value = "valence-system/valence-probe")]
    probe_service_account: String,
    /// Address of `/metrics` and `/healthz`.
    #[arg(long, default_value = "0.0.0.0:9090")]
    metrics_address: SocketAddr,
    /// Upper bound in seconds for one issuance and for the preparation of a directive.
    #[arg(long, default_value_t = 60)]
    issue_timeout_seconds: u64,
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
            tracing::error!(error = %e, "valence-credential-agent failed");
            ExitCode::FAILURE
        }
    }
}

async fn run(a: Args) -> Result<(), BoxError> {
    // kube-rs uses the process provider for the API server; Valence channels set their own.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let (ns, sa) = a
        .probe_service_account
        .split_once('/')
        .ok_or("--probe-service-account is not <namespace>/<name>")?;
    let probe = (ns.to_owned(), sa.to_owned());
    let metrics = Arc::new(Metrics::install());
    let kube = kube::Client::try_default().await?;
    let uplink = Arc::new(Uplink::default());
    let agent = Agent::start(
        Config {
            node_name: a.node_name.clone(),
            kubelet_dir: a.kubelet_dir.clone(),
            state_dir: a.state_dir.clone(),
            issue_timeout: Duration::from_secs(a.issue_timeout_seconds),
        },
        uplink,
    )?;
    install_seccomp_profiles(&a.kubelet_dir)?;
    let (shutdown_tx, shutdown) = watch::channel(false);
    let stopped = |mut rx: watch::Receiver<bool>| async move {
        let _ = rx.wait_for(|s| *s).await;
    };
    let mut servers = tokio::task::JoinSet::new();

    let plugin_dir = a.kubelet_dir.join("plugins").join(csi::DRIVER);
    std::fs::create_dir_all(&plugin_dir)?;
    let csi_sock = plugin_dir.join("csi.sock");
    let driver = csi::Driver::new(agent.clone(), kube.clone());
    let incoming = UnixListenerStream::new(mount::bind_unix(&csi_sock).await?);
    servers.spawn(
        Server::builder()
            .add_service(pb::csi::v1::identity_server::IdentityServer::new(
                driver.clone(),
            ))
            .add_service(pb::csi::v1::node_server::NodeServer::new(driver))
            .serve_with_incoming_shutdown(incoming, stopped(shutdown.clone())),
    );

    if let Some(dir) = a.node_local_socket.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tls = Arc::new(channel::server_config(&a.tls_cert_file, &a.tls_key_file)?);
    let incoming = channel::tls_incoming(
        UnixListenerStream::new(mount::bind_unix(&a.node_local_socket).await?),
        tls,
    );
    let outcomes = nodelocal::Outcomes::service(
        agent.clone(),
        Authenticator::new(kube.clone(), nodelocal::AUDIENCE),
        probe,
    );
    servers.spawn(
        Server::builder()
            .add_service(outcomes)
            .serve_with_incoming_shutdown(incoming, stopped(shutdown.clone())),
    );

    let sync_cfg = SyncConfig {
        address: a.operator_address,
        server_name: a.operator_server_name,
        tls: Arc::new(channel::client_config(&a.ca_file)?),
        token: TokenFile(a.operator_token_file),
        version: env!("CARGO_PKG_VERSION").into(),
    };
    tokio::spawn(sync::run(agent.clone(), sync_cfg, shutdown.clone()));

    tokio::spawn(agent.clone().run_ticks());

    let (ready_tx, ready) = watch::channel(false);
    let listener = tokio::net::TcpListener::bind(a.metrics_address).await?;
    tokio::spawn(metrics::serve(
        listener,
        metrics.clone(),
        ready,
        shutdown.clone(),
    ));
    ready_tx.send_replace(true);
    tracing::info!(node = %a.node_name, "valence-credential-agent ready");

    let mut fatal = agent.fatal();
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let reason = tokio::select! {
        _ = term.recv() => None,
        _ = tokio::signal::ctrl_c() => None,
        r = fatal.wait_for(Option::is_some) => r.ok().and_then(|r| r.clone()),
        Some(r) = servers.join_next() => Some(format!("a server stopped: {r:?}")),
    };
    // Volumes stay mounted: running pods keep their files, and Envoy keeps its secrets until the
    // next agent serves the sockets again.
    ready_tx.send_replace(false);
    shutdown_tx.send_replace(true);
    let _ = tokio::time::timeout(Duration::from_secs(10), async {
        while servers.join_next().await.is_some() {}
    })
    .await;
    agent.close().await;
    metrics.shutdown();
    match reason {
        None => Ok(()),
        Some(r) => Err(r.into()),
    }
}

/// Writes the seccomp profiles of valence-probe into the kubelet seccomp directory. The agent does
/// it, because it already has the kubelet directory: no other pod needs a writable host path for it.
fn install_seccomp_profiles(kubelet_dir: &Path) -> std::io::Result<()> {
    const PROFILES: [(&str, &[u8]); 2] = [
        (
            "valence-probe.json",
            include_bytes!("../../probe/seccomp/valence-probe.json"),
        ),
        (
            "valence-probe-deep.json",
            include_bytes!("../../probe/seccomp/valence-probe-deep.json"),
        ),
    ];
    let dir = kubelet_dir.join("seccomp");
    std::fs::create_dir_all(&dir)?;
    for (name, profile) in PROFILES {
        let path = dir.join(name);
        if !std::fs::read(&path).is_ok_and(|cur| cur == profile) {
            write_atomic(&path, profile)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::install_seccomp_profiles;

    #[test]
    fn the_probe_profiles_replace_older_ones() {
        let dir = tempfile::tempdir().unwrap();
        for name in ["valence-probe.json", "valence-probe-deep.json"] {
            let path = dir.path().join("seccomp").join(name);
            install_seccomp_profiles(dir.path()).unwrap();
            let installed = std::fs::read(&path).unwrap();
            assert!(installed.windows(5).any(|w| w == b"\"bpf\""), "{name}");
            std::fs::write(&path, b"old").unwrap();
            install_seccomp_profiles(dir.path()).unwrap();
            assert_eq!(std::fs::read(&path).unwrap(), installed, "{name}");
        }
    }
}
