// SPDX-License-Identifier: Apache-2.0

//! epitaxy-probe: the node sensor DaemonSet.

use std::net::SocketAddr;
use std::path::PathBuf;

use clap::Parser;

/// Node sensor of Epitaxy: TLS, QUIC and SSH handshakes of every socket on the node.
#[derive(Parser)]
#[command(name = "epitaxy-probe", version)]
struct Args {
    /// Name of the node that the probe runs on.
    #[arg(long, env = "NODE_NAME")]
    node_name: String,
    /// The host cgroup v2 root: the attach point and the tree that attribution walks.
    #[arg(long, default_value = "/host/sys/fs/cgroup")]
    cgroup_root: PathBuf,
    /// Find certificates in the volumes and the TLS libraries of pods, in place of the
    /// connection sensor. It runs in a second DaemonSet with hostPID, CAP_SYS_PTRACE and
    /// CAP_PERFMON.
    #[arg(long)]
    deep_discovery: bool,
    /// Detach the programs that an earlier probe left on the node, in place of the connection
    /// sensor. The metrics port opens when this is done. The chart runs it after an uninstall.
    #[arg(long, conflicts_with = "deep_discovery")]
    detach: bool,
    /// bpffs directory for the pinned links and maps.
    #[arg(long, default_value = "/sys/fs/bpf/epitaxy")]
    bpffs: PathBuf,
    /// `host:port` of the engine leader Service.
    #[arg(long, default_value = "epitaxy-cbom-engine.epitaxy-system.svc:8443")]
    engine_address: String,
    /// Name that the certificate of the engine must have.
    #[arg(long, default_value = "epitaxy-cbom-engine.epitaxy-system.svc")]
    engine_server_name: String,
    /// Projected ServiceAccount token with audience epitaxy-cbom-engine.
    #[arg(long, default_value = "/var/run/secrets/epitaxy/engine/token")]
    engine_token_file: PathBuf,
    /// The NodeLocal socket of the credential agent. Empty for a node without an agent.
    #[arg(long, default_value = "/var/run/epitaxy/agent.sock")]
    agent_socket: String,
    /// Name that the certificate of the credential agent must have.
    #[arg(long, default_value = "epitaxy-credential-agent.epitaxy-system.svc")]
    agent_server_name: String,
    /// Projected ServiceAccount token with audience epitaxy-credential-agent.
    #[arg(long, default_value = "/var/run/secrets/epitaxy/agent/token")]
    agent_token_file: PathBuf,
    /// The Epitaxy internal CA bundle.
    #[arg(long, default_value = "/etc/epitaxy/ca/ca.crt")]
    ca_file: PathBuf,
    /// Address of `/metrics`, `/healthz` and `/readyz`.
    #[arg(long, default_value = "0.0.0.0:9090")]
    metrics_address: SocketAddr,
    /// Prefixes per policy and cohort in the quota table. Further prefixes share one bucket.
    #[arg(long, default_value_t = probe::quota::DEFAULT_MAX_TRACKED_PREFIXES as u32, value_parser = clap::value_parser!(u32).range(1..=1_000_000))]
    max_tracked_prefixes: u32,
    /// Namespaces in addition to the built-in list whose pods never get a guard floor.
    #[arg(long, value_delimiter = ',')]
    protected_namespaces: Vec<String>,
    /// Namespace of the Envoy Gateway controller and its proxies. It is protected too.
    #[arg(long, default_value = "envoy-gateway-system")]
    envoy_gateway_namespace: String,
}

#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    // Parsed here too, so that `--help` works on every host.
    let _ = Args::parse();
    eprintln!("epitaxy-probe runs only on Linux");
    std::process::ExitCode::FAILURE
}

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    linux::main()
}

#[cfg(target_os = "linux")]
mod linux {
    use super::Args;
    use std::process::ExitCode;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, RwLock};
    use std::time::Duration;

    use clap::Parser;
    use probe::cluster::Cluster;
    use probe::discovery;
    use probe::metrics::{self, Metrics};
    use probe::sensor::{self, Config, Outputs};
    use probe::uplink::{self, Endpoint, LinkStats};
    use probe::{Options, kube as watches};
    use proto::agility::v1::CryptoTelemetryBatch;
    use proto::channel::{self, BoxError, TokenFile};
    use tokio::sync::{mpsc, watch};

    pub fn main() -> ExitCode {
        tracing_subscriber::fmt()
            .json()
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
            )
            .init();
        let args = Args::parse();
        let rt = match tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(e) => {
                tracing::error!(error = %e, "tokio runtime");
                return ExitCode::FAILURE;
            }
        };
        match rt.block_on(run(args)) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                tracing::error!(error = %e, "epitaxy-probe failed");
                ExitCode::FAILURE
            }
        }
    }

    async fn run(a: Args) -> Result<(), BoxError> {
        if a.detach {
            return detach(a).await;
        }
        // kube-rs uses the process provider; Epitaxy channels set their own.
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let metrics = Arc::new(Metrics::new(a.node_name.clone()));
        let cluster = Arc::new(RwLock::new(Cluster::new(
            a.node_name.clone(),
            &a.protected_namespaces,
            &a.envoy_gateway_namespace,
        )));
        let tls = Arc::new(channel::client_config(&a.ca_file)?);
        let (batch_tx, batch_rx) = mpsc::channel(4);
        if a.deep_discovery {
            return discover(a, cluster, metrics, tls, batch_tx, batch_rx).await;
        }
        let (outcome_tx, outcome_rx) = mpsc::channel(1024);
        let (engine, agent) = (
            Arc::new(LinkStats::default()),
            Arc::new(LinkStats::default()),
        );

        // The sensor loads first and writes its cgroup into cgroup_skip. Pinned programs of an
        // earlier probe pod may already run, so the connections of this pod start after that.
        let stop = Arc::new(AtomicBool::new(false));
        let (sensor_ready_tx, mut sensor_ready) = watch::channel(false);
        let cfg = Config {
            node: a.node_name.clone(),
            probe: Options {
                cgroup: a.cgroup_root.clone(),
                pin_root: a.bpffs,
                skip_own_cgroup: true,
            },
            cgroup_root: a.cgroup_root,
            max_prefixes: a.max_tracked_prefixes as usize,
        };
        let out = Outputs {
            batches: batch_tx,
            outcomes: outcome_tx,
            engine: engine.clone(),
            agent: agent.clone(),
        };
        let (s, m, c) = (stop.clone(), metrics.clone(), cluster.clone());
        let mut sensor = tokio::task::spawn_blocking(move || {
            sensor::run(cfg, c, m, out, s, sensor_ready_tx).map_err(|e| e.to_string())
        });
        tokio::select! {
            r = sensor_ready.wait_for(|r| *r) => { r?; }
            r = &mut sensor => return finish(r),
        }

        let kube = kube::Client::try_default().await?;
        let (pods_tx, mut pods_synced) = watch::channel(false);
        let (pols_tx, mut pols_synced) = watch::channel(false);
        tokio::spawn(watches::watch_pods(
            kube.clone(),
            a.node_name.clone(),
            cluster.clone(),
            pods_tx,
        ));
        tokio::spawn(watches::watch_policies(kube, cluster, pols_tx));
        let mut links = tokio::task::JoinSet::new();
        links.spawn(uplink::telemetry(
            Endpoint {
                address: a.engine_address,
                server_name: a.engine_server_name,
                tls: tls.clone(),
                token: TokenFile(a.engine_token_file),
            },
            batch_rx,
            engine,
        ));
        if !a.agent_socket.is_empty() {
            links.spawn(uplink::outcomes(
                Endpoint {
                    address: format!("unix:{}", a.agent_socket),
                    server_name: a.agent_server_name,
                    tls,
                    token: TokenFile(a.agent_token_file),
                },
                outcome_rx,
                agent,
            ));
        }

        let (shutdown_tx, shutdown) = watch::channel(false);
        let (ready_tx, ready) = watch::channel(false);
        let listener = tokio::net::TcpListener::bind(a.metrics_address).await?;
        tokio::spawn(metrics::serve(listener, metrics.clone(), ready, shutdown));
        tokio::spawn(async move {
            let _ = pods_synced.wait_for(|r| *r).await;
            let _ = pols_synced.wait_for(|r| *r).await;
            ready_tx.send_replace(true);
            tracing::info!("epitaxy-probe ready");
        });

        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        let early = tokio::select! {
            _ = term.recv() => None,
            _ = tokio::signal::ctrl_c() => None,
            r = &mut sensor => Some(r),
        };
        shutdown_tx.send_replace(true);
        stop.store(true, Ordering::Relaxed);
        let result = match early {
            Some(r) => r,
            None => sensor.await,
        };
        // The sensor closed its last window and dropped the senders; the uplinks flush.
        let _ = tokio::time::timeout(Duration::from_secs(5), async {
            while links.join_next().await.is_some() {}
        })
        .await;
        metrics.shutdown();
        finish(result)
    }

    async fn detach(a: Args) -> Result<(), BoxError> {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        probe::detach(&a.bpffs)?;
        tracing::info!(bpffs = %a.bpffs.display(), "the programs are detached");
        let listener = tokio::net::TcpListener::bind(a.metrics_address).await?;
        loop {
            tokio::select! {
                _ = listener.accept() => {}
                _ = term.recv() => break,
            }
        }
        // A probe that was in its start during the first call can have pinned its links again.
        Ok(probe::detach(&a.bpffs)?)
    }

    /// The deep discovery process. The default probe of the node keeps the connections, the
    /// policies and the agent.
    async fn discover(
        a: Args,
        cluster: Arc<RwLock<Cluster>>,
        metrics: Arc<Metrics>,
        tls: Arc<rustls::ClientConfig>,
        batch_tx: mpsc::Sender<CryptoTelemetryBatch>,
        batch_rx: mpsc::Receiver<CryptoTelemetryBatch>,
    ) -> Result<(), BoxError> {
        let kube = kube::Client::try_default().await?;
        let (pods_tx, pods_synced) = watch::channel(false);
        tokio::spawn(watches::watch_pods(
            kube,
            a.node_name,
            cluster.clone(),
            pods_tx,
        ));
        let engine = Arc::new(LinkStats::default());
        let link = tokio::spawn(uplink::telemetry(
            Endpoint {
                address: a.engine_address,
                server_name: a.engine_server_name,
                tls,
                token: TokenFile(a.engine_token_file),
            },
            batch_rx,
            engine.clone(),
        ));
        let (shutdown_tx, shutdown) = watch::channel(false);
        let listener = tokio::net::TcpListener::bind(a.metrics_address).await?;
        tokio::spawn(metrics::serve(
            listener,
            metrics.clone(),
            pods_synced.clone(),
            shutdown,
        ));
        let stop = Arc::new(AtomicBool::new(false));
        let cfg = discovery::Config {
            cgroup_root: a.cgroup_root,
        };
        let (m, s) = (metrics.clone(), stop.clone());
        let mut worker = tokio::task::spawn_blocking(move || {
            discovery::run(cfg, cluster, m, batch_tx, engine, pods_synced, s)
                .map_err(|e| e.to_string())
        });
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        let early = tokio::select! {
            _ = term.recv() => None,
            _ = tokio::signal::ctrl_c() => None,
            r = &mut worker => Some(r),
        };
        shutdown_tx.send_replace(true);
        stop.store(true, Ordering::Relaxed);
        let result = match early {
            Some(r) => r,
            None => worker.await,
        };
        let _ = tokio::time::timeout(Duration::from_secs(5), link).await;
        metrics.shutdown();
        finish(result)
    }

    fn finish(r: Result<Result<(), String>, tokio::task::JoinError>) -> Result<(), BoxError> {
        match r {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(e.into()),
            Err(e) => Err(format!("sensor thread: {e}").into()),
        }
    }
}
