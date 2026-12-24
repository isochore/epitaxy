// SPDX-License-Identifier: Apache-2.0

//! The `AgentSync.Sync` client: one stream to the operator
//! leader, a hello with the node, the token and the persisted fences, and a reconnect with
//! backoff.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use proto::agility::v1::agent_sync_client::AgentSyncClient;
use proto::agility::v1::{
    AgentHello, AgentMessage, IssueRequest, IssueResponse, agent_message::Msg, operator_message,
};
use proto::channel::{self, TokenFile};
use tokio::sync::{mpsc, oneshot, watch};
use tokio_stream::wrappers::ReceiverStream;

use crate::agent::{Agent, lock};

/// The sending side of the current stream.
#[derive(Default)]
pub struct Uplink {
    tx: Mutex<Option<mpsc::Sender<AgentMessage>>>,
    pending: Mutex<HashMap<String, oneshot::Sender<IssueResponse>>>,
    connected: watch::Sender<bool>,
}

impl Uplink {
    /// Queues a message on the current stream. Returns false without a stream.
    pub fn send(&self, msg: Msg) -> bool {
        let sent = lock(&self.tx)
            .as_ref()
            .is_some_and(|tx| tx.try_send(AgentMessage { msg: Some(msg) }).is_ok());
        if !sent {
            tracing::debug!("no operator stream; message dropped");
        }
        sent
    }

    /// Sends an `IssueRequest` and waits for its response, at most `timeout` in total.
    pub async fn issue(
        &self,
        req: IssueRequest,
        timeout: Duration,
    ) -> Result<IssueResponse, String> {
        let id = req.request_id.clone();
        let deadline = Instant::now() + timeout;
        let mut connected = self.connected.subscribe();
        let wait = connected.wait_for(|c| *c);
        tokio::time::timeout_at(deadline.into(), wait)
            .await
            .map_err(|_| "operator unreachable".to_owned())?
            .map_err(|_| "agent stops".to_owned())?;
        let (tx, rx) = oneshot::channel();
        lock(&self.pending).insert(id.clone(), tx);
        if !self.send(Msg::IssueRequest(req)) {
            lock(&self.pending).remove(&id);
            return Err("operator stream closed".into());
        }
        let r = tokio::time::timeout_at(deadline.into(), rx).await;
        lock(&self.pending).remove(&id);
        match r {
            Ok(Ok(r)) => Ok(r),
            Ok(Err(_)) => Err("operator stream closed before the response".into()),
            Err(_) => Err("no IssueResponse in time".into()),
        }
    }

    fn attach(&self, tx: mpsc::Sender<AgentMessage>) {
        *lock(&self.tx) = Some(tx);
        self.connected.send_replace(true);
    }

    fn detach(&self) {
        lock(&self.tx).take();
        self.connected.send_replace(false);
        lock(&self.pending).clear();
    }

    fn deliver(&self, r: IssueResponse) {
        match lock(&self.pending).remove(&r.request_id) {
            Some(tx) => _ = tx.send(r),
            None => tracing::debug!(request_id = %r.request_id, "IssueResponse without a request"),
        }
    }
}

pub fn request_id() -> String {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let t = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    format!(
        "{t:x}-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    )
}

pub struct SyncConfig {
    /// `host:port` or `unix:<path>`.
    pub address: String,
    pub server_name: String,
    pub tls: Arc<rustls::ClientConfig>,
    /// Projected token with audience `epitaxy-operator`.
    pub token: TokenFile,
    pub version: String,
}

const TOKEN_CHECK: Duration = Duration::from_secs(30);
/// The Service also selects the replicas that do not lead, and they refuse the connection. A new
/// proxy on the node waits for its certificate until the agent finds the leader.
const MAX_BACKOFF: Duration = Duration::from_secs(5);

/// Keeps one stream to the operator until `shutdown` turns true.
pub async fn run(agent: Arc<Agent>, cfg: SyncConfig, mut shutdown: watch::Receiver<bool>) {
    let mut delay = Duration::from_secs(1);
    loop {
        let started = Instant::now();
        tokio::select! {
            r = session(&agent, &cfg) => match r {
                Ok(()) => tracing::info!("operator closed the AgentSync stream"),
                Err(e) => tracing::warn!(error = %e, retry_in = ?delay, "AgentSync stream failed"),
            },
            _ = shutdown.wait_for(|s| *s) => {
                agent.uplink.detach();
                return;
            }
        }
        agent.uplink.detach();
        if started.elapsed() > 2 * MAX_BACKOFF {
            delay = Duration::from_secs(1);
        }
        tokio::select! {
            _ = tokio::time::sleep(delay) => {}
            _ = shutdown.wait_for(|s| *s) => return,
        }
        delay = (delay * 2).min(MAX_BACKOFF);
    }
}

fn hello(agent: &Agent, cfg: &SyncConfig, token: String) -> AgentMessage {
    AgentMessage {
        msg: Some(Msg::Hello(AgentHello {
            node_name: agent.cfg.node_name.clone(),
            token,
            agent_version: cfg.version.clone(),
            fences: agent.fence_snapshots(),
        })),
    }
}

async fn session(agent: &Arc<Agent>, cfg: &SyncConfig) -> Result<(), channel::BoxError> {
    let ch = channel::connect(&cfg.address, &cfg.server_name, cfg.tls.clone()).await?;
    let mut client = AgentSyncClient::with_interceptor(ch, cfg.token.clone());
    let (tx, rx) = mpsc::channel(256);
    let mut token = cfg.token.read()?;
    tx.send(hello(agent, cfg, token.clone())).await?;
    let mut inbound = client.sync(ReceiverStream::new(rx)).await?.into_inner();
    agent.uplink.attach(tx.clone());
    for t in agent.pending_trips() {
        agent.uplink.send(Msg::FuseTripped(t));
    }
    tracing::info!(address = %cfg.address, "AgentSync stream open");
    let mut check = tokio::time::interval(TOKEN_CHECK);
    loop {
        tokio::select! {
            m = inbound.message() => match m? {
                None => return Ok(()),
                Some(m) => match m.msg {
                    Some(operator_message::Msg::StageDirective(d)) => agent.directive(d),
                    Some(operator_message::Msg::IssueResponse(r)) => agent.uplink.deliver(r),
                    // Applied here, not in the directive queue: a directive that waits for
                    // credentials needs the bindings first.
                    Some(operator_message::Msg::PodBindings(b)) => agent.bindings(b),
                    None => tracing::debug!("empty OperatorMessage"),
                },
            },
            _ = check.tick() => {
                // The kubelet replaces the token at 80 percent of its lifetime. A new hello carries
                // it before the old one expires.
                let fresh = cfg.token.read()?;
                if fresh != token {
                    token = fresh;
                    tx.send(hello(agent, cfg, token.clone())).await?;
                }
            }
        }
    }
}
