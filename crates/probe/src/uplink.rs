// SPDX-License-Identifier: Apache-2.0

//! The two gRPC clients of the probe: `TelemetryIngest.Report` to the engine leader and
//! `NodeLocal.Outcomes` to the credential agent of the node. Both are client streams on the
//! authenticated Valence channel. While the peer is away, a bounded buffer keeps the newest
//! messages and drops the oldest: the engine only counts a batch as late after its window
//! closed, and the fuse looks at the last seconds. A reconnect waits with an exponential
//! backoff. The protocol acknowledges a stream as a whole, so messages that were already on a
//! stream when it broke can be lost without a count, for at most [`STREAM_MAX_AGE`].

use std::collections::VecDeque;
use std::future::Future;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use proto::agility::v1::node_local_client::NodeLocalClient;
use proto::agility::v1::telemetry_ingest_client::TelemetryIngestClient;
use proto::agility::v1::{CanaryOutcome, CryptoTelemetryBatch};
use proto::channel::{self, TokenFile};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::Status;
use tonic::transport::Channel;

/// Batches kept while the engine is away. At a full window each, they take about 100 MiB.
pub const MAX_BUFFERED_BATCHES: usize = 30;
/// Canary outcomes kept while the agent is away.
pub const MAX_BUFFERED_OUTCOMES: usize = 4_096;
pub const BACKOFF_MIN: Duration = Duration::from_millis(500);
pub const BACKOFF_MAX: Duration = Duration::from_secs(30);
/// A connect that takes longer fails, so a peer address that drops packets cannot stop the reconnect.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// A stream ends after this time and a new one starts on the same connection. The answer at the
/// end is the only acknowledgement, so this bounds what a vanished peer node can swallow, and
/// each stream carries a token that the kubelet rotated recently.
pub const STREAM_MAX_AGE: Duration = Duration::from_secs(60);
/// Time for the answer of the peer after the end of a stream.
pub const ACK_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone)]
pub struct Endpoint {
    /// `host:port` or `unix:<path>`.
    pub address: String,
    pub server_name: String,
    pub tls: Arc<rustls::ClientConfig>,
    pub token: TokenFile,
}

#[derive(Debug, Default)]
pub struct LinkStats {
    pub sent: AtomicU64,
    /// Messages that the buffer dropped, oldest first.
    pub dropped: AtomicU64,
    pub errors: AtomicU64,
    /// Flows that the engine counted as late (`TelemetryAck.late_flows`).
    pub late: AtomicU64,
}

type Answer = Pin<Box<dyn Future<Output = Result<(), Status>> + Send>>;
type Call<T> = Box<dyn Fn(Channel, TokenFile, ReceiverStream<T>) -> Answer + Send + Sync>;

/// Sends batches to the engine until `rx` closes and the buffer is empty.
pub async fn telemetry(
    ep: Endpoint,
    rx: mpsc::Receiver<CryptoTelemetryBatch>,
    stats: Arc<LinkStats>,
) {
    let s = stats.clone();
    let call: Call<CryptoTelemetryBatch> = Box::new(move |ch, token, input| {
        let s = s.clone();
        Box::pin(async move {
            let ack = TelemetryIngestClient::with_interceptor(ch, token)
                .report(input)
                .await?
                .into_inner();
            s.late.fetch_add(ack.late_flows, Ordering::Relaxed);
            tracing::debug!(
                accepted = ack.accepted_flows,
                late = ack.late_flows,
                "telemetry stream ended"
            );
            Ok(())
        })
    });
    pump("engine", ep, rx, MAX_BUFFERED_BATCHES, stats, call).await;
}

/// Sends canary outcomes to the agent until `rx` closes and the buffer is empty.
pub async fn outcomes(ep: Endpoint, rx: mpsc::Receiver<CanaryOutcome>, stats: Arc<LinkStats>) {
    let call: Call<CanaryOutcome> = Box::new(|ch, token, input| {
        Box::pin(async move {
            NodeLocalClient::with_interceptor(ch, token)
                .outcomes(input)
                .await?;
            Ok(())
        })
    });
    pump("agent", ep, rx, MAX_BUFFERED_OUTCOMES, stats, call).await;
}

/// The input side of an uplink: the queue from the sensor and the bounded buffer.
struct Input<T> {
    rx: mpsc::Receiver<T>,
    open: bool,
    buf: VecDeque<T>,
    cap: usize,
    stats: Arc<LinkStats>,
}

impl<T> Input<T> {
    /// Moves one message into the buffer. Pending once the sensor closed the queue.
    async fn fill(&mut self) {
        if !self.open {
            std::future::pending::<()>().await;
        }
        match self.rx.recv().await {
            None => self.open = false,
            Some(v) => {
                if self.buf.len() >= self.cap {
                    self.buf.pop_front();
                    self.stats.dropped.fetch_add(1, Ordering::Relaxed);
                }
                self.buf.push_back(v);
            }
        }
    }

    /// Runs `f` to its end and keeps the queue moving.
    async fn during<R>(&mut self, f: impl Future<Output = R>) -> R {
        let mut f = pin!(f);
        loop {
            tokio::select! {
                r = &mut f => return r,
                () = self.fill() => {}
            }
        }
    }

    fn done(&self) -> bool {
        !self.open && self.buf.is_empty()
    }
}

async fn pump<T: Send + 'static>(
    peer: &'static str,
    ep: Endpoint,
    rx: mpsc::Receiver<T>,
    cap: usize,
    stats: Arc<LinkStats>,
    call: Call<T>,
) {
    let mut input = Input {
        rx,
        open: true,
        buf: VecDeque::new(),
        cap,
        stats: stats.clone(),
    };
    let mut backoff = BACKOFF_MIN;
    loop {
        let connect = tokio::time::timeout(
            CONNECT_TIMEOUT,
            channel::connect(&ep.address, &ep.server_name, ep.tls.clone()),
        );
        let error = match input.during(connect).await {
            Err(_) => Status::deadline_exceeded(format!("connect {}: no answer", ep.address)),
            Ok(Err(e)) => Status::unavailable(format!("connect {}: {e}", ep.address)),
            Ok(Ok(ch)) => loop {
                let sent = stats.sent.load(Ordering::Relaxed);
                let end = stream(&mut input, &stats, |rx| {
                    call(ch.clone(), ep.token.clone(), rx)
                })
                .await;
                if stats.sent.load(Ordering::Relaxed) > sent {
                    backoff = BACKOFF_MIN;
                }
                match end {
                    Ok(()) if input.done() => return,
                    Ok(()) => {}
                    Err(e) => break e,
                }
            },
        };
        stats.errors.fetch_add(1, Ordering::Relaxed);
        tracing::warn!(peer, address = %ep.address, error = %error, retry_ms = backoff.as_millis() as u64, "uplink failed");
        if !input.open {
            // The probe stops and the peer is away: what is left is dropped.
            stats
                .dropped
                .fetch_add(input.buf.len() as u64, Ordering::Relaxed);
            return;
        }
        input.during(tokio::time::sleep(backoff)).await;
        backoff = (backoff * 2).min(BACKOFF_MAX);
    }
}

/// Runs one stream: sends the buffer and new input, ends the stream after [`STREAM_MAX_AGE`] or
/// when the input is done, and waits for the answer.
async fn stream<T: Send + 'static>(
    input: &mut Input<T>,
    stats: &LinkStats,
    start: impl FnOnce(ReceiverStream<T>) -> Answer,
) -> Result<(), Status> {
    let (tx, rx) = mpsc::channel(1);
    let mut answer = start(ReceiverStream::new(rx));
    let end = tokio::time::sleep(STREAM_MAX_AGE);
    tokio::pin!(end);
    while !input.done() {
        tokio::select! {
            r = &mut answer => {
                return r.and(Err(Status::unavailable("the peer ended the stream early")));
            }
            () = &mut end => break,
            () = input.fill() => {}
            p = tx.reserve(), if !input.buf.is_empty() => match p {
                Ok(p) => {
                    if let Some(v) = input.buf.pop_front() {
                        p.send(v);
                        stats.sent.fetch_add(1, Ordering::Relaxed);
                    }
                }
                // The call dropped the stream; the answer says why.
                Err(_) => break,
            },
        }
    }
    drop(tx);
    input
        .during(tokio::time::timeout(ACK_TIMEOUT, answer))
        .await
        .unwrap_or_else(|_| {
            Err(Status::deadline_exceeded(
                "no answer at the end of the stream",
            ))
        })
}
