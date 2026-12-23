// SPDX-License-Identifier: Apache-2.0

//! The uplinks against real TLS servers on the Valence channel module:
//! buffering while the engine is away, oldest-first drops, and the reconnect.

#[path = "peers.rs"]
mod peers;

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use probe::uplink::{self, LinkStats, MAX_BUFFERED_BATCHES};
use proto::agility::v1::{CanaryOutcome, CryptoTelemetryBatch};
use tokio::sync::mpsc;

async fn until(what: &str, timeout: Duration, mut f: impl FnMut() -> bool) {
    let end = Instant::now() + timeout;
    while !f() {
        assert!(Instant::now() < end, "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn batch(i: usize) -> CryptoTelemetryBatch {
    CryptoTelemetryBatch {
        node_name: format!("w{i}"),
        ..Default::default()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn engine_away_and_back_keeps_the_newest_batches() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let dir = tempfile::tempdir().unwrap();
    let pki = peers::Pki::new(dir.path());
    let addr = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let (tx, rx) = mpsc::channel(4);
    let stats = Arc::new(LinkStats::default());
    let link = tokio::spawn(uplink::telemetry(
        pki.endpoint(addr.to_string(), peers::ENGINE_NAME),
        rx,
        stats.clone(),
    ));
    // The engine is away: more batches than the buffer holds.
    let n = MAX_BUFFERED_BATCHES + 25;
    for i in 0..n {
        tx.send(batch(i)).await.unwrap();
    }
    until("connect errors", Duration::from_secs(5), || {
        stats.errors.load(Ordering::Relaxed) >= 1
    })
    .await;
    let engine = peers::Engine::default();
    let server = engine.serve(&pki, addr).await;
    until("buffered batches", Duration::from_secs(20), || {
        engine.batches.lock().unwrap().len() == MAX_BUFFERED_BATCHES
    })
    .await;
    let names: Vec<String> = engine
        .batches
        .lock()
        .unwrap()
        .iter()
        .map(|b| b.node_name.clone())
        .collect();
    let want: Vec<String> = (n - MAX_BUFFERED_BATCHES..n)
        .map(|i| format!("w{i}"))
        .collect();
    assert_eq!(names, want, "the oldest batches go first");
    assert_eq!(stats.dropped.load(Ordering::Relaxed), 25);

    // Live batches flow, and the stream ends cleanly when the input closes.
    tx.send(batch(1000)).await.unwrap();
    until("live batch", Duration::from_secs(5), || {
        engine.batches.lock().unwrap().len() == MAX_BUFFERED_BATCHES + 1
    })
    .await;
    drop(tx);
    tokio::time::timeout(Duration::from_secs(5), link)
        .await
        .unwrap()
        .unwrap();
    server.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn outcomes_reach_the_agent_socket() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let dir = tempfile::tempdir().unwrap();
    let pki = peers::Pki::new(dir.path());
    let sock = dir.path().join("agent.sock");
    let agent = peers::Agent::default();
    let server = agent.serve(&pki, &sock).await;
    let (tx, rx) = mpsc::channel(16);
    let stats = Arc::new(LinkStats::default());
    let link = tokio::spawn(uplink::outcomes(
        pki.endpoint(format!("unix:{}", sock.display()), peers::AGENT_NAME),
        rx,
        stats.clone(),
    ));
    for i in 0..10u8 {
        tx.send(CanaryOutcome {
            policy_namespace: "shop".into(),
            policy_name: "web".into(),
            rollout_generation: 3,
            remote_addr: vec![10, 0, 0, i],
            post_sh_abort: i % 2 == 0,
            at: None,
        })
        .await
        .unwrap();
    }
    drop(tx);
    tokio::time::timeout(Duration::from_secs(10), link)
        .await
        .unwrap()
        .unwrap();
    let got = agent.outcomes.lock().unwrap().clone();
    assert_eq!(got.len(), 10);
    assert_eq!(got.iter().filter(|o| o.post_sh_abort).count(), 5);
    assert_eq!(stats.sent.load(Ordering::Relaxed), 10);
    server.abort();
}
