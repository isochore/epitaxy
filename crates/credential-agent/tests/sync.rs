// SPDX-License-Identifier: Apache-2.0

//! The `AgentSync` client against the fake operator, without volumes: hello, token rotation,
//! reconnect and the fence across streams.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use credential_agent::agent::{Agent, Config};
use credential_agent::sync::{self, SyncConfig, Uplink};
use proto::agility::v1::*;
use proto::channel::{self, TokenFile};

#[tokio::test(flavor = "multi_thread")]
async fn hello_token_rotation_and_reconnect() {
    let dir = tempfile::tempdir().unwrap();
    let op = FakeOperator::start(dir.path(), "127.0.0.1:0").await;
    let agent = Agent::start(
        Config {
            node_name: "node-a".into(),
            kubelet_dir: dir.path().join("kubelet"),
            state_dir: dir.path().join("state"),
            issue_timeout: Duration::from_secs(5),
        },
        Arc::new(Uplink::default()),
    )
    .unwrap();
    let (_stop, rx) = tokio::sync::watch::channel(false);
    let cfg = SyncConfig {
        address: op.addr.clone(),
        server_name: op.server_name.clone(),
        tls: Arc::new(channel::client_config(&op.ca_file).unwrap()),
        token: TokenFile(op.token_file.clone()),
        version: "test".into(),
    };
    tokio::spawn(sync::run(agent.clone(), cfg, rx));
    let h = op.wait_hellos(1).await;
    assert_eq!((h.token.as_str(), h.fences.len()), ("operator-token-1", 0));

    let d = StageDirective {
        policy_namespace: "shop".into(),
        policy_name: "web-pqc".into(),
        generation: 7,
        payload_digest: digest(7),
        ..Default::default()
    };
    assert_eq!(op.directive(d.clone()).await.result(), StageResult::Applied);
    // Invalid input from the operator is rejected before the fence.
    let mut bad = d.clone();
    bad.generation = 8;
    bad.payload_digest = vec![1; 31];
    assert_eq!(op.directive(bad).await.result(), StageResult::ApplyFailed);
    let mut bad = d.clone();
    bad.generation = 8;
    bad.policy_name = "../etc".into();
    assert_eq!(op.directive(bad).await.result(), StageResult::ApplyFailed);

    // The kubelet replaces the token file: the agent sends a new hello on the open stream.
    write(dir.path(), "operator-token", "operator-token-2");
    let h = op.wait_hellos(2).await;
    assert_eq!(h.token, "operator-token-2");

    // The operator drops the stream: the agent reconnects with its fence, and the operator sends
    // the current directive again.
    op.disconnect();
    let h = op.wait_hellos(3).await;
    assert_eq!(
        h.fences,
        [FenceSnapshot {
            policy_namespace: "shop".into(),
            policy_name: "web-pqc".into(),
            generation: 7,
            tripped_generation: 0,
            payload_digest: digest(7),
            policy_uid: String::new(),
        }]
    );
    assert_eq!(op.directive(d).await.result(), StageResult::Idempotent);
}
