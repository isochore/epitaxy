// SPDX-License-Identifier: Apache-2.0

//! `NodeLocal.Outcomes` on `/var/run/valence/agent.sock`. Only the
//! `valence-probe` pod of this node may send outcomes, and they feed the local fuse.

use std::sync::Arc;

use proto::agility::v1::CanaryOutcome;
use proto::agility::v1::node_local_server::{NodeLocal, NodeLocalServer};
use proto::channel::Authenticator;
use tonic::{Request, Response, Status, Streaming};

use crate::agent::Agent;

pub const AUDIENCE: &str = "valence-credential-agent";

pub struct Outcomes {
    agent: Arc<Agent>,
    auth: Authenticator,
    /// `<namespace>/<name>` of the probe ServiceAccount.
    probe: (String, String),
}

impl Outcomes {
    pub fn service(
        agent: Arc<Agent>,
        auth: Authenticator,
        probe: (String, String),
    ) -> NodeLocalServer<Self> {
        NodeLocalServer::new(Self { agent, auth, probe })
    }
}

#[tonic::async_trait]
impl NodeLocal for Outcomes {
    async fn outcomes(
        &self,
        req: Request<Streaming<CanaryOutcome>>,
    ) -> Result<Response<()>, Status> {
        let pod = self.auth.authenticate(req.metadata()).await?;
        if (pod.namespace.as_str(), pod.service_account.as_str())
            != (self.probe.0.as_str(), self.probe.1.as_str())
        {
            return Err(Status::permission_denied(format!(
                "{}/{} is not the probe ServiceAccount",
                pod.namespace, pod.service_account
            )));
        }
        if pod.node_name != self.agent.cfg.node_name {
            return Err(Status::permission_denied(format!(
                "pod {}/{} runs on another node",
                pod.namespace, pod.name
            )));
        }
        let mut s = req.into_inner();
        while let Some(o) = s.message().await? {
            self.agent.outcome(o);
        }
        Ok(Response::new(()))
    }
}
