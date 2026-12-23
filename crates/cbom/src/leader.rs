// SPDX-License-Identifier: Apache-2.0

//! Lease leader election: lease 15 s, renew 10 s, retry 2 s.

use std::time::{Duration, Instant};

use k8s_openapi::api::coordination::v1::Lease;
use k8s_openapi::jiff::Timestamp;
use kube::api::{Api, PostParams};
use serde_json::json;

pub const LEASE: Duration = Duration::from_secs(15);
pub const RENEW: Duration = Duration::from_secs(10);
pub const RETRY: Duration = Duration::from_secs(2);

pub struct Elector {
    api: Api<Lease>,
    name: String,
    identity: String,
}

fn lease(
    name: &str,
    identity: &str,
    transitions: i32,
    acquired: Option<String>,
    rv: Option<String>,
) -> Result<Lease, String> {
    let now = Timestamp::now().to_string();
    serde_json::from_value(json!({
        "metadata": {"name": name, "resourceVersion": rv},
        "spec": {
            "holderIdentity": identity,
            "leaseDurationSeconds": LEASE.as_secs(),
            "acquireTime": acquired.unwrap_or_else(|| now.clone()),
            "renewTime": now,
            "leaseTransitions": transitions,
        },
    }))
    .map_err(|e| e.to_string())
}

impl Elector {
    pub fn new(client: kube::Client, namespace: &str, name: &str, identity: &str) -> Self {
        Self {
            api: Api::namespaced(client, namespace),
            name: name.into(),
            identity: identity.into(),
        }
    }

    /// One attempt. When this replica holds the Lease afterwards, it returns the time of the last
    /// renewal before it in Unix seconds, or 0 for a new Lease.
    pub async fn try_acquire(&self) -> Result<Option<u64>, String> {
        let Some(cur) = self
            .api
            .get_opt(&self.name)
            .await
            .map_err(|e| format!("get Lease: {e}"))?
        else {
            let l = lease(&self.name, &self.identity, 0, None, None)?;
            return match self.api.create(&PostParams::default(), &l).await {
                Ok(_) => Ok(Some(0)),
                Err(kube::Error::Api(s)) if s.code == 409 => Ok(None),
                Err(e) => Err(format!("create Lease: {e}")),
            };
        };
        let spec = cur.spec.clone().unwrap_or_default();
        let holder = spec.holder_identity.clone().unwrap_or_default();
        let duration = Duration::from_secs(spec.lease_duration_seconds.unwrap_or(15).max(1) as u64);
        let renewed = spec.renew_time.as_ref().map(|t| t.0);
        let expired = renewed.is_none_or(|t| {
            let age = Timestamp::now().duration_since(t);
            age.as_secs() >= duration.as_secs() as i64
        });
        if holder != self.identity && !holder.is_empty() && !expired {
            return Ok(None);
        }
        let mine = holder == self.identity;
        let transitions = spec.lease_transitions.unwrap_or(0) + i32::from(!mine);
        let acquired = if mine {
            spec.acquire_time.map(|t| t.0.to_string())
        } else {
            None
        };
        let l = lease(
            &self.name,
            &self.identity,
            transitions,
            acquired,
            cur.metadata.resource_version.clone(),
        )?;
        match self
            .api
            .replace(&self.name, &PostParams::default(), &l)
            .await
        {
            Ok(_) => Ok(Some(
                renewed.map_or(0, |t| u64::try_from(t.as_second()).unwrap_or(0)),
            )),
            Err(kube::Error::Api(s)) if s.code == 409 => Ok(None),
            Err(e) => Err(format!("update Lease: {e}")),
        }
    }

    /// Waits until this replica holds the Lease. Returns the last renewal before that.
    pub async fn acquire(&self) -> u64 {
        loop {
            match self.try_acquire().await {
                Ok(Some(previous)) => return previous,
                Ok(None) => {}
                Err(e) => tracing::warn!(error = %e, "leader election"),
            }
            tokio::time::sleep(RETRY).await;
        }
    }

    /// Renews the Lease and returns when the leadership is lost: no renewal for a lease duration.
    pub async fn hold(&self) {
        let mut renewed = Instant::now();
        loop {
            tokio::time::sleep(if renewed.elapsed() >= RENEW {
                RETRY
            } else {
                RENEW - renewed.elapsed()
            })
            .await;
            match self.try_acquire().await {
                Ok(Some(_)) => renewed = Instant::now(),
                Ok(None) => return,
                Err(e) => tracing::warn!(error = %e, "renew the Lease"),
            }
            if renewed.elapsed() >= LEASE {
                return;
            }
        }
    }

    /// Ends the term at shutdown, so the next replica does not wait for the lease to expire.
    pub async fn release(&self) {
        if let Ok(Some(cur)) = self.api.get_opt(&self.name).await
            && cur.spec.as_ref().and_then(|s| s.holder_identity.as_deref())
                == Some(self.identity.as_str())
        {
            let mut l = cur.clone();
            if let Some(s) = l.spec.as_mut() {
                s.holder_identity = None;
                s.lease_duration_seconds = Some(1);
            }
            if let Err(e) = self
                .api
                .replace(&self.name, &PostParams::default(), &l)
                .await
            {
                tracing::warn!(error = %e, "release the Lease");
            }
        }
    }
}
