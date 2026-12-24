// SPDX-License-Identifier: Apache-2.0

//! The engine servers: `TelemetryIngest.Report` and `CohortFeed.Watch`
//! on port 8443 with bound tokens, and the OTLP logs receiver for Envoy access logs on port 4317
//! with client certificates of the internal CA. Followers answer `UNAVAILABLE`.

use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use opentelemetry_proto::tonic::collector::logs::v1::logs_service_server::{
    LogsService, LogsServiceServer,
};
use opentelemetry_proto::tonic::collector::logs::v1::{
    ExportLogsPartialSuccess, ExportLogsServiceRequest, ExportLogsServiceResponse,
};
use opentelemetry_proto::tonic::common::v1::any_value;
use proto::agility::v1::cohort_feed_server::{CohortFeed, CohortFeedServer};
use proto::agility::v1::telemetry_ingest_server::{TelemetryIngest, TelemetryIngestServer};
use proto::agility::v1::{
    CohortSlice, CohortWatchRequest, CryptoTelemetryBatch, KernelGuardSelfTest, Role, TelemetryAck,
};
use proto::channel::{Authenticator, BoundPod};
use tokio_stream::{Stream, StreamExt};
use tonic::{Request, Response, Status, Streaming};

use crate::cbom::Snapshot;
use crate::engine::{Engine, lock, now};
use crate::metrics;
use crate::model::{AccessLog, PodInfo, Secs, group_codepoint, is_pq};
use crate::slices::policy_namespace;

pub const AUDIENCE: &str = "epitaxy-cbom-engine";
/// Bounds on one message. A probe batch of one 1 s window is far smaller.
pub const MAX_MESSAGE_BYTES: usize = 8 << 20;
pub const MAX_FLOWS_PER_BATCH: usize = 16_384;
pub const MAX_CERTIFICATES_PER_BATCH: usize = 4_096;
pub const MAX_LOG_RECORDS: usize = 10_000;
const MAX_ATTRIBUTE_BYTES: usize = 1024;
/// A probe sends one batch per second. After a reconnect it sends the 30 batches of its buffer.
const MAX_BATCHES_PER_SECOND: u32 = 40;
/// A token expires after 3600 s; the stream ends before, so the probe reconnects with a fresh one.
const MAX_STREAM: Duration = Duration::from_secs(15 * 60);
const MAX_CLOCK_SKEW: Secs = 10;

fn leader(e: &Engine) -> Result<(), Status> {
    if e.is_leader() {
        Ok(())
    } else {
        Err(Status::unavailable("not the epitaxy-cbom-engine leader"))
    }
}

fn service_account(pod: &BoundPod, want: &(String, String)) -> Result<(), Status> {
    if (pod.namespace.as_str(), pod.service_account.as_str()) == (want.0.as_str(), want.1.as_str())
    {
        Ok(())
    } else {
        Err(Status::permission_denied(format!(
            "{}/{} is not the ServiceAccount {}/{}",
            pod.namespace, pod.service_account, want.0, want.1
        )))
    }
}

pub struct Ingest {
    pub engine: Arc<Engine>,
    pub auth: Authenticator,
}

impl Ingest {
    pub fn service(self) -> TelemetryIngestServer<Self> {
        TelemetryIngestServer::new(self).max_decoding_message_size(MAX_MESSAGE_BYTES)
    }

    /// Applies one batch of the probe on `node`. A batch for another node ends the stream.
    pub fn batch(
        &self,
        node: &str,
        b: &CryptoTelemetryBatch,
        ack: &mut TelemetryAck,
    ) -> Result<(), Status> {
        if b.node_name != node {
            metrics::rejected("probe", "other_node", 1);
            return Err(Status::permission_denied(format!(
                "the probe of node {node} reports for node {:?}",
                b.node_name
            )));
        }
        if b.flows.len() > MAX_FLOWS_PER_BATCH || b.certificates.len() > MAX_CERTIFICATES_PER_BATCH
        {
            metrics::rejected("probe", "oversized_batch", 1);
            return Err(Status::invalid_argument(format!(
                "a batch holds at most {MAX_FLOWS_PER_BATCH} flows and {MAX_CERTIFICATES_PER_BATCH} certificates"
            )));
        }
        let t = now();
        let start = b
            .window_start
            .as_ref()
            .map_or(0, |s| s.seconds.max(0) as Secs);
        let end = b
            .window_end
            .as_ref()
            .map_or(0, |s| s.seconds.max(0) as Secs);
        if end < start || end > t + MAX_CLOCK_SKEW || start + MAX_CLOCK_SKEW < end {
            metrics::rejected("probe", "invalid_window", 1);
            return Err(Status::invalid_argument(
                "the batch window is not a short window that has ended",
            ));
        }
        let e = &self.engine;
        let mut counted = Vec::with_capacity(b.flows.len());
        {
            let mut m = lock(&e.model);
            // Deep discovery runs no self-test and must not hide the result of the default probe.
            match b.kernel_guard_self_test() {
                KernelGuardSelfTest::Unspecified => {}
                r => {
                    m.guard_result(node, r);
                    let lost = b.counters.as_ref().is_some_and(|c| c.lost_handshakes > 0);
                    for k in m.covered(node, start, end, lost, t) {
                        e.save(&mut m, &k);
                    }
                }
            }
            for c in &b.certificates {
                if let Err(r) = m.ingest_certificate(node, c, t) {
                    metrics::rejected("probe", r, 1);
                }
            }
            for f in &b.flows {
                let key = m.flow_workload(node, f);
                let on_node = key.as_ref().is_ok_and(|k| {
                    m.cluster
                        .policy_on_node(policy_namespace(f), &f.policy_name, k, node)
                });
                if key.is_ok() && !on_node && !f.policy_name.is_empty() {
                    metrics::rejected("probe", "policy_not_on_node", 1);
                }
                counted.push(on_node);
                let result = m.ingest_flow(node, f, t);
                if let Ok(k) = &key {
                    e.save(&mut m, k);
                }
                match result {
                    Ok(()) => ack.accepted_flows += 1,
                    Err(r) => {
                        metrics::rejected("probe", r, 1);
                        if key.is_err() {
                            continue;
                        }
                    }
                }
                // Offers of callers without a verified identity are counters only, so a scanner cannot change the digest.
                if f.role() == Role::Server && m.peer_pod(f).is_none() {
                    for g in f
                        .caller_offered_groups
                        .iter()
                        .filter_map(|g| registry::group(*g as u16))
                    {
                        metrics::offered(
                            &f.workload_namespace,
                            &f.workload_name,
                            class_name(g.class as u8),
                        );
                    }
                }
            }
        }
        let mut s = lock(&e.slices);
        for (f, ok) in b.flows.iter().zip(counted) {
            if !ok {
                continue;
            }
            match s.add_flow(node, start, f) {
                Ok(()) => {}
                Err("late") => ack.late_flows += 1,
                Err(r) => metrics::rejected("probe", r, 1),
            }
        }
        if ack.late_flows > 0 {
            metrics::rejected("probe", "late", ack.late_flows);
        }
        Ok(())
    }
}

fn class_name(c: u8) -> &'static str {
    ["classical", "obsolete_draft", "hybrid_mlkem", "pure_mlkem"]
        .get(usize::from(c))
        .copied()
        .unwrap_or("classical")
}

#[tonic::async_trait]
impl TelemetryIngest for Ingest {
    async fn report(
        &self,
        req: Request<Streaming<CryptoTelemetryBatch>>,
    ) -> Result<Response<TelemetryAck>, Status> {
        leader(&self.engine)?;
        let pod = self.auth.authenticate(req.metadata()).await?;
        service_account(&pod, &self.engine.cfg.probe_sa)?;
        let mut s = req.into_inner();
        let mut ack = TelemetryAck::default();
        let began = Instant::now();
        let (mut second, mut in_second) = (Instant::now(), 0u32);
        while began.elapsed() < MAX_STREAM {
            let Ok(next) = tokio::time::timeout(MAX_STREAM - began.elapsed(), s.message()).await
            else {
                break;
            };
            let Some(b) = next? else { break };
            if second.elapsed() >= Duration::from_secs(1) {
                (second, in_second) = (Instant::now(), 0);
            }
            in_second += 1;
            if in_second > MAX_BATCHES_PER_SECOND {
                metrics::rejected("probe", "rate_limit", 1);
                continue;
            }
            leader(&self.engine)?;
            self.batch(&pod.node_name, &b, &mut ack)?;
        }
        Ok(Response::new(ack))
    }
}

pub struct Feed {
    pub engine: Arc<Engine>,
    pub auth: Authenticator,
}

impl Feed {
    pub fn service(self) -> CohortFeedServer<Self> {
        CohortFeedServer::new(self)
    }
}

type SliceStream = Pin<Box<dyn Stream<Item = Result<CohortSlice, Status>> + Send>>;

#[tonic::async_trait]
impl CohortFeed for Feed {
    type WatchStream = SliceStream;

    async fn watch(
        &self,
        req: Request<CohortWatchRequest>,
    ) -> Result<Response<SliceStream>, Status> {
        leader(&self.engine)?;
        let pod = self.auth.authenticate(req.metadata()).await?;
        service_account(&pod, &self.engine.cfg.operator_sa)?;
        let r = req.into_inner();
        let valid = |s: &str| !s.is_empty() && s.len() <= 253;
        if !valid(&r.policy_namespace) || !valid(&r.policy_name) {
            metrics::rejected("cohortfeed", "invalid_request", 1);
            return Err(Status::invalid_argument(
                "policy_namespace and policy_name are required",
            ));
        }
        let rx = tokio_stream::wrappers::BroadcastStream::new(self.engine.feed.subscribe());
        // A lagged receiver loses slices: the breaker treats them as gaps.
        let out = rx.filter_map(move |s| {
            let s = s.ok()?;
            (s.policy_namespace == r.policy_namespace
                && s.policy_name == r.policy_name
                && s.rollout_generation >= r.min_generation)
                .then(|| Ok((*s).clone()))
        });
        Ok(Response::new(Box::pin(out)))
    }
}

pub struct Otlp {
    pub engine: Arc<Engine>,
}

impl Otlp {
    pub fn service(self) -> LogsServiceServer<Self> {
        LogsServiceServer::new(self).max_decoding_message_size(MAX_MESSAGE_BYTES)
    }

    /// The Envoy pod that sent the request: its client certificate carries the SPIFFE ID of
    /// the pod ServiceAccount, and the source address is the pod IP.
    fn sender<T>(&self, req: &Request<T>) -> Result<PodInfo, Status> {
        let certs = req
            .peer_certs()
            .ok_or_else(|| Status::unauthenticated("no client certificate"))?;
        let leaf = certs
            .first()
            .ok_or_else(|| Status::unauthenticated("no client certificate"))?;
        let (_, cert) = x509_parser::parse_x509_certificate(leaf.as_ref())
            .map_err(|_| Status::unauthenticated("client certificate does not parse"))?;
        let uris: Vec<String> = cert
            .subject_alternative_name()
            .ok()
            .flatten()
            .into_iter()
            .flat_map(|s| s.value.general_names.iter())
            .filter_map(|n| match n {
                x509_parser::extensions::GeneralName::URI(u) => Some((*u).to_owned()),
                _ => None,
            })
            .collect();
        let ip = req
            .remote_addr()
            .map(|a| a.ip())
            .ok_or_else(|| Status::unauthenticated("no remote address"))?;
        let m = lock(&self.engine.model);
        let pod = m
            .cluster
            .pod_by_ip(ip)
            .filter(|p| !m.cluster.has_ended(p))
            .ok_or_else(|| Status::permission_denied(format!("{ip} is not a pod")))?;
        let want = m.cluster.spiffe(pod);
        if uris != [want.clone()] {
            return Err(Status::permission_denied(format!(
                "client certificate {uris:?} is not the identity {want} of pod {}/{}",
                pod.namespace, pod.name
            )));
        }
        Ok(pod.clone())
    }
}

fn record(r: &opentelemetry_proto::tonic::logs::v1::LogRecord) -> Option<AccessLog> {
    let mut a = AccessLog::default();
    for kv in &r.attributes {
        let Some(name) = kv.key.strip_prefix("epitaxy.") else {
            continue;
        };
        let Some(any_value::Value::StringValue(v)) =
            kv.value.as_ref().and_then(|v| v.value.as_ref())
        else {
            continue;
        };
        if v.len() > MAX_ATTRIBUTE_BYTES {
            return None;
        }
        let v = Some(v.clone()).filter(|v| !v.is_empty() && v != "-");
        match name {
            "connection_id" => a.connection_id = v.unwrap_or_default(),
            "downstream_tls_group" => a.downstream_group = v,
            "downstream_tls_version" => a.downstream_version = v,
            "downstream_tls_cipher" => a.downstream_cipher = v,
            "downstream_peer_uri_san" => a.downstream_peer = v,
            "downstream_remote_address_without_port" => {
                a.downstream_address = v.and_then(|s| s.parse().ok())
            }
            "filter_chain_name" => a.filter_chain = v,
            "upstream_tls_group" => a.upstream_group = v,
            "upstream_tls_version" => a.upstream_version = v,
            "upstream_peer_uri_san" => a.upstream_peer = v,
            _ => {}
        }
    }
    Some(a)
}

#[tonic::async_trait]
impl LogsService for Otlp {
    async fn export(
        &self,
        req: Request<ExportLogsServiceRequest>,
    ) -> Result<Response<ExportLogsServiceResponse>, Status> {
        leader(&self.engine)?;
        let pod = self
            .sender(&req)
            .inspect_err(|_| metrics::rejected("otlp", "sender", 1))?;
        let req = req.into_inner();
        let records: Vec<_> = req
            .resource_logs
            .iter()
            .flat_map(|r| &r.scope_logs)
            .flat_map(|s| &s.log_records)
            .collect();
        if records.len() > MAX_LOG_RECORDS {
            metrics::rejected("otlp", "oversized_export", 1);
            return Err(Status::invalid_argument(format!(
                "an export holds at most {MAX_LOG_RECORDS} records"
            )));
        }
        let e = &self.engine;
        let t = now();
        let sig = Snapshot::of(&lock(&e.model), &pod.workload).served_signature_level();
        let mut rejected = 0i64;
        for r in records {
            let Some(rec) = record(r).filter(|a| !a.connection_id.is_empty()) else {
                rejected += 1;
                metrics::rejected("otlp", "invalid_record", 1);
                continue;
            };
            if !lock(&e.dedupe).first(format!("{}/{}", pod.uid, rec.connection_id)) {
                continue;
            }
            let at = [r.time_unix_nano, r.observed_time_unix_nano]
                .into_iter()
                .find(|&n| n > 0)
                .map_or(t, |n| n / 1_000_000_000);
            let at = if at.abs_diff(t) > 60 { t } else { at };
            let result = lock(&e.model).ingest_access_log(&pod, &rec, sig, t);
            match result {
                Ok((downgrades, canary)) => {
                    for d in &downgrades {
                        metrics::downgrade(d, "proxy");
                    }
                    if let Some((ns, name, generation)) = canary {
                        let hybrid = rec
                            .downstream_group
                            .as_deref()
                            .and_then(group_codepoint)
                            .is_some_and(|g| is_pq(g.into()));
                        if let Err(r) =
                            lock(&e.slices).add_proxy(at, &ns, &name, generation, hybrid)
                        {
                            metrics::rejected("otlp", r, 1);
                        }
                    }
                }
                Err(r) => {
                    rejected += 1;
                    metrics::rejected("otlp", r, 1);
                }
            }
        }
        e.save(&mut lock(&e.model), &pod.workload);
        Ok(Response::new(ExportLogsServiceResponse {
            partial_success: (rejected > 0).then(|| ExportLogsPartialSuccess {
                rejected_log_records: rejected,
                error_message: "records were rejected".into(),
            }),
        }))
    }
}
