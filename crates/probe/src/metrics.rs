// SPDX-License-Identifier: Apache-2.0

//! The probe metrics in OTLP and in Prometheus format on port
//! 9090, the `epitaxy.security.quantum_downgrade` log event, and the health endpoints.
//! OTLP export starts when the standard variable `OTEL_EXPORTER_OTLP_ENDPOINT` is set.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, SystemTime};

use http_body_util::Full;
use hyper::body::Bytes;
use hyper::{Request, Response, StatusCode};
use opentelemetry::logs::{AnyValue, LogRecord as _, Logger as _, LoggerProvider as _, Severity};
use opentelemetry::metrics::{Counter, Gauge, Histogram, Meter, MeterProvider as _};
use opentelemetry::{KeyValue, Value};
use opentelemetry_sdk::error::OTelSdkResult;
use opentelemetry_sdk::logs::{SdkLogger, SdkLoggerProvider};
use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData, ResourceMetrics};
use opentelemetry_sdk::metrics::reader::MetricReader;
use opentelemetry_sdk::metrics::{
    InstrumentKind, ManualReader, Pipeline, SdkMeterProvider, Temporality,
};
use proto::agility::v1::{
    CryptoTelemetryBatch, FlowCryptoSummary, Role, TrafficCohort, Transport, Tunnel,
};
use tokio::sync::watch;

use crate::telemetry::Downgrade;
use crate::window::Flow;

/// The loop is alive when it ticked within this time.
pub const LIVENESS: Duration = Duration::from_secs(10);

/// The kernel counters in the order of `enum epitaxy_counter`, with their metric and
/// attribute. `capture_truncated` comes from the chunk flags, because the
/// kernel counter has no direction.
pub const KERNEL_COUNTERS: [(&str, &str); 13] = [
    ("ring", "events"),
    ("ring", "capture"),
    ("ring", "quic"),
    ("", ""),
    ("reason", "desync"),
    ("reason", "step_limit"),
    ("reason", "stream_limit"),
    ("reason", "malformed"),
    ("reason", "missed_on_listener"),
    ("reason", "storage_create_failed"),
    ("reason", "ipv6_ext_skipped"),
    ("reason", "cb_flags_failed"),
    ("", ""),
];

#[derive(Debug, Clone)]
struct Shared(Arc<ManualReader>);

impl MetricReader for Shared {
    fn register_pipeline(&self, pipeline: Weak<Pipeline>) {
        self.0.register_pipeline(pipeline)
    }
    fn collect(&self, rm: &mut ResourceMetrics) -> OTelSdkResult {
        self.0.collect(rm)
    }
    fn force_flush(&self) -> OTelSdkResult {
        self.0.force_flush()
    }
    fn shutdown_with_timeout(&self, timeout: Duration) -> OTelSdkResult {
        self.0.shutdown_with_timeout(timeout)
    }
    fn temporality(&self, kind: InstrumentKind) -> Temporality {
        self.0.temporality(kind)
    }
}

pub struct Metrics {
    node: String,
    reader: Arc<ManualReader>,
    provider: SdkMeterProvider,
    logs: SdkLoggerProvider,
    logger: SdkLogger,
    handshakes: Counter<u64>,
    hello_retries: Counter<u64>,
    failures: Counter<u64>,
    retrans: Counter<u64>,
    mss: Histogram<u64>,
    downgrades: Counter<u64>,
    ring_drops: Counter<u64>,
    capture_truncated: Counter<u64>,
    parser_events: Counter<u64>,
    dropped: Counter<u64>,
    certificate_files: Counter<u64>,
    tls_libraries: Gauge<u64>,
    certificates: Gauge<u64>,
    /// The label sets of `tls_libraries` in use, so a library that is gone reports zero.
    libraries: Mutex<BTreeSet<(&'static str, &'static str)>>,
    /// Unix seconds of the last loop tick.
    pub heartbeat: AtomicU64,
}

fn otlp_enabled() -> bool {
    std::env::var_os("OTEL_EXPORTER_OTLP_ENDPOINT").is_some()
}

fn counter(m: &Meter, name: &'static str, desc: &'static str) -> Counter<u64> {
    m.u64_counter(name).with_description(desc).build()
}

impl Metrics {
    /// Builds the meter and logger providers. It needs a Tokio runtime when OTLP is on.
    pub fn new(node: String) -> Self {
        let reader = Arc::new(ManualReader::builder().build());
        let mut b = SdkMeterProvider::builder().with_reader(Shared(reader.clone()));
        let mut lb = SdkLoggerProvider::builder();
        if otlp_enabled() {
            match opentelemetry_otlp::MetricExporter::builder().with_tonic().build() {
                Ok(e) => {
                    b = b.with_reader(
                        opentelemetry_sdk::metrics::periodic_reader_with_async_runtime::PeriodicReader::builder(
                            e,
                            opentelemetry_sdk::runtime::Tokio,
                        )
                        .build(),
                    )
                }
                Err(e) => tracing::error!(error = %e, "OTLP metric exporter"),
            }
            match opentelemetry_otlp::LogExporter::builder()
                .with_tonic()
                .build()
            {
                Ok(e) => lb = lb.with_batch_exporter(e),
                Err(e) => tracing::error!(error = %e, "OTLP log exporter"),
            }
        }
        let provider = b.build();
        let logs = lb.build();
        let m = provider.meter("epitaxy-probe");
        Self {
            node,
            logger: logs.logger("epitaxy-probe"),
            logs,
            handshakes: counter(
                &m,
                "epitaxy.tls.handshakes",
                "Handshakes with an outcome other than unknown",
            ),
            hello_retries: counter(
                &m,
                "epitaxy.tls.hello_retry_requests",
                "HelloRetryRequest messages and QUIC Retry packets",
            ),
            failures: counter(&m, "epitaxy.tls.handshake_failures", "Abort outcomes"),
            retrans: counter(
                &m,
                "epitaxy.tls.handshake_retransmissions",
                "Retransmitted segments before the outcome",
            ),
            mss: m
                .u64_histogram("epitaxy.tls.path_mss_bytes")
                .with_description("Current MSS at the outcome")
                .with_boundaries(vec![
                    536.0, 1220.0, 1280.0, 1360.0, 1400.0, 1448.0, 1460.0, 8948.0,
                ])
                .build(),
            downgrades: counter(
                &m,
                "epitaxy.security.downgrade_anomalies",
                "Ratchet violations",
            ),
            ring_drops: counter(
                &m,
                "epitaxy.probe.ringbuf_dropped_events",
                "Failed ring buffer reservations",
            ),
            capture_truncated: counter(
                &m,
                "epitaxy.probe.capture_truncated",
                "Handshake captures that reached the cap",
            ),
            parser_events: counter(&m, "epitaxy.probe.parser_events", "Kernel parser events"),
            dropped: counter(
                &m,
                "epitaxy.probe.dropped",
                "State and messages that a bound dropped",
            ),
            certificate_files: counter(
                &m,
                "epitaxy.probe.certificate_files",
                "Certificate files that deep discovery looked at",
            ),
            tls_libraries: m
                .u64_gauge("epitaxy.probe.tls_libraries")
                .with_description("Binaries with a TLS library that pods run")
                .build(),
            certificates: m
                .u64_gauge("epitaxy.probe.discovered_certificates")
                .with_description("Certificate chains that deep discovery knows")
                .build(),
            libraries: Mutex::new(BTreeSet::new()),
            heartbeat: AtomicU64::new(0),
            reader,
            provider,
        }
    }

    pub fn tick(&self, now: SystemTime) {
        let secs = now
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        self.heartbeat.store(secs, Ordering::Relaxed);
    }

    fn alive(&self) -> bool {
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        now.saturating_sub(self.heartbeat.load(Ordering::Relaxed)) < LIVENESS.as_secs()
    }

    /// The handshake counters of a closed window.
    pub fn batch(&self, b: &CryptoTelemetryBatch) {
        for f in &b.flows {
            let total = f.handshake_success_count
                + f.abort_client_alert_count
                + f.abort_server_alert_count
                + f.abort_close_count
                + f.guard_blocked_count;
            let base = workload(f);
            if total > 0 {
                let mut attrs = base.clone();
                attrs.extend([
                    KeyValue::new("transport", transport(f.transport)),
                    KeyValue::new("role", role(f.role)),
                    KeyValue::new("tls_version", format!("{:#06x}", f.tls_version)),
                    KeyValue::new("named_group", group_name(f.named_group)),
                    KeyValue::new("group_class", class_name(f.group_class)),
                    KeyValue::new("tunnel", tunnel(f.tunnel)),
                    KeyValue::new(
                        "kem_q_level",
                        i64::from(
                            u16::try_from(f.named_group)
                                .ok()
                                .and_then(registry::group)
                                .map_or(0, |g| g.quantum_level),
                        ),
                    ),
                ]);
                for (psk, n) in [
                    ("true", f.psk_resumed_count),
                    ("false", total.saturating_sub(f.psk_resumed_count)),
                ] {
                    if n > 0 {
                        let mut a = attrs.clone();
                        a.push(KeyValue::new("psk_resumed", psk));
                        self.handshakes.add(n, &a);
                    }
                }
            }
            let retries = f.hello_retry_count + f.quic_retry_count;
            if retries > 0 {
                let mut a = base.clone();
                a.push(KeyValue::new("selected_group", group_name(f.named_group)));
                self.hello_retries.add(retries, &a);
            }
            if f.handshake_retrans_count > 0 {
                let mut a = base.clone();
                a.push(KeyValue::new("named_group", group_name(f.named_group)));
                self.retrans.add(f.handshake_retrans_count, &a);
            }
        }
    }

    /// One abort outcome, and the MSS of every TCP outcome.
    pub fn flow(&self, f: &Flow) {
        let o = &f.obs;
        let base = [
            KeyValue::new("namespace", f.namespace.clone()),
            KeyValue::new("workload", f.name.clone()),
        ];
        if o.mss > 0 && !o.head_lost {
            self.mss.record(u64::from(o.mss), &base);
        }
        if o.outcome.is_failure() {
            let mut a = base.to_vec();
            a.extend([
                KeyValue::new("cohort", cohort(f.cohort as i32)),
                KeyValue::new("transport", transport(o.transport as i32)),
                KeyValue::new("outcome", o.outcome.name()),
                KeyValue::new(
                    "alert_desc",
                    o.alert_desc.map_or(String::new(), |d| d.to_string()),
                ),
            ]);
            self.failures.add(1, &a);
        }
    }

    /// Deltas of the kernel counters in the order of [`KERNEL_COUNTERS`].
    pub fn kernel(&self, delta: &[u64]) {
        let node = KeyValue::new("node", self.node.clone());
        for (&(key, value), &n) in KERNEL_COUNTERS.iter().zip(delta) {
            let a = [node.clone(), KeyValue::new(key, value)];
            match key {
                "ring" if n > 0 => self.ring_drops.add(n, &a),
                "reason" if n > 0 => self.parser_events.add(n, &a),
                _ => {}
            }
        }
    }

    /// Captures that reached the cap, per direction (0 is C2S).
    pub fn truncated(&self, dir: usize, n: u64) {
        if n > 0 {
            let d = if dir == 0 { "c2s" } else { "s2c" };
            self.capture_truncated.add(
                n,
                &[
                    KeyValue::new("node", self.node.clone()),
                    KeyValue::new("direction", d),
                ],
            );
        }
    }

    /// Counts what a bound dropped. `reason` names the bound.
    pub fn dropped(&self, reason: &'static str, n: u64) {
        if n > 0 {
            self.dropped.add(
                n,
                &[
                    KeyValue::new("node", self.node.clone()),
                    KeyValue::new("reason", reason),
                ],
            );
        }
    }

    pub fn certificate_files(&self, result: &'static str, n: u64) {
        if n > 0 {
            self.certificate_files.add(
                n,
                &[
                    KeyValue::new("node", self.node.clone()),
                    KeyValue::new("result", result),
                ],
            );
        }
    }

    /// The chains from volumes and from TLS libraries.
    pub fn certificates(&self, mount: usize, uprobe: usize) {
        for (origin, n) in [("mount", mount), ("uprobe", uprobe)] {
            let a = [
                KeyValue::new("node", self.node.clone()),
                KeyValue::new("origin", origin),
            ];
            self.certificates.record(n as u64, &a);
        }
    }

    /// The binaries with a TLS library, by library and state.
    pub fn libraries(&self, now: &BTreeMap<(&'static str, &'static str), u64>) {
        let mut known = self.libraries.lock().unwrap_or_else(|e| e.into_inner());
        known.extend(now.keys());
        for k in known.iter() {
            let a = [
                KeyValue::new("node", self.node.clone()),
                KeyValue::new("library", k.0),
                KeyValue::new("state", k.1),
            ];
            self.tls_libraries
                .record(now.get(k).copied().unwrap_or(0), &a);
        }
    }

    /// Counts a downgrade and, with `emit`, sends the `epitaxy.security.quantum_downgrade` event.
    pub fn downgrade(&self, d: &Downgrade, emit: bool) {
        self.downgrades.add(
            1,
            &[
                KeyValue::new(
                    "namespace",
                    d.callee.split('/').next().unwrap_or_default().to_owned(),
                ),
                KeyValue::new("caller", d.caller.clone()),
                KeyValue::new("callee", d.callee.clone()),
                KeyValue::new("layer", d.layer),
                KeyValue::new("action", d.action),
            ],
        );
        if !emit {
            return;
        }
        let offered: Vec<String> = d
            .offered_groups
            .iter()
            .map(|g| group_name((*g).into()))
            .collect();
        tracing::warn!(
            event = "epitaxy.security.quantum_downgrade",
            caller = %d.caller, callee = %d.callee, previous_kem_level = d.previous_kem_level,
            kem_level = d.kem_level, previous_tls_version = d.previous_tls_version, tls_version = d.tls_version,
            named_group = %group_name(d.named_group.into()), offered_groups = ?offered, layer = d.layer,
            action = d.action, "quantum downgrade"
        );
        let mut r = self.logger.create_log_record();
        r.set_event_name("epitaxy.security.quantum_downgrade");
        r.set_severity_number(Severity::Warn);
        r.set_severity_text("WARN");
        r.set_timestamp(SystemTime::now());
        r.set_body(AnyValue::from("quantum downgrade"));
        r.add_attributes([
            ("caller", AnyValue::from(d.caller.clone())),
            ("callee", AnyValue::from(d.callee.clone())),
            (
                "previous_kem_level",
                AnyValue::from(i64::from(d.previous_kem_level)),
            ),
            ("kem_level", AnyValue::from(i64::from(d.kem_level))),
            (
                "previous_tls_version",
                AnyValue::from(format!("{:#06x}", d.previous_tls_version)),
            ),
            (
                "tls_version",
                AnyValue::from(format!("{:#06x}", d.tls_version)),
            ),
            (
                "named_group",
                AnyValue::from(group_name(d.named_group.into())),
            ),
            (
                "offered_groups",
                AnyValue::ListAny(Box::new(offered.into_iter().map(AnyValue::from).collect())),
            ),
            ("layer", AnyValue::from(d.layer)),
            ("action", AnyValue::from(d.action)),
        ]);
        self.logger.emit(r);
    }

    /// The Prometheus text format of all counters and histograms.
    pub fn prometheus(&self) -> String {
        let mut rm = ResourceMetrics::default();
        if let Err(e) = self.reader.collect(&mut rm) {
            tracing::warn!(error = %e, "collect metrics");
        }
        let mut out = String::new();
        for m in rm.scope_metrics().flat_map(|s| s.metrics()) {
            let name = m.name().replace('.', "_");
            match m.data() {
                AggregatedMetrics::U64(MetricData::Sum(sum)) => {
                    let name = format!("{name}_total");
                    let _ = writeln!(
                        out,
                        "# HELP {name} {}\n# TYPE {name} counter",
                        m.description()
                    );
                    for dp in sum.data_points() {
                        let _ = writeln!(
                            out,
                            "{name}{{{}}} {}",
                            labels(dp.attributes(), None),
                            dp.value()
                        );
                    }
                }
                AggregatedMetrics::U64(MetricData::Gauge(g)) => {
                    let _ = writeln!(
                        out,
                        "# HELP {name} {}\n# TYPE {name} gauge",
                        m.description()
                    );
                    for dp in g.data_points() {
                        let _ = writeln!(
                            out,
                            "{name}{{{}}} {}",
                            labels(dp.attributes(), None),
                            dp.value()
                        );
                    }
                }
                AggregatedMetrics::U64(MetricData::Histogram(h)) => {
                    let _ = writeln!(
                        out,
                        "# HELP {name} {}\n# TYPE {name} histogram",
                        m.description()
                    );
                    for dp in h.data_points() {
                        let mut cum = 0;
                        for (le, c) in dp.bounds().zip(dp.bucket_counts()) {
                            cum += c;
                            let _ = writeln!(
                                out,
                                "{name}_bucket{{{}}} {cum}",
                                labels(dp.attributes(), Some(&le.to_string()))
                            );
                        }
                        let _ = writeln!(
                            out,
                            "{name}_bucket{{{}}} {}",
                            labels(dp.attributes(), Some("+Inf")),
                            dp.count()
                        );
                        let _ = writeln!(
                            out,
                            "{name}_sum{{{}}} {}",
                            labels(dp.attributes(), None),
                            dp.sum()
                        );
                        let _ = writeln!(
                            out,
                            "{name}_count{{{}}} {}",
                            labels(dp.attributes(), None),
                            dp.count()
                        );
                    }
                }
                _ => {}
            }
        }
        out
    }

    pub fn shutdown(&self) {
        if let Err(e) = self.provider.shutdown() {
            tracing::warn!(error = %e, "metrics shutdown");
        }
        if let Err(e) = self.logs.shutdown() {
            tracing::warn!(error = %e, "logs shutdown");
        }
    }
}

fn labels<'a>(attrs: impl Iterator<Item = &'a KeyValue>, le: Option<&str>) -> String {
    let mut v: Vec<String> = attrs
        .map(|kv| format!("{}=\"{}\"", kv.key, escape(&kv.value)))
        .collect();
    if let Some(le) = le {
        v.push(format!("le=\"{le}\""));
    }
    v.join(",")
}

fn escape(v: &Value) -> String {
    v.as_str()
        .replace('\\', r"\\")
        .replace('"', "\\\"")
        .replace('\n', r"\n")
}

fn workload(f: &FlowCryptoSummary) -> Vec<KeyValue> {
    vec![
        KeyValue::new("namespace", f.workload_namespace.clone()),
        KeyValue::new("workload", f.workload_name.clone()),
        KeyValue::new("cohort", cohort(f.cohort)),
    ]
}

fn cohort(v: i32) -> &'static str {
    match TrafficCohort::try_from(v) {
        Ok(TrafficCohort::Canary) => "canary",
        Ok(TrafficCohort::Baseline) => "baseline",
        _ => "",
    }
}

fn transport(v: i32) -> &'static str {
    match Transport::try_from(v) {
        Ok(Transport::TcpTls) => "tcp_tls",
        Ok(Transport::Quic) => "quic",
        Ok(Transport::Ssh) => "ssh",
        _ => "",
    }
}

fn role(v: i32) -> &'static str {
    match Role::try_from(v) {
        Ok(Role::Client) => "client",
        Ok(Role::Server) => "server",
        _ => "",
    }
}

fn tunnel(v: i32) -> &'static str {
    match Tunnel::try_from(v) {
        Ok(Tunnel::Hbone) => "hbone",
        Ok(Tunnel::Wireguard) => "wireguard",
        _ => "none",
    }
}

fn class_name(v: i32) -> &'static str {
    match v {
        1 => "obsolete_draft",
        2 => "hybrid_mlkem",
        3 => "pure_mlkem",
        _ => "classical",
    }
}

/// The IANA name, or the hex codepoint for a group that the registry does not know.
fn group_name(g: u32) -> String {
    u16::try_from(g)
        .ok()
        .and_then(registry::group)
        .map_or_else(|| format!("{g:#06x}"), |g| g.name.clone())
}

/// Serves `/metrics`, `/healthz` and `/readyz` until `shutdown` turns true.
pub async fn serve(
    listener: tokio::net::TcpListener,
    metrics: Arc<Metrics>,
    ready: watch::Receiver<bool>,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        let stream = tokio::select! {
            s = listener.accept() => match s {
                Ok((s, _)) => s,
                Err(e) => {
                    tracing::warn!(error = %e, "accept on the metrics port");
                    continue;
                }
            },
            _ = shutdown.wait_for(|s| *s) => return,
        };
        let (metrics, ready) = (metrics.clone(), ready.clone());
        tokio::spawn(async move {
            let svc = hyper::service::service_fn(move |req: Request<hyper::body::Incoming>| {
                let (status, body) = match req.uri().path() {
                    "/metrics" => (StatusCode::OK, metrics.prometheus()),
                    "/healthz" if metrics.alive() => (StatusCode::OK, "ok\n".to_owned()),
                    "/healthz" => (
                        StatusCode::SERVICE_UNAVAILABLE,
                        "sensor loop stalled\n".to_owned(),
                    ),
                    "/readyz" if *ready.borrow() && metrics.alive() => {
                        (StatusCode::OK, "ok\n".to_owned())
                    }
                    "/readyz" => (StatusCode::SERVICE_UNAVAILABLE, "not ready\n".to_owned()),
                    _ => (StatusCode::NOT_FOUND, String::new()),
                };
                let mut resp = Response::new(Full::new(Bytes::from(body)));
                *resp.status_mut() = status;
                std::future::ready(Ok::<_, std::convert::Infallible>(resp))
            });
            if let Err(e) = hyper::server::conn::http1::Builder::new()
                .serve_connection(hyper_util::rt::TokioIo::new(stream), svc)
                .await
            {
                tracing::debug!(error = %e, "metrics connection");
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flow::Outcome;

    #[test]
    fn prometheus_text_names_and_labels() {
        let m = Metrics::new("node-a".into());
        let mut f = FlowCryptoSummary {
            workload_namespace: "shop".into(),
            workload_name: "web".into(),
            cohort: TrafficCohort::Canary as i32,
            transport: Transport::TcpTls as i32,
            role: Role::Server as i32,
            tls_version: 0x0304,
            named_group: 0x11ec,
            group_class: 2,
            handshake_success_count: 3,
            psk_resumed_count: 1,
            hello_retry_count: 2,
            ..Default::default()
        };
        m.batch(&CryptoTelemetryBatch {
            flows: vec![f.clone()],
            ..Default::default()
        });
        f.handshake_success_count = 0;
        m.kernel(&[4, 0, 1, 9, 2, 0, 0, 0, 0, 0, 0, 0, 0]);
        m.truncated(1, 2);
        m.dropped("conn_evicted", 7);
        let mut o = crate::window::tests::obs(Outcome::AbortClientAlert);
        o.alert_desc = Some(40);
        m.flow(&Flow {
            obs: o,
            namespace: "shop".into(),
            kind: "Deployment",
            name: "web".into(),
            peer: String::new(),
            address: None,
            cohort: TrafficCohort::Canary,
            tunnel: Tunnel::None,
            policy_namespace: String::new(),
            policy_name: String::new(),
            rollout_generation: 0,
        });
        let text = m.prometheus();
        let line = |prefix: &str, parts: &[&str]| -> String {
            text.lines()
                .find(|l| l.starts_with(prefix) && parts.iter().all(|p| l.contains(p)))
                .unwrap_or_else(|| panic!("{prefix} {parts:?} missing in\n{text}"))
                .to_owned()
        };
        let hs = |psk: &str| {
            line(
                "epitaxy_tls_handshakes_total{",
                &[
                    &format!("psk_resumed=\"{psk}\""),
                    "named_group=\"X25519MLKEM768\"",
                    "group_class=\"hybrid_mlkem\"",
                    "kem_q_level=\"3\"",
                ],
            )
        };
        assert!(hs("true").ends_with(" 1") && hs("false").ends_with(" 2"));
        assert!(
            line(
                "epitaxy_tls_hello_retry_requests_total{",
                &["selected_group=\"X25519MLKEM768\""]
            )
            .ends_with(" 2")
        );
        assert!(
            line(
                "epitaxy_tls_handshake_failures_total{",
                &["outcome=\"abort_client_alert\"", "alert_desc=\"40\""]
            )
            .ends_with(" 1")
        );
        assert!(
            line(
                "epitaxy_probe_ringbuf_dropped_events_total{",
                &["ring=\"events\""]
            )
            .ends_with(" 4")
        );
        assert!(
            line(
                "epitaxy_probe_ringbuf_dropped_events_total{",
                &["ring=\"quic\""]
            )
            .ends_with(" 1")
        );
        assert!(line("epitaxy_probe_parser_events_total{", &["reason=\"desync\""]).ends_with(" 2"));
        assert!(
            line(
                "epitaxy_probe_capture_truncated_total{",
                &["direction=\"s2c\""]
            )
            .ends_with(" 2")
        );
        assert!(line("epitaxy_probe_dropped_total{", &["reason=\"conn_evicted\""]).ends_with(" 7"));
        assert!(line("epitaxy_tls_path_mss_bytes_bucket{", &["le=\"1448\""]).ends_with(" 1"));
        assert!(line("epitaxy_tls_path_mss_bytes_count{", &[]).ends_with(" 1"));
    }
}
