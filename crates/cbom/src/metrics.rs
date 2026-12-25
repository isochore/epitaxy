// SPDX-License-Identifier: Apache-2.0

//! Metrics and the security event that the engine owns, in OTLP and in
//! Prometheus format on port 9090, and the health endpoints.

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::sync::{Arc, LazyLock, OnceLock, Weak};
use std::time::Duration;

use http_body_util::Full;
use hyper::body::Bytes;
use hyper::{Request, Response, StatusCode};
use opentelemetry::logs::{AnyValue, LogRecord, Logger, LoggerProvider, Severity};
use opentelemetry::metrics::{Counter, UpDownCounter};
use opentelemetry::{KeyValue, Value, global};
use opentelemetry_sdk::error::OTelSdkResult;
use opentelemetry_sdk::logs::{SdkLogger, SdkLoggerProvider};
use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData, ResourceMetrics};
use opentelemetry_sdk::metrics::reader::MetricReader;
use opentelemetry_sdk::metrics::{
    InstrumentKind, ManualReader, Pipeline, SdkMeterProvider, Temporality,
};
use tokio::sync::watch;

use crate::model::Downgrade;

fn meter() -> opentelemetry::metrics::Meter {
    // An instrument stays on the meter provider of its first use, and the tests run in parallel.
    #[cfg(test)]
    LazyLock::force(&tests::METRICS);
    global::meter("epitaxy-cbom-engine")
}

static DOWNGRADES: LazyLock<Counter<u64>> = LazyLock::new(|| {
    meter()
        .u64_counter("epitaxy.security.downgrade_anomalies")
        .with_description("Ratchet violations")
        .build()
});
static REJECTED: LazyLock<Counter<u64>> = LazyLock::new(|| {
    meter()
        .u64_counter("epitaxy.cbom.ingest_rejected")
        .with_description("Telemetry that the engine rejected")
        .build()
});
static OFFERS: LazyLock<Counter<u64>> = LazyLock::new(|| {
    meter()
        .u64_counter("epitaxy.cbom.offered_groups")
        .with_description("Offered groups of callers without a verified identity")
        .build()
});
static PUBLICATIONS: LazyLock<Counter<u64>> = LazyLock::new(|| {
    meter()
        .u64_counter("epitaxy.cbom.publications")
        .with_description("Signed CBOM publications")
        .build()
});
static WRITES: LazyLock<Counter<u64>> = LazyLock::new(|| {
    meter()
        .u64_counter("epitaxy.cbom.summary_writes")
        .with_description("WorkloadCryptoSummary status writes")
        .build()
});
static VULNERABLE: LazyLock<UpDownCounter<i64>> = LazyLock::new(|| {
    meter()
        .i64_up_down_counter("epitaxy.cbom.quantum_vulnerable_assets")
        .with_description("Assets at quantum level 0")
        .build()
});
static SUNSET: LazyLock<UpDownCounter<i64>> = LazyLock::new(|| {
    meter()
        .i64_up_down_counter("epitaxy.cbom.sunset_violations")
        .with_description("Workloads whose observed posture matches a confirmed CryptoSunsetRule")
        .build()
});

static ATTESTATIONS: LazyLock<UpDownCounter<i64>> = LazyLock::new(|| {
    meter()
        .i64_up_down_counter("epitaxy.cbom.attestations")
        .with_description("Published CBOM documents by the key of their attestation")
        .build()
});

static LOGGER: OnceLock<SdkLogger> = OnceLock::new();

/// Counts telemetry that crossed the trust boundary and was refused. `source` is `probe`, `otlp`
/// or `cohortfeed`.
pub fn rejected(source: &'static str, reason: &'static str, n: u64) {
    REJECTED.add(
        n,
        &[
            KeyValue::new("source", source),
            KeyValue::new("reason", reason),
        ],
    );
}

pub fn offered(namespace: &str, workload: &str, class: &'static str) {
    OFFERS.add(
        1,
        &[
            KeyValue::new("namespace", namespace.to_owned()),
            KeyValue::new("workload", workload.to_owned()),
            KeyValue::new("group_class", class),
        ],
    );
}

pub fn publication(result: &'static str) {
    PUBLICATIONS.add(1, &[KeyValue::new("result", result)]);
}

pub fn summary_write(result: &'static str) {
    WRITES.add(1, &[KeyValue::new("result", result)]);
}

/// The ratchet event: counter `epitaxy.security.downgrade_anomalies` and the
/// OTLP log record `epitaxy.security.quantum_downgrade`.
pub fn downgrade(d: &Downgrade, layer: &'static str) {
    DOWNGRADES.add(
        1,
        &[
            KeyValue::new("namespace", d.namespace.clone()),
            KeyValue::new("caller", d.caller.clone()),
            KeyValue::new("callee", d.callee.clone()),
            KeyValue::new("layer", layer),
            KeyValue::new("action", d.action.clone()),
        ],
    );
    let group = registry::group(d.named_group)
        .map_or_else(|| format!("0x{:04X}", d.named_group), |g| g.name.clone());
    tracing::warn!(
        event.name = "epitaxy.security.quantum_downgrade",
        caller = %d.caller, callee = %d.callee,
        previous_kem_level = d.previous.kem, kem_level = d.current.kem,
        previous_tls_version = d.previous.tls, tls_version = d.current.tls,
        named_group = %group, layer, action = %d.action,
        "quantum downgrade on an authenticated edge"
    );
    if let Some(l) = LOGGER.get() {
        let mut r = l.create_log_record();
        r.set_event_name("epitaxy.security.quantum_downgrade");
        r.set_severity_number(Severity::Warn);
        r.set_body(AnyValue::from("quantum downgrade on an authenticated edge"));
        r.add_attribute("caller", d.caller.clone());
        r.add_attribute("callee", d.callee.clone());
        r.add_attribute("previous_kem_level", i64::from(d.previous.kem));
        r.add_attribute("kem_level", i64::from(d.current.kem));
        r.add_attribute("previous_tls_version", i64::from(d.previous.tls));
        r.add_attribute("tls_version", i64::from(d.current.tls));
        r.add_attribute("named_group", group);
        // The Envoy access log has no offered groups, so the list is empty.
        r.add_attribute("offered_groups", AnyValue::ListAny(Box::default()));
        r.add_attribute("layer", layer);
        r.add_attribute("action", d.action.clone());
        l.emit(r);
    }
}

/// An UpDownCounter that holds the latest totals: each call adds the change per attribute set.
#[derive(Default)]
pub struct Totals(HashMap<Vec<(&'static str, String)>, i64>);

impl Totals {
    fn set(&mut self, c: &UpDownCounter<i64>, next: BTreeMap<Vec<(&'static str, String)>, i64>) {
        for (attrs, v) in &next {
            let old = self.0.get(attrs);
            // Also a first 0: a reader waits for `attestations` of the other keys to be 0.
            if old != Some(v) {
                c.add(v - old.unwrap_or(&0), &kv(attrs));
            }
        }
        for (attrs, old) in &self.0 {
            if !next.contains_key(attrs) && *old != 0 {
                c.add(-old, &kv(attrs));
            }
        }
        self.0 = next.into_iter().collect();
    }

    pub fn vulnerable(&mut self, next: BTreeMap<Vec<(&'static str, String)>, i64>) {
        self.set(&VULNERABLE, next);
    }

    pub fn sunset(&mut self, next: BTreeMap<Vec<(&'static str, String)>, i64>) {
        self.set(&SUNSET, next);
    }

    /// Documents with an attestation of the current signing key, and the others.
    pub fn attestations(&mut self, current: usize, other: usize) {
        let point = |key: &str, n: usize| (vec![("signing_key", key.to_owned())], n as i64);
        self.set(
            &ATTESTATIONS,
            BTreeMap::from([point("current", current), point("other", other)]),
        );
    }
}

fn kv(attrs: &[(&'static str, String)]) -> Vec<KeyValue> {
    attrs
        .iter()
        .map(|(k, v)| KeyValue::new(*k, v.clone()))
        .collect()
}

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
    reader: Arc<ManualReader>,
    provider: SdkMeterProvider,
    logs: SdkLoggerProvider,
}

impl Metrics {
    /// Installs the meter and logger providers. OTLP export starts when the standard variable
    /// `OTEL_EXPORTER_OTLP_ENDPOINT` is set.
    pub fn install() -> Self {
        let reader = Arc::new(ManualReader::builder().build());
        let mut b = SdkMeterProvider::builder().with_reader(Shared(reader.clone()));
        let mut lb = SdkLoggerProvider::builder();
        if std::env::var_os("OTEL_EXPORTER_OTLP_ENDPOINT").is_some() {
            match opentelemetry_otlp::MetricExporter::builder().with_tonic().build() {
                Ok(e) => {
                    b = b.with_reader(
                        opentelemetry_sdk::metrics::periodic_reader_with_async_runtime::PeriodicReader::builder(e, opentelemetry_sdk::runtime::Tokio).build(),
                    )
                }
                Err(e) => tracing::error!(error = %e, "OTLP metric exporter"),
            }
            match opentelemetry_otlp::LogExporter::builder().with_tonic().build() {
                Ok(e) => {
                    lb = lb.with_log_processor(
                        opentelemetry_sdk::logs::log_processor_with_async_runtime::BatchLogProcessor::builder(e, opentelemetry_sdk::runtime::Tokio).build(),
                    )
                }
                Err(e) => tracing::error!(error = %e, "OTLP log exporter"),
            }
        }
        let provider = b.build();
        global::set_meter_provider(provider.clone());
        let logs = lb.build();
        let _ = LOGGER.set(logs.logger("epitaxy-cbom-engine"));
        Self {
            reader,
            provider,
            logs,
        }
    }

    /// The Prometheus text format: counters and up-down counters.
    pub fn prometheus(&self) -> String {
        let mut rm = ResourceMetrics::default();
        if let Err(e) = self.reader.collect(&mut rm) {
            tracing::warn!(error = %e, "collect metrics");
        }
        let mut out = String::new();
        for m in rm.scope_metrics().flat_map(|s| s.metrics()) {
            let base = m.name().replace('.', "_");
            let points: Vec<(String, String)> = match m.data() {
                AggregatedMetrics::U64(MetricData::Sum(s)) => s
                    .data_points()
                    .map(|d| (labels(d.attributes()), d.value().to_string()))
                    .collect(),
                AggregatedMetrics::I64(MetricData::Sum(s)) => s
                    .data_points()
                    .map(|d| (labels(d.attributes()), d.value().to_string()))
                    .collect(),
                _ => continue,
            };
            let (name, kind) = match m.data() {
                AggregatedMetrics::U64(_) => (format!("{base}_total"), "counter"),
                _ => (base, "gauge"),
            };
            let _ = writeln!(
                out,
                "# HELP {name} {}\n# TYPE {name} {kind}",
                m.description()
            );
            for (l, v) in points {
                let _ = writeln!(out, "{name}{{{l}}} {v}");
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

fn labels<'a>(attrs: impl Iterator<Item = &'a KeyValue>) -> String {
    let mut l: Vec<String> = attrs
        .map(|kv| format!("{}=\"{}\"", kv.key, escape(&kv.value)))
        .collect();
    // The SDK gives the attributes of a point in no fixed order.
    l.sort();
    l.join(",")
}

fn escape(v: &Value) -> String {
    v.as_str()
        .replace('\\', r"\\")
        .replace('"', "\\\"")
        .replace('\n', r"\n")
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
                    "/healthz" => (StatusCode::OK, "ok\n".to_owned()),
                    "/readyz" if *ready.borrow() => (StatusCode::OK, "ok\n".to_owned()),
                    "/readyz" => (
                        StatusCode::SERVICE_UNAVAILABLE,
                        "not the leader\n".to_owned(),
                    ),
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
    use crate::model::Mark;

    pub(super) static METRICS: LazyLock<Metrics> = LazyLock::new(Metrics::install);

    #[test]
    fn prometheus_format_and_totals() {
        let m = &*METRICS;
        let d = Downgrade {
            namespace: "shop".into(),
            caller: "spiffe://c/ns/a/sa/b".into(),
            callee: "spiffe://c/ns/x/sa/y".into(),
            previous: Mark {
                kem: 3,
                sig: None,
                tls: 0x0304,
            },
            current: Mark {
                kem: 0,
                sig: None,
                tls: 0x0304,
            },
            named_group: 0x001D,
            action: "AuditAndAlert".into(),
        };
        downgrade(&d, "proxy");
        let mut t = Totals::default();
        let key = vec![
            ("namespace", "shop".to_owned()),
            ("rule", "metrics-test".to_owned()),
            ("action", "Warn".to_owned()),
        ];
        t.sunset(BTreeMap::from([(key.clone(), 3)]));
        t.sunset(BTreeMap::from([(key, 1)]));
        let text = m.prometheus();
        let line = text
            .lines()
            .find(|l| {
                l.starts_with("epitaxy_security_downgrade_anomalies_total{")
                    && l.contains(r#"caller="spiffe://c/ns/a/sa/b""#)
            })
            .unwrap();
        for l in [r#"layer="proxy""#, r#"action="AuditAndAlert""#] {
            assert!(line.contains(l), "{line}");
        }
        assert!(
            text.contains("# TYPE epitaxy_cbom_sunset_violations gauge"),
            "{text}"
        );
        let violations = |text: &str, n: &str| {
            text.lines().any(|l| {
                l.starts_with("epitaxy_cbom_sunset_violations{")
                    && l.contains(r#"rule="metrics-test""#)
                    && l.ends_with(n)
            })
        };
        assert!(violations(&text, " 1"), "{text}");
        t.sunset(BTreeMap::new());
        let text = m.prometheus();
        assert!(violations(&text, " 0"), "{text}");
        let zero = vec![("rule", "metrics-zero".to_owned())];
        t.sunset(BTreeMap::from([(zero, 0)]));
        let text = m.prometheus();
        assert!(
            text.contains(r#"epitaxy_cbom_sunset_violations{rule="metrics-zero"} 0"#),
            "{text}"
        );
    }
}
