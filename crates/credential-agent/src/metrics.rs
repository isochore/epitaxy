// SPDX-License-Identifier: Apache-2.0

//! Metrics that the agent owns, in OTLP and in Prometheus format on port 9090, and
//! the health endpoints.

use std::fmt::Write as _;
use std::sync::{Arc, LazyLock, Weak};
use std::time::Duration;

use http_body_util::Full;
use hyper::body::Bytes;
use hyper::{Request, Response, StatusCode};
use opentelemetry::metrics::Counter;
use opentelemetry::{KeyValue, Value, global};
use opentelemetry_sdk::error::OTelSdkResult;
use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData, ResourceMetrics};
use opentelemetry_sdk::metrics::reader::MetricReader;
use opentelemetry_sdk::metrics::{
    InstrumentKind, ManualReader, Pipeline, SdkMeterProvider, Temporality,
};
use proto::agility::v1::MigrationStage;
use tokio::sync::watch;

use crate::agent::PolicyKey;

static TRIPS: LazyLock<Counter<u64>> = LazyLock::new(|| {
    global::meter("epitaxy-credential-agent")
        .u64_counter("epitaxy.rollout.circuit_breaker_trips")
        .with_description("Circuit breaker trips")
        .build()
});

/// The `stage` attribute uses the `CryptoMigrationPolicy` stage names.
fn stage_name(s: MigrationStage) -> &'static str {
    match s {
        MigrationStage::Observe => "Observe",
        MigrationStage::Preflight => "PreFlight",
        MigrationStage::HybridCanary => "HybridCanary",
        MigrationStage::HybridEnforced => "HybridEnforced",
        MigrationStage::TrustSync => "TrustSync",
        MigrationStage::PurePqcCanary => "PurePQCCanary",
        MigrationStage::PurePqcEnforced => "PurePQCEnforced",
        MigrationStage::RolledBack => "RolledBack",
        MigrationStage::Unspecified => "",
    }
}

pub fn local_trip(key: &PolicyKey, stage: MigrationStage) {
    TRIPS.add(
        1,
        &[
            KeyValue::new("namespace", key.namespace.clone()),
            KeyValue::new("policy", key.name.clone()),
            KeyValue::new("stage", stage_name(stage)),
            KeyValue::new("tier", "local"),
            KeyValue::new("trigger_reason", "LocalFuse"),
        ],
    );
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
}

impl Metrics {
    /// Installs the global meter provider. OTLP export starts when the standard variable
    /// `OTEL_EXPORTER_OTLP_ENDPOINT` is set.
    pub fn install() -> Self {
        let reader = Arc::new(ManualReader::builder().build());
        let mut b = SdkMeterProvider::builder().with_reader(Shared(reader.clone()));
        if std::env::var_os("OTEL_EXPORTER_OTLP_ENDPOINT").is_some() {
            match opentelemetry_otlp::MetricExporter::builder()
                .with_tonic()
                .build()
            {
                Ok(e) => {
                    let r = opentelemetry_sdk::metrics::periodic_reader_with_async_runtime::PeriodicReader::builder(
                        e,
                        opentelemetry_sdk::runtime::Tokio,
                    )
                    .build();
                    b = b.with_reader(r);
                }
                Err(e) => tracing::error!(error = %e, "OTLP metric exporter"),
            }
        }
        let provider = b.build();
        global::set_meter_provider(provider.clone());
        Self { reader, provider }
    }

    /// The Prometheus text format of all sums.
    pub fn prometheus(&self) -> String {
        let mut rm = ResourceMetrics::default();
        if let Err(e) = self.reader.collect(&mut rm) {
            tracing::warn!(error = %e, "collect metrics");
        }
        let mut out = String::new();
        for m in rm.scope_metrics().flat_map(|s| s.metrics()) {
            let AggregatedMetrics::U64(MetricData::Sum(sum)) = m.data() else {
                continue;
            };
            let name = format!("{}_total", m.name().replace('.', "_"));
            let _ = writeln!(
                out,
                "# HELP {name} {}\n# TYPE {name} counter",
                m.description()
            );
            for dp in sum.data_points() {
                let labels: Vec<String> = dp
                    .attributes()
                    .map(|kv| format!("{}=\"{}\"", kv.key, escape(&kv.value)))
                    .collect();
                let _ = writeln!(out, "{name}{{{}}} {}", labels.join(","), dp.value());
            }
        }
        out
    }

    pub fn shutdown(&self) {
        if let Err(e) = self.provider.shutdown() {
            tracing::warn!(error = %e, "metrics shutdown");
        }
    }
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
                    "/readyz" => (StatusCode::SERVICE_UNAVAILABLE, "not ready\n".to_owned()),
                    _ => (StatusCode::NOT_FOUND, String::new()),
                };
                let mut resp = Response::new(Full::new(Bytes::from(body)));
                *resp.status_mut() = status;
                std::future::ready(Ok::<_, std::convert::Infallible>(resp))
            });
            let io = hyper_util::rt::TokioIo::new(stream);
            if let Err(e) = hyper::server::conn::http1::Builder::new()
                .serve_connection(io, svc)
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

    #[tokio::test]
    async fn local_trips_in_prometheus_format() {
        let m = Metrics::install();
        local_trip(
            &PolicyKey::new("shop", "web").unwrap(),
            MigrationStage::HybridCanary,
        );
        let text = m.prometheus();
        assert!(
            text.contains("# TYPE epitaxy_rollout_circuit_breaker_trips_total counter"),
            "{text}"
        );
        let line = text
            .lines()
            .find(|l| l.starts_with("epitaxy_rollout_circuit_breaker_trips_total{"))
            .unwrap();
        for label in [
            r#"namespace="shop""#,
            r#"policy="web""#,
            r#"stage="HybridCanary""#,
            r#"tier="local""#,
            r#"trigger_reason="LocalFuse""#,
        ] {
            assert!(line.contains(label), "{line}");
        }
        assert!(line.ends_with(" 1"), "{line}");
        assert_eq!(escape(&Value::from("a\"b\\c")), r#"a\"b\\c"#);
    }
}
