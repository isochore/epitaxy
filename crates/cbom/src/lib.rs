// SPDX-License-Identifier: Apache-2.0

//! epitaxy-cbom-engine: telemetry ingest, the posture model, CycloneDX 1.7
//! synthesis, `WorkloadCryptoSummary` status, signed OCI publication and the cohort feed.

pub mod cbom;
pub mod engine;
pub mod grpc;
pub mod k8s;
pub mod leader;
pub mod metrics;
pub mod model;
pub mod oci;
pub mod slices;
pub mod status;

use std::time::Duration;

/// RFC 3339 in UTC with whole seconds, for example `2026-12-20T09:00:00Z`.
pub fn rfc3339(secs: i64) -> String {
    let t =
        time::OffsetDateTime::from_unix_timestamp(secs).unwrap_or(time::OffsetDateTime::UNIX_EPOCH);
    t.format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}

/// Unix seconds of an RFC 3339 time.
pub fn parse_rfc3339(s: &str) -> Option<u64> {
    let t = time::OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339).ok()?;
    u64::try_from(t.unix_timestamp()).ok()
}

/// Parses durations of the form `500ms`, `60s`, `10m` or `24h`.
pub fn parse_duration(s: &str) -> Result<Duration, String> {
    let split = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let (n, unit) = s.split_at(split);
    let n: u64 = n
        .parse()
        .map_err(|_| format!("duration {s:?} has no number"))?;
    Ok(match unit {
        "ms" => Duration::from_millis(n),
        "s" => Duration::from_secs(n),
        "m" => Duration::from_secs(n * 60),
        "h" => Duration::from_secs(n * 3600),
        _ => return Err(format!("duration {s:?} needs the unit ms, s, m or h")),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats() {
        assert_eq!(rfc3339(1_797_757_200), "2026-12-20T09:00:00Z");
        assert_eq!(parse_duration("10m"), Ok(Duration::from_secs(600)));
        assert_eq!(parse_duration("500ms"), Ok(Duration::from_millis(500)));
        assert!(parse_duration("10").is_err());
        assert!(parse_duration("m").is_err());
    }
}
