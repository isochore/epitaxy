// SPDX-License-Identifier: Apache-2.0

//! `WorkloadCryptoSummary` status with the PreFlight evidence of the operator, and the write
//! policy.
//!
//! Write policy. The engine applies the status with server-side apply, field manager
//! `valence-cbom-engine`, at most once per `--summary-interval` (60 s) per workload, and only
//! when a field other than `observedAt` and `callerEvidence.until` changed. These two alone are
//! refreshed at most every ten intervals. A new publication (`latestCbomDigest`), a raised ratchet mark
//! (`pendingRatchetMarks`) and a new caller in `callerEvidence` are written at once: a crash must
//! not lose them. All writes share one
//! rate limit (`--summary-qps`), so a new leader with many workloads spreads its first writes. The
//! urgent writes go first.

use std::collections::HashMap;
use std::hash::{DefaultHasher, Hash, Hasher};

use proto::agility::v1::{KernelGuardSelfTest, Role, Transport, Tunnel};
use serde_json::{Value, json};

use crate::cbom::{Entry, Snapshot, entries_id};
use crate::model::{
    CallerEvidence, CallerKey, EdgeKey, Evidence, Mark, Model, Peers, Secs, WorkloadKey,
};

/// The status stays below this size, so the object stays under 8 KiB and the API server watch cache stays small.
pub const MAX_STATUS_BYTES: usize = 7 * 1024;
const MAX_NODES: usize = 64;

/// `n` per `scale` of `d`, rounded half up. 0 without a denominator.
pub fn ratio(n: u64, d: u64, scale: u64) -> i64 {
    if d == 0 {
        return 0;
    }
    let v = (u128::from(n) * u128::from(scale) + u128::from(d) / 2) / u128::from(d);
    i64::try_from(v.min(i32::MAX as u128)).unwrap_or(i64::from(i32::MAX))
}

fn clamp(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

/// The status of a workload. `published` is (`latestCbomDigest`, `latestCbomOciUri`).
pub fn status(
    m: &Model,
    s: &Snapshot,
    e: &Evidence,
    published: Option<&(String, String)>,
    last: Secs,
) -> Value {
    let mut st = serde_json::Map::new();
    st.insert(
        "minObservedKemQuantumLevel".into(),
        s.min_kem_level().into(),
    );
    st.insert(
        "minObservedSignatureQuantumLevel".into(),
        s.signature_level().into(),
    );
    if let Some(level) = s.outbound_kem_level() {
        st.insert("minOutboundKemQuantumLevel".into(), level.into());
    }
    let mut put = |k: &str, v: Value| {
        let zero =
            matches!(&v, Value::Number(n) if n.as_u64() == Some(0)) || v == Value::Bool(false);
        if !zero {
            st.insert(k.into(), v);
        }
    };
    put("minObservedPathMssBytes", e.mss_min.into());
    put(
        "pskResumptionRatioBps",
        ratio(e.psk, e.handshakes, 10_000).into(),
    );
    put(
        "pskKeResumptionRatioBps",
        ratio(e.psk_ke, e.handshakes, 10_000).into(),
    );
    let draft = s.entries.iter().any(|x| x.1.group_class() as i32 == 1);
    put("obsoleteDraftGroupsObserved", (e.obsolete || draft).into());
    let quic = s
        .entries
        .iter()
        .any(|x| x.1.transport == Transport::Quic && x.1.role == Role::Server);
    put("hasQuicListener", (e.quic_listener || quic).into());
    put("pathMssP1Bytes", e.mss_p1.into());
    put(
        "handshakeRetransPerMille",
        ratio(e.retrans, e.handshakes, 1_000).into(),
    );
    put("quicServerHandshakes", clamp(e.quic_handshakes).into());
    put("quicRetries", clamp(e.quic_retries).into());
    if e.by_class.iter().any(|&c| c > 0) {
        let mut c = serde_json::Map::new();
        for (name, v) in ["classical", "obsoleteDraft", "hybridMLKEM", "pureMLKEM"]
            .iter()
            .zip(e.by_class)
        {
            if v > 0 {
                c.insert((*name).into(), clamp(v).into());
            }
        }
        st.insert("handshakesByGroupClass".into(), Value::Object(c));
    }
    if e.handshakes > 0 {
        st.insert(
            "handshakesWithoutHybridOffer".into(),
            clamp(e.no_offer).into(),
        );
    }
    let nodes = m.cluster.workload_nodes(&s.key);
    if !nodes.is_empty() {
        let (mut passed, mut failed, mut unreported) = (0, Vec::new(), Vec::new());
        for n in &nodes {
            match m.cluster.guard.get(n) {
                Some(KernelGuardSelfTest::Passed) => passed += 1,
                Some(KernelGuardSelfTest::Failed) => failed.push(n.clone()),
                _ => unreported.push(n.clone()),
            }
        }
        failed.truncate(MAX_NODES);
        unreported.truncate(MAX_NODES);
        let mut kg = json!({ "passedNodes": passed });
        if !failed.is_empty() {
            kg["failedNodes"] = json!(failed);
        }
        if !unreported.is_empty() {
            kg["unreportedNodes"] = json!(unreported);
        }
        st.insert("kernelGuard".into(), kg);
    }
    let mut tunnels = Vec::new();
    for (t, name) in [(Tunnel::Hbone, "HBONE"), (Tunnel::Wireguard, "WireGuard")] {
        let edges: Vec<_> = s.entries.iter().filter(|x| x.1.tunnel == t).collect();
        if !edges.is_empty() {
            // WireGuard uses Curve25519: KEM level 0 whatever runs inside.
            let level = if t == Tunnel::Hbone {
                edges.iter().map(|x| x.1.kem_level()).min().unwrap_or(0)
            } else {
                0
            };
            tunnels.push(json!({"type": name, "kemQuantumLevel": level, "edges": edges.len()}));
        }
    }
    if !tunnels.is_empty() {
        st.insert("tunnels".into(), tunnels.into());
    }
    if !e.legacy.is_empty() {
        let callers: Vec<Value> = e
            .legacy
            .iter()
            .map(|((id, g, v), (n, no_offer))| {
                let mut c = json!({"identity": id, "namedGroup": g, "tlsVersion": v, "handshakes": clamp(*n)});
                if *no_offer > 0 {
                    c["withoutHybridOffer"] = clamp(*no_offer).into();
                }
                c
            })
            .collect();
        st.insert("topBlockingLegacyCallers".into(), callers.into());
    }
    if let Some(w) = m.workloads.get(&s.key) {
        if !w.destinations.is_empty() {
            let destinations = peers_json(&w.destinations);
            st.insert("topClassicalDestinations".into(), destinations);
        }
        if w.evidence.since > 0 {
            let period = m.limits.evidence_period;
            let mut e = evidence_json(&w.evidence, period);
            // Only a policy reads it, and it changes all the time.
            if w.evidence.until > 0 && m.cluster.workload_policy(&s.key).is_some() {
                e["until"] = time(w.evidence.until);
            }
            st.insert("callerEvidence".into(), e);
        }
        if !w.pending_marks.is_empty() {
            let marks = w.pending_marks.iter();
            let marks: Vec<Value> = marks.map(|(k, (m, _))| mark_json(k, m)).collect();
            st.insert("pendingRatchetMarks".into(), marks.into());
        }
    }
    if let Some(v) = last_seen_json(m, s) {
        st.insert("postureLastSeen".into(), v);
    }
    if let Some((digest, uri)) = published {
        st.insert("latestCbomDigest".into(), digest.clone().into());
        st.insert("latestCbomOciUri".into(), uri.clone().into());
    }
    if last > 0 {
        st.insert("observedAt".into(), time(last));
    }
    let mut st = Value::Object(st);
    bound(&mut st);
    st
}

fn time(t: Secs) -> Value {
    crate::rfc3339(i64::try_from(t).unwrap_or(0)).into()
}

fn peers_json(peers: &Peers) -> Value {
    let peer = |((id, group, tls), (n, last)): (&CallerKey, (u64, Secs))| json!({"identity": id, "namedGroup": group, "tlsVersion": tls, "handshakes": clamp(n), "lastSeen": time(last)});
    peers.top().into_iter().map(peer).collect()
}

/// Reads a list of `peers_json` back.
pub fn peers(list: &Value) -> Vec<(CallerKey, (u64, Secs))> {
    let code = |v: &Value| v.as_u64().and_then(|n| u16::try_from(n).ok());
    let entries = list.as_array().into_iter().flatten();
    entries
        .filter_map(|v| {
            let id = v["identity"].as_str()?.to_owned();
            let k = (id, code(&v["namedGroup"])?, code(&v["tlsVersion"])?);
            Some((k, (v["handshakes"].as_u64()?, seconds(&v["lastSeen"])?)))
        })
        .collect()
}

/// `postureLastSeen` divides the lifetime of a posture into this number of steps.
const STEPS: u64 = 32;
const STEP_CHARS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// The time of the last handshake of each posture, rounded down to a step. The value of an idle
/// workload does not change, and a second rounding gives the same time.
fn last_seen_json(m: &Model, s: &Snapshot) -> Option<Value> {
    let step = (m.limits.edge_ttl / STEPS).max(1);
    let seen = m.last_seen(&s.key, &s.entries);
    let first = seen.iter().min()? / step;
    let steps = seen.iter().map(|t| {
        let n = usize::try_from(t / step - first).unwrap_or(usize::MAX);
        char::from(STEP_CHARS[n.min(STEP_CHARS.len() - 1)])
    });
    Some(json!({
        "postures": entries_id(&s.entries),
        "since": time(first * step),
        "stepSeconds": step,
        "steps": steps.collect::<String>(),
    }))
}

/// Reads `postureLastSeen` back for the sorted entries of a document. Empty when the status
/// describes other postures, because one changed after the publication.
pub fn last_seen(v: &Value, entries: &[Entry]) -> Vec<Secs> {
    let (since, step) = (seconds(&v["since"]), v["stepSeconds"].as_u64());
    let (Some(since), Some(step), Some(steps)) = (since, step, v["steps"].as_str()) else {
        return Vec::new();
    };
    if v["postures"] != entries_id(entries) {
        return Vec::new();
    }
    let index = |c| STEP_CHARS.iter().position(|x| *x == c).unwrap_or(0) as u64;
    let time = |c| since.saturating_add(step.saturating_mul(index(c)));
    steps.bytes().map(time).collect()
}

fn seconds(v: &Value) -> Option<Secs> {
    crate::parse_rfc3339(v.as_str()?)
}

fn evidence_json(e: &CallerEvidence, period: Secs) -> Value {
    let mut v = json!({"since": time(e.since), "periodSeconds": period});
    if !e.callers.is_empty() {
        v["callers"] = peers_json(&e.callers);
    }
    if e.omitted > 0 {
        v["omittedLastSeen"] = time(e.omitted);
    }
    if e.gap > 0 {
        v["lastGap"] = time(e.gap);
    }
    if !e.unobserved.is_empty() {
        v["unobservedNodes"] = json!(e.unobserved[..e.unobserved.len().min(MAX_NODES)]);
    }
    v
}

/// Reads `callerEvidence` back. `complete` is false when no engine watched for some time. Then, and
/// when a node was silent, the evidence starts again at `now`. The callers of the status still count.
pub fn evidence(status: &Value, complete: bool, now: Secs) -> Option<CallerEvidence> {
    let v = &status["callerEvidence"];
    let since = seconds(&v["since"])?;
    // The previous engine forgot what is older than its own period.
    let kept = now.saturating_sub(v["periodSeconds"].as_u64()?);
    let mut e = CallerEvidence {
        since: since.max(kept),
        omitted: seconds(&v["omittedLastSeen"]).unwrap_or(0),
        gap: seconds(&v["lastGap"]).unwrap_or(0),
        ..CallerEvidence::default()
    };
    if !complete || v["unobservedNodes"].is_array() {
        e.restart(now);
    }
    for (k, (handshakes, last)) in peers(&v["callers"]) {
        e.callers.add(k, handshakes, last);
    }
    Some(e)
}

fn mark_json(k: &EdgeKey, m: &Mark) -> Value {
    let role = if k.role == Role::Server {
        "server"
    } else {
        "client"
    };
    let mut v = json!({
        "peer": k.peer, "role": role, "kemQuantumLevel": m.kem, "tlsVersion": m.tls,
    });
    if let Some(sig) = m.sig {
        v["signatureQuantumLevel"] = sig.into();
    }
    v
}

/// Reads `pendingRatchetMarks` back. Only proxy access logs raise marks, so the transport is
/// always TLS over TCP.
pub fn pending_marks(status: &Value) -> Vec<(EdgeKey, Mark)> {
    let level = |v: &Value| v.as_u64().and_then(|n| u8::try_from(n).ok());
    let marks = status["pendingRatchetMarks"]
        .as_array()
        .into_iter()
        .flatten();
    marks
        .filter_map(|v| {
            let k = EdgeKey {
                peer: v["peer"].as_str()?.to_owned(),
                role: match v["role"].as_str()? {
                    "server" => Role::Server,
                    _ => Role::Client,
                },
                transport: Transport::TcpTls,
                hbone: false,
            };
            let m = Mark {
                kem: level(&v["kemQuantumLevel"])?,
                sig: level(&v["signatureQuantumLevel"]),
                tls: v["tlsVersion"]
                    .as_u64()
                    .and_then(|n| u16::try_from(n).ok())?,
            };
            Some((k, m))
        })
        .collect()
}

/// Drops node names, then destinations, times and callers, until the status fits. Ratchet marks
/// stay.
/// `callerEvidence` records that a caller is missing. One node name stays in each list, because a
/// list with one node blocks the same check as a full one.
fn bound(st: &mut Value) {
    let size = |st: &Value| serde_json::to_vec(st).map_or(0, |b| b.len());
    for (path, keep) in [
        ("/kernelGuard/unreportedNodes", 1),
        ("/kernelGuard/failedNodes", 1),
        ("/callerEvidence/unobservedNodes", 1),
        ("/topClassicalDestinations", 0),
        ("/topBlockingLegacyCallers", 0),
    ] {
        while size(st) > MAX_STATUS_BYTES {
            match st.pointer_mut(path).and_then(Value::as_array_mut) {
                Some(a) if a.len() > keep => {
                    a.pop();
                }
                _ => break,
            }
        }
    }
    if size(st) > MAX_STATUS_BYTES
        && let Some(o) = st.as_object_mut()
    {
        o.remove("postureLastSeen");
    }
    while size(st) > MAX_STATUS_BYTES {
        let callers = st.pointer_mut("/callerEvidence/callers");
        let Some(c) = callers.and_then(Value::as_array_mut).and_then(Vec::pop) else {
            break;
        };
        let e = &mut st["callerEvidence"];
        let omitted = seconds(&e["omittedLastSeen"]).max(seconds(&c["lastSeen"]));
        e["omittedLastSeen"] = omitted.map(time).into();
    }
}

/// The apply body of the object with its spec and owner, without status.
pub fn object(
    key: &WorkloadKey,
    namespace: &str,
    owner: Option<(String, String, String, String)>,
) -> Value {
    let group = match key.kind.as_str() {
        "Deployment" | "StatefulSet" | "DaemonSet" => "apps",
        "Job" | "CronJob" => "batch",
        _ => "",
    };
    let mut o = json!({
        "apiVersion": "valence.isochore.github.io/v1alpha1",
        "kind": "WorkloadCryptoSummary",
        "metadata": {"name": key.summary_name(), "namespace": namespace},
        "spec": {"workloadRef": {"kind": key.kind, "name": key.name}},
    });
    if !group.is_empty() {
        o["spec"]["workloadRef"]["group"] = group.into();
    }
    if let Some((api_version, kind, name, uid)) = owner {
        o["metadata"]["ownerReferences"] =
            json!([{"apiVersion": api_version, "kind": kind, "name": name, "uid": uid}]);
    }
    o
}

/// Decides which statuses to write. It keeps hashes, not the statuses, to save memory.
#[derive(Default)]
pub struct WritePolicy {
    written: HashMap<WorkloadKey, Written>,
}

struct Written {
    at: Secs,
    /// The fields that a crash must not lose: a change is written at once.
    urgent: u64,
    /// Every field except `observedAt`.
    content: u64,
    all: u64,
}

impl Written {
    fn of(st: &Value, at: Secs) -> Self {
        let hash = |v: &str| {
            let mut h = DefaultHasher::new();
            v.hash(&mut h);
            h.finish()
        };
        let e = &st["callerEvidence"];
        // Many callers take turns in a full list. That alone does not make a write urgent.
        // A probe that loses events all the time starts the evidence again with each window, so the
        // start has a resolution of one minute here.
        let evidence = json!([
            e["since"].as_str().and_then(|s| s.get(..16)),
            e["callers"].as_array().map(Vec::len),
            e["omittedLastSeen"].is_string(),
            e["unobservedNodes"].is_array(),
        ]);
        let urgent = [
            &st["latestCbomDigest"],
            &st["pendingRatchetMarks"],
            &evidence,
        ];
        let mut content = st.clone();
        if let Some(o) = content.as_object_mut() {
            o.remove("observedAt");
        }
        if let Some(e) = content
            .get_mut("callerEvidence")
            .and_then(Value::as_object_mut)
        {
            e.remove("until");
        }
        Self {
            at,
            urgent: hash(&json!(urgent).to_string()),
            content: hash(&content.to_string()),
            all: hash(&st.to_string()),
        }
    }
}

impl WritePolicy {
    /// True when `st` should be written now. See the module documentation.
    pub fn due(&self, key: &WorkloadKey, st: &Value, now: Secs, interval: Secs) -> bool {
        let Some(old) = self.written.get(key) else {
            return true;
        };
        let new = Written::of(st, now);
        let elapsed = now.saturating_sub(old.at);
        new.urgent != old.urgent
            || (elapsed >= interval && new.content != old.content)
            || (elapsed >= interval * 10 && new.all != old.all)
    }

    pub fn written(&mut self, key: &WorkloadKey, st: &Value, now: Secs) {
        self.written.insert(key.clone(), Written::of(st, now));
    }

    /// A write failed. It stays due, and it goes behind the summaries that wait longer.
    pub fn failed(&mut self, key: &WorkloadKey, now: Secs) {
        let none = Written {
            at: now,
            urgent: 0,
            content: 0,
            all: 0,
        };
        self.written.insert(key.clone(), none);
    }

    /// The time of the last write or attempt, or 0.
    pub fn written_at(&self, key: &WorkloadKey) -> Secs {
        self.written.get(key).map_or(0, |w| w.at)
    }

    pub fn forget(&mut self, keep: impl Fn(&WorkloadKey) -> bool) {
        self.written.retain(|k, _| keep(k));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Limits, Posture};

    #[test]
    fn ratio_edges() {
        assert_eq!(ratio(0, 0, 1000), 0);
        assert_eq!(ratio(1, 3, 1000), 333);
        assert_eq!(ratio(1, 2000, 1000), 1, "0.5 rounds up");
        assert_eq!(ratio(1, 2001, 1000), 0);
        assert_eq!(
            ratio(20, 1000, 1000),
            20,
            "the operator default of round(1000 x 0.02)"
        );
        assert_eq!(ratio(u64::MAX, 1, 1000), i64::from(i32::MAX));
        assert_eq!(ratio(5, 5, 10_000), 10_000);
    }

    #[test]
    fn kernel_guard_and_size_bound() {
        let mut m = Model::new(Limits::default(), "cluster.local");
        let key = WorkloadKey::new("shop", "DaemonSet", "agent");
        for i in 0..300 {
            let node = format!("node-with-a-long-name-for-the-size-test-{i:03}");
            m.cluster.upsert_pod(crate::model::PodInfo {
                uid: format!("u{i}"),
                namespace: "shop".into(),
                name: format!("agent-{i}"),
                node: node.clone(),
                ips: vec![],
                labels: Default::default(),
                service_account: "agent".into(),
                workload: key.clone(),
                owner: None,
                secrets: vec![],
                sa_token: false,
                mirror: false,
                started: 0,
            });
            let r = match i % 3 {
                0 => KernelGuardSelfTest::Passed,
                1 => KernelGuardSelfTest::Failed,
                _ => KernelGuardSelfTest::Unspecified,
            };
            m.guard_result(&node, r);
        }
        let s = Snapshot {
            key: key.clone(),
            ..Snapshot::default()
        };
        let st = status(&m, &s, &Evidence::default(), None, 0);
        assert!(serde_json::to_vec(&st).unwrap().len() <= MAX_STATUS_BYTES);
        assert_eq!(st["kernelGuard"]["passedNodes"], 100);
        assert!(
            !st["kernelGuard"]["failedNodes"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        assert!(
            !st["kernelGuard"]["unreportedNodes"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        assert_eq!(st["minObservedKemQuantumLevel"], 0);
        assert!(
            st.get("pathMssP1Bytes").is_none(),
            "0 means no data and is omitted"
        );
    }

    #[test]
    fn evidence_fields_and_tunnels() {
        let m = Model::new(Limits::default(), "cluster.local");
        let p = |tunnel, group| Posture {
            transport: Transport::TcpTls,
            role: Role::Server,
            tls_version: 0x0304,
            cipher_suite: 0x1301,
            named_group: group,
            tunnel,
            cert_sig_oid: String::new(),
            ssh_kex: String::new(),
            ssh_host_key_alg: String::new(),
            quic_version: 0,
        };
        let s = Snapshot {
            key: WorkloadKey::new("shop", "Deployment", "api"),
            entries: vec![
                (Some("a".into()), p(Tunnel::Hbone, 0x11EC), None),
                (Some("b".into()), p(Tunnel::Hbone, 0x11ED), None),
                (Some("c".into()), p(Tunnel::Wireguard, 0x11EC), None),
                (None, p(Tunnel::None, 0x6399), None),
            ],
            ..Snapshot::default()
        };
        let e = Evidence {
            handshakes: 1000,
            retrans: 25,
            psk: 1,
            psk_ke: 0,
            quic_handshakes: 10,
            quic_retries: 9,
            by_class: [10, 0, 990, 0],
            mss_min: 1200,
            mss_p1: 1380,
            ..Evidence::default()
        };
        let st = status(
            &m,
            &s,
            &e,
            Some(&("sha256:ab".into(), "r@sha256:cd".into())),
            1_797_757_200,
        );
        assert_eq!(st["handshakeRetransPerMille"], 25);
        assert_eq!(st["pskResumptionRatioBps"], 10);
        assert!(st.get("pskKeResumptionRatioBps").is_none());
        assert_eq!(
            (
                st["pathMssP1Bytes"].clone(),
                st["minObservedPathMssBytes"].clone()
            ),
            (1380.into(), 1200.into())
        );
        assert_eq!(
            (
                st["quicServerHandshakes"].clone(),
                st["quicRetries"].clone()
            ),
            (10.into(), 9.into())
        );
        assert_eq!(
            st["handshakesByGroupClass"],
            json!({"classical": 10, "hybridMLKEM": 990})
        );
        assert_eq!(
            st["tunnels"],
            json!([{"type": "HBONE", "kemQuantumLevel": 3, "edges": 2}, {"type": "WireGuard", "kemQuantumLevel": 0, "edges": 1}])
        );
        assert_eq!(st["obsoleteDraftGroupsObserved"], true);
        assert_eq!(st["observedAt"], "2026-12-20T09:00:00Z");
        assert_eq!(
            st["minObservedKemQuantumLevel"], 0,
            "the draft group has level 0"
        );
    }

    #[test]
    fn destinations_survive_the_status() {
        let mut m = Model::new(Limits::default(), "cluster.local");
        let s = Snapshot {
            key: WorkloadKey::new("shop", "Deployment", "api"),
            ..Snapshot::default()
        };
        let peer = |i: u64| {
            let id = format!("2001:db8:{i:x}::/48");
            ((id, 0x001D, 0x0304), (100 - i, 1_797_757_200 + i))
        };
        let all: Vec<_> = (0..10).map(peer).collect();
        m.restore_destinations(&s.key, all.clone()).unwrap();
        let st = status(&m, &s, &Evidence::default(), None, 0);
        assert_eq!(peers(&st["topClassicalDestinations"]), all);
        assert_eq!(st.get("callerEvidence"), None, "no server handshake yet");
        let garbage = json!([{"identity": "a"}, 3, {"identity": "b", "namedGroup": 70000}]);
        assert_eq!(peers(&garbage), []);
    }

    #[test]
    fn a_caller_that_does_not_fit_is_recorded() {
        let mut m = Model::new(Limits::default(), "cluster.local");
        let s = Snapshot {
            key: WorkloadKey::new("shop", "Deployment", "api"),
            ..Snapshot::default()
        };
        let mut e = CallerEvidence {
            since: 1_797_757_200,
            ..CallerEvidence::default()
        };
        for i in 0..10u64 {
            let id = format!("{i}{}", "x".repeat(900));
            e.callers.add((id, 29, 0x0304), 10 - i, 1_797_757_200 + i);
        }
        m.restore_evidence(&s.key, e).unwrap();
        let st = status(&m, &s, &Evidence::default(), None, 0);
        assert!(serde_json::to_vec(&st).unwrap().len() <= MAX_STATUS_BYTES);
        let kept = st["callerEvidence"]["callers"].as_array().unwrap().len();
        assert!(kept > 0 && kept < 10);
        assert_eq!(st["callerEvidence"]["omittedLastSeen"], time(1_797_757_209));
    }

    #[test]
    fn write_policy() {
        let key = WorkloadKey::new("shop", "Deployment", "api");
        let mut w = WritePolicy::default();
        let a = json!({"minObservedKemQuantumLevel": 3, "observedAt": "t1"});
        assert!(w.due(&key, &a, 100, 60));
        w.written(&key, &a, 100);
        let b = json!({"minObservedKemQuantumLevel": 0, "observedAt": "t1"});
        assert!(!w.due(&key, &b, 159, 60), "at most once per interval");
        assert!(w.due(&key, &b, 160, 60));
        let c = json!({"minObservedKemQuantumLevel": 3, "observedAt": "t2"});
        assert!(
            !w.due(&key, &c, 160, 60),
            "observedAt alone waits for ten intervals"
        );
        assert!(w.due(&key, &c, 700, 60));
        assert!(!w.due(&key, &a, 700, 60), "no write without a change");
        let until =
            |t: &str| json!({"callerEvidence": {"since": "2026-12-01T00:00:00Z", "until": t}});
        w.written(&key, &until("t1"), 100);
        assert!(
            !w.due(&key, &until("t2"), 699, 60),
            "it changes all the time"
        );
        assert!(w.due(&key, &until("t2"), 700, 60));
        w.written(&key, &a, 100);
        let p = json!({"minObservedKemQuantumLevel": 3, "observedAt": "t1", "latestCbomDigest": "sha256:1"});
        assert!(w.due(&key, &p, 101, 60), "a publication is written at once");
        let evidence = |ids: &[&str]| {
            let callers: Vec<_> = ids.iter().map(|i| json!({"identity": i})).collect();
            json!({"callerEvidence": {"since": "t1", "callers": callers}})
        };
        w.written(&key, &evidence(&["a"]), 100);
        assert!(w.due(&key, &evidence(&["a", "b"]), 101, 60), "a new caller");
        assert!(
            !w.due(&key, &evidence(&["b"]), 101, 60),
            "callers take turns"
        );
    }
}
