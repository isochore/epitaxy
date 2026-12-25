// SPDX-License-Identifier: Apache-2.0

//! The posture model: one entry per workload with its accepted server
//! postures, the postures of its connections that leave the cluster, its verified internal edges, the evidence counters of the summary window and the
//! ratchet marks of the authenticated edges. The cluster index (pods, policies, certificates, tokens, tunnel
//! nodes and sunset rules) lives next to it, so one lock covers a consistent view.
//!
//! Memory bound. Every map that untrusted input can grow has a cap from [`Limits`]. A flow for a
//! workload without a pod on the reporting node is rejected, so a probe can only create
//! workloads that exist on its own node. Rejections return a reason that the caller counts.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::Arc;

use proto::agility::v1::{
    CertificateOrigin, CertificateUse, FlowCryptoSummary, GroupClass, KernelGuardSelfTest, Role,
    Transport, Tunnel, WorkloadCertificate,
};
use wire::x509::{CertSummary, MAX_ALT_NAME_BYTES, MAX_ALT_NAMES};

use crate::cbom::Entry;

/// Unix seconds.
pub type Secs = u64;

#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct WorkloadKey {
    pub namespace: String,
    pub kind: String,
    pub name: String,
}

impl WorkloadKey {
    pub fn new(namespace: &str, kind: &str, name: &str) -> Self {
        Self {
            namespace: namespace.into(),
            kind: kind.into(),
            name: name.into(),
        }
    }
    pub fn bom_ref(&self) -> String {
        format!("workload/{}/{}/{}", self.namespace, self.kind, self.name)
    }
    /// The `WorkloadCryptoSummary` name: `<lowercase kind>-<name>`.
    pub fn summary_name(&self) -> String {
        format!("{}-{}", self.kind.to_lowercase(), self.name)
    }
}

pub const WORKLOAD_KINDS: [&str; 7] = [
    "Deployment",
    "StatefulSet",
    "DaemonSet",
    "Job",
    "CronJob",
    "Pod",
    "Host",
];

/// What a handshake negotiated. The CBOM has one protocol component per distinct posture and peer.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Posture {
    pub transport: Transport,
    pub role: Role,
    pub tls_version: u16,
    pub cipher_suite: u16,
    pub named_group: u16,
    pub tunnel: Tunnel,
    /// The leaf signature algorithm that the wire showed (TLS 1.2), or empty.
    pub cert_sig_oid: String,
    pub ssh_kex: String,
    pub ssh_host_key_alg: String,
    /// The QUIC version of a QUIC posture, for example 1 or 0x6b3343cf; 0 for other transports.
    pub quic_version: u32,
}

impl Posture {
    /// The KEM level: the quantum level of the group or SSH key exchange.
    pub fn kem_level(&self) -> u8 {
        if self.transport == Transport::Ssh {
            return registry::ssh_kex(&self.ssh_kex).map_or(0, |k| k.quantum_level);
        }
        registry::group(self.named_group).map_or(0, |g| g.quantum_level)
    }

    pub fn group_class(&self) -> GroupClass {
        let class = if self.transport == Transport::Ssh {
            registry::ssh_kex(&self.ssh_kex).map(|k| k.class)
        } else {
            registry::group(self.named_group).map(|g| g.class)
        };
        GroupClass::try_from(class.map_or(0, |c| c as i32)).unwrap_or(GroupClass::Classical)
    }
}

/// High-water marks of one authenticated edge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mark {
    pub kem: u8,
    /// Unknown when the engine has no certificate of the callee.
    pub sig: Option<u8>,
    pub tls: u16,
}

impl Mark {
    fn below(&self, high: &Mark) -> bool {
        self.kem < high.kem
            || self.tls < high.tls
            || matches!((self.sig, high.sig), (Some(s), Some(h)) if s < h)
    }
    fn max(mut self, m: Option<Mark>) -> Mark {
        if let Some(m) = m {
            self.raise(&m);
        }
        self
    }
    fn raise(&mut self, m: &Mark) {
        self.kem = self.kem.max(m.kem);
        self.tls = self.tls.max(m.tls);
        self.sig = match (self.sig, m.sig) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        };
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct EdgeKey {
    /// A SPIFFE ID: of the peer pod's ServiceAccount, or authenticated by mutual TLS at a proxy.
    pub peer: String,
    pub role: Role,
    pub transport: Transport,
    /// The HBONE connection between two workloads carries their own TLS connections, so both
    /// exist at the same time. WireGuard is a property of a connection and not a second one.
    pub hbone: bool,
}

impl EdgeKey {
    fn new(peer: String, p: &Posture) -> Self {
        Self {
            peer,
            role: p.role,
            transport: p.transport,
            hbone: p.tunnel == Tunnel::Hbone,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Edge {
    pub posture: Posture,
    pub last: Secs,
    pub mark: Option<Mark>,
}

/// Evidence counters of one slot of the summary window. Server role only: the PreFlight
/// checks measure the callers of the workload.
#[derive(Clone, Debug, Default)]
struct Bucket {
    slot: u64,
    handshakes: u64,
    retrans: u64,
    psk: u64,
    psk_ke: u64,
    quic_handshakes: u64,
    quic_retries: u64,
    by_class: [u64; 4],
    /// Handshakes by `min_observed_mss_bytes`.
    mss: BTreeMap<u32, u64>,
    /// Handshakes of callers with a classical or draft group or TLS below 1.3.
    legacy: Vec<LegacyCaller>,
    /// Handshakes of callers that offered no hybrid and no pure ML-KEM group.
    no_offer: u64,
    obsolete: bool,
    quic_listener: bool,
}

#[derive(Clone, Debug)]
struct LegacyCaller {
    peer: Box<str>,
    named_group: u16,
    tls_version: u16,
    handshakes: u64,
    no_offer: u64,
}

/// The summary window slides in steps of one slot. The slots hold most of the memory of a busy
/// workload, so there are only a few.
const WINDOW_SLOTS: u64 = 5;

const MSS_VALUES_PER_BUCKET: usize = 32;
const LEGACY_PER_BUCKET: usize = 16;
const JWT_ALGS: usize = 8;

#[derive(Debug, Default)]
pub struct Workload {
    pub edges: HashMap<EdgeKey, Edge>,
    /// Accepted server postures of callers without a verified identity.
    pub accepted: HashMap<Posture, Secs>,
    /// Client postures of connections that leave the cluster.
    pub outbound: HashMap<Posture, Secs>,
    /// Destinations outside the cluster that got a classical key exchange. Their addresses change,
    /// so only the summary names them.
    pub destinations: Peers,
    pub evidence: CallerEvidence,
    buckets: VecDeque<Bucket>,
    /// JWS `alg` values that the probe saw in this workload's tokens.
    pub jwt_algs: BTreeMap<String, Secs>,
    pub last_handshake: Secs,
    /// Own certificates that the probes saw, by fingerprint.
    pub seen_certs: BTreeMap<[u8; 32], SeenCert>,
    /// Certificates that servers presented to this workload, by fingerprint.
    pub peer_certs: BTreeMap<[u8; 32], SeenCert>,
    /// Marks that no published document holds yet. The summary status carries them, so a crash
    /// between two publications does not lose them.
    pub pending_marks: BTreeMap<EdgeKey, (Mark, Secs)>,
    /// `pending_marks` or the callers of `evidence` changed since the last status write was queued.
    pub unsaved: bool,
    /// A raised mark did not fit in `pending_marks`: only a publication makes it durable.
    pub marks_overflow: bool,
    /// The CBOM content may have changed since the publisher last looked.
    pub changed: bool,
}

/// Outbound postures kept per workload: as many as a hash table of 16 slots holds.
const OUTBOUND_POSTURES: usize = 14;
/// Peers kept in one [`Peers`]. The summary status lists all of them.
const PEERS: usize = 10;

/// Peers of classical handshakes with their handshakes and the time of the last one. When it is
/// full, a new peer replaces the one with the fewest handshakes.
#[derive(Debug, Default)]
pub struct Peers {
    map: HashMap<CallerKey, (u64, Secs)>,
}

impl Peers {
    /// Adds handshakes of a peer. Returns the time of the last one of a peer that left the list.
    pub fn add(&mut self, k: CallerKey, handshakes: u64, last: Secs) -> Option<Secs> {
        let mut left = None;
        if self.map.len() >= PEERS && !self.map.contains_key(&k) {
            let least = self.map.iter().min_by_key(|(_, v)| **v);
            let least = least.expect("a full map has an entry").0.clone();
            left = self.map.remove(&least).map(|(_, last)| last);
        }
        let e = self.map.entry(k).or_default();
        *e = (e.0 + handshakes, e.1.max(last));
        left
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// The peers, the one with the most handshakes first.
    pub fn top(&self) -> Vec<(&CallerKey, (u64, Secs))> {
        let mut all: Vec<_> = self.map.iter().map(|(k, v)| (k, *v)).collect();
        all.sort_by(|a, b| b.1.0.cmp(&a.1.0).then_with(|| a.0.cmp(b.0)));
        all
    }
}

/// The caller evidence counts as complete although this much telemetry of a node is missing in one
/// evidence period: a change of the leader, a restart of a probe, or the first pod of a new node.
/// The probes keep the flows of 30 seconds.
pub const MAX_GAP: Secs = 120;

/// The callers that offered no hybrid and no pure ML-KEM group. A policy that rejects them waits
/// until the evidence covers `Limits::evidence_period` without such a caller.
#[derive(Debug, Default)]
pub struct CallerEvidence {
    /// Every such caller since this time was in the list. 0 before the first server handshake.
    pub since: Secs,
    /// The last time at which the engine examined the evidence. 0 before the first time.
    pub until: Secs,
    /// The last time at which a node of the workload lost events or stopped its reports.
    pub gap: Secs,
    /// Nodes of the workload without a report for more than `MAX_GAP`.
    pub unobserved: Vec<String>,
    pub callers: Peers,
    /// Last handshake of a caller that left the full list. 0 when none did.
    pub omitted: Secs,
}

impl CallerEvidence {
    /// Returns true when a crash of the engine would lose more than counters.
    fn add(&mut self, k: CallerKey, handshakes: u64, last: Secs) -> bool {
        let before = (self.callers.len(), self.omitted > 0);
        if let Some(left) = self.callers.add(k, handshakes, last) {
            self.omitted = self.omitted.max(left);
        }
        before != (self.callers.len(), self.omitted > 0)
    }

    /// Starts the evidence again at `now`.
    pub fn restart(&mut self, now: Secs) {
        self.since = now;
        self.gap = now;
    }
}

/// What the default probe of a node reported.
struct Coverage {
    /// End of the last window.
    until: Secs,
    /// The time without a window since `counted`.
    missed: Secs,
    counted: Secs,
}

/// Bounds of `pending_marks`, so the summary status keeps its size bound.
pub const PENDING_MARKS: usize = 16;
const PENDING_MARK_PEER_BYTES: usize = 2048;

impl Workload {
    fn mark_raised(&mut self, k: &EdgeKey, m: Mark, now: Secs) {
        let used: usize = self.pending_marks.keys().map(|k| k.peer.len()).sum();
        let fits = self.pending_marks.len() < PENDING_MARKS
            && used + k.peer.len() <= PENDING_MARK_PEER_BYTES;
        if fits || self.pending_marks.contains_key(k) {
            self.pending_marks.insert(k.clone(), (m, now));
            self.unsaved = true;
        } else {
            self.marks_overflow = true;
        }
    }

    /// Removes the pending marks that a published document with `entries` holds.
    pub fn marks_published(&mut self, entries: &[Entry]) {
        for (peer, p, mark) in entries {
            let (Some(peer), Some(mark)) = (peer, mark) else {
                continue;
            };
            let k = EdgeKey::new(peer.clone(), p);
            if self.pending_marks.get(&k).is_some_and(|(m, _)| m == mark) {
                self.pending_marks.remove(&k);
            }
        }
    }
}

/// Where the engine found a certificate of a workload. The order is the order of precedence when
/// several sources have the same certificate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum CertSource {
    /// cert-manager `CertificateRequest` (with its CA) or `PodCertificateRequest`.
    Issued,
    /// The CA of a webhook or APIService whose Service selects the pods.
    CaBundle,
    /// A plaintext TLS 1.2 Certificate message that the probe read.
    Wire,
    /// Deep discovery read it from the TLS library of a pod process.
    Uprobe,
    /// Deep discovery read it from a certificate file in a volume of the pod.
    Mount,
}

impl CertSource {
    pub fn name(self) -> &'static str {
        match self {
            CertSource::Issued => "issued",
            CertSource::CaBundle => "caBundle",
            CertSource::Wire => "wire",
            CertSource::Uprobe => "uprobe",
            CertSource::Mount => "mount",
        }
    }
}

/// A certificate in the posture of a workload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cert {
    pub summary: CertSummary,
    pub source: CertSource,
    /// The end-entity certificate of its chain. A self-signed server certificate can be a CA
    /// certificate, so `is_ca` alone does not tell.
    pub leaf: bool,
}

/// A certificate that a probe saw, with the time of the last report.
#[derive(Clone, Debug)]
pub struct SeenCert {
    pub cert: Cert,
    pub last: Secs,
}

/// Certificates of the probes kept per workload, for its own and for those of its peers. A
/// server rarely has more chains.
pub const SEEN_CERTS: usize = 16;
/// Deep discovery repeats what it knows every 20 s, so a certificate that it no longer reports
/// is gone. The time covers a rolling update of its DaemonSet.
pub const DISCOVERED_TTL: Secs = 600;

/// The keyCertSign bit of `CertSummary::key_usage`.
const KEY_CERT_SIGN: u16 = 1 << 5;

/// Records a chain, leaf first. Returns true when the set of certificates or a source changed.
fn saw(
    certs: &mut BTreeMap<[u8; 32], SeenCert>,
    chain: impl Iterator<Item = CertSummary>,
    source: CertSource,
    now: Secs,
) -> bool {
    let mut changed = false;
    for (i, summary) in chain.enumerate() {
        // A volume can also hold the certificate and key of a CA that the workload runs.
        let signing_ca = summary.is_ca && summary.key_usage.is_some_and(|k| k & KEY_CERT_SIGN != 0);
        let leaf = i == 0 && !(source == CertSource::Mount && signing_ca);
        if let Some(e) = certs.get_mut(&summary.sha256) {
            e.last = now;
            changed |= source < e.cert.source || leaf && !e.cert.leaf;
            e.cert.source = e.cert.source.min(source);
            e.cert.leaf |= leaf;
        } else if certs.len() < SEEN_CERTS {
            let cert = Cert {
                summary,
                source,
                leaf,
            };
            certs.insert(cert.summary.sha256, SeenCert { cert, last: now });
            changed = true;
        }
    }
    changed
}

/// A certificate summary of the probe, checked at the trust boundary.
fn cert_summary(c: &proto::agility::v1::CertificateSummary) -> Option<CertSummary> {
    let short = |s: &str, n: usize| s.len() <= n;
    let sha256: [u8; 32] = c.sha256_fingerprint.as_slice().try_into().ok()?;
    if !(short(&c.signature_algorithm_oid, 128)
        && short(&c.public_key_algorithm_oid, 128)
        && short(&c.public_key_curve_oid, 128)
        && short(&c.subject, 256)
        && short(&c.issuer, 256)
        && c.subject_alt_names.len() <= MAX_ALT_NAMES
        && c.subject_alt_names.iter().all(|n| {
            // The longest type prefix is `DNS:` or `URI:`.
            short(n, MAX_ALT_NAME_BYTES + 4) && n.bytes().all(|b| b.is_ascii_graphic())
        }))
        || c.key_usage > 0x1ff
    {
        return None;
    }
    let secs = |t: &Option<prost_types::Timestamp>| t.as_ref().map_or(0, |t| t.seconds);
    Some(CertSummary {
        serial: Vec::new(),
        subject: c.subject.clone(),
        issuer: c.issuer.clone(),
        not_before: secs(&c.not_before),
        not_after: secs(&c.not_after),
        signature_algorithm_oid: c.signature_algorithm_oid.clone(),
        public_key_algorithm_oid: c.public_key_algorithm_oid.clone(),
        public_key_curve_oid: Some(c.public_key_curve_oid.clone()).filter(|s| !s.is_empty()),
        rsa_modulus_bits: Some(c.public_key_bits).filter(|&b| b > 0),
        key_usage: Some(c.key_usage as u16).filter(|&k| k != 0),
        is_ca: c.is_ca,
        alt_names: c.subject_alt_names.clone(),
        sha256,
    })
}

/// Bounds of the model. A workload at typical caps (20 edges, 32 external postures, 16 wire
/// certificates and full window slots) takes about 40 KiB; `tests/memory.rs` measures it.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub max_workloads: usize,
    pub max_edges: usize,
    pub max_edges_per_workload: usize,
    pub max_postures_per_workload: usize,
    pub edge_ttl: Secs,
    /// Length of the summary window in seconds.
    pub window: Secs,
    /// How long a caller without a hybrid offer counts after its last handshake.
    pub evidence_period: Secs,
}

impl Limits {
    fn slot(&self, now: Secs) -> u64 {
        now / (self.window / WINDOW_SLOTS).max(1)
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_workloads: 10_000,
            max_edges: 200_000,
            max_edges_per_workload: 1_024,
            max_postures_per_workload: 64,
            edge_ttl: 24 * 3600,
            window: 600,
            evidence_period: 24 * 3600,
        }
    }
}

/// A label selector of `metav1.LabelSelector`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Selector {
    pub labels: BTreeMap<String, String>,
    /// (key, operator, values)
    pub expressions: Vec<(String, String, Vec<String>)>,
}

impl Selector {
    pub fn is_empty(&self) -> bool {
        self.labels.is_empty() && self.expressions.is_empty()
    }

    pub fn matches(&self, labels: &BTreeMap<String, String>) -> bool {
        self.labels.iter().all(|(k, v)| labels.get(k) == Some(v))
            && self.expressions.iter().all(|(k, op, vals)| {
                let v = labels.get(k);
                match op.as_str() {
                    "In" => v.is_some_and(|v| vals.contains(v)),
                    "NotIn" => v.is_none_or(|v| !vals.contains(v)),
                    "Exists" => v.is_some(),
                    "DoesNotExist" => v.is_none(),
                    _ => false,
                }
            })
    }
}

/// An owner reference: (apiVersion, kind, name, uid).
pub type Owner = (String, String, String, String);

/// A policy by (namespace, name, rollout generation).
pub type PolicyRef = (String, String, u64);

#[derive(Clone, Debug)]
pub struct PodInfo {
    pub uid: String,
    pub namespace: String,
    pub name: String,
    pub node: String,
    pub ips: Vec<IpAddr>,
    pub labels: BTreeMap<String, String>,
    pub service_account: String,
    pub workload: WorkloadKey,
    pub owner: Option<Owner>,
    /// Secret names of the Secret volumes and projected Secret sources.
    pub secrets: Vec<String>,
    /// The pod gets a ServiceAccount token, so the cluster issuer signs a token of it.
    pub sa_token: bool,
    /// The API object of a static pod.
    pub mirror: bool,
    /// When the pod started on its node. `Secs::MAX` before that.
    pub started: Secs,
}

#[derive(Clone, Debug, Default)]
pub struct Policy {
    pub namespace: String,
    pub name: String,
    /// RFC 3339 creation time, which sorts as text.
    pub created: String,
    pub stage: String,
    pub generation: u64,
    pub execution_mode: String,
    pub downgrade_mode: String,
    pub fips_mode: String,
    pub selector: Option<Selector>,
}

impl Policy {
    /// `PurePQCCanary` is absent: there a caller changes between two certificates, and each change
    /// back to the classical one would count as a downgrade.
    pub fn enforced(&self) -> bool {
        matches!(
            self.stage.as_str(),
            "HybridEnforced" | "TrustSync" | "PurePQCEnforced"
        )
    }
    /// The rule of `internal/agentsync.Matches`.
    fn selects(&self, pod: &PodInfo, envoy_gateway_namespace: &str) -> bool {
        !pod.mirror
            && (self.namespace == pod.namespace
                || self.execution_mode == "DownstreamListenerWeighted"
                    && pod.namespace == envoy_gateway_namespace)
            && self
                .selector
                .as_ref()
                .is_some_and(|s| !s.is_empty() && s.matches(&pod.labels))
    }
}

pub type Chain = Arc<Vec<CertSummary>>;

/// A certificate that cert-manager or the kube-apiserver issued (the control-plane discovery tier).
#[derive(Clone, Debug)]
pub struct IssuedCert {
    pub namespace: String,
    /// The pod that the request names, for Epitaxy-brokered and `PodCertificateRequest` requests.
    pub pod_uid: Option<String>,
    /// The `Certificate` that owns a cert-manager request.
    pub certificate: Option<String>,
    /// Requests of the same group replace each other: newest wins.
    pub group: String,
    pub order: (u64, Secs),
    pub chain: Chain,
}

/// The `caBundle` of a webhook configuration or APIService, and the Service it calls.
#[derive(Clone, Debug)]
pub struct CaBundle {
    pub namespace: String,
    pub selector: Option<Selector>,
    pub chain: Chain,
}

#[derive(Clone, Debug)]
pub struct SunsetRule {
    pub name: String,
    pub action: String,
    pub not_after: Option<Secs>,
    pub namespace_selector: Option<Selector>,
    /// (algorithm classes, maximum key size, group codepoints)
    pub matches: Vec<(Vec<String>, Option<u32>, Vec<u16>)>,
}

/// A token signing algorithm: the JWS `alg` and the registry algorithm when the key decides it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct TokenAlg {
    pub issuer: String,
    pub alg: String,
    pub algorithm: Option<String>,
}

/// How long a finished pod stays. The probe reports the last flows of a pod after its end.
pub const POD_GRACE: Secs = 60;

struct Ended {
    at: Secs,
    deleted: bool,
}

#[derive(Default)]
pub struct Cluster {
    pub synced: bool,
    /// An object that every CBOM can depend on changed: policies, certificates, tokens.
    pub changed: bool,
    pub pods: HashMap<String, PodInfo>,
    by_ip: HashMap<IpAddr, String>,
    by_name: HashMap<(String, String), String>,
    by_workload: HashMap<WorkloadKey, BTreeSet<String>>,
    /// The pods that finished, by their UID.
    ended: HashMap<String, Ended>,
    pub policies: BTreeMap<(String, String), Policy>,
    /// By (namespace, name, kind), so the requests of one namespace are one range.
    pub issued: BTreeMap<(String, String, String), IssuedCert>,
    /// Namespaces whose certificates changed since the publisher last looked.
    pub changed_namespaces: HashSet<String>,
    /// (namespace, Certificate) to `spec.secretName`.
    pub certificates: HashMap<(String, String), String>,
    pub ca_bundles: HashMap<String, Vec<CaBundle>>,
    pub wireguard_nodes: HashSet<String>,
    pub guard: HashMap<String, KernelGuardSelfTest>,
    /// By node, from the first window that this engine got.
    coverage: HashMap<String, Coverage>,
    /// An engine watched the nodes until this time or later: the last sign of life of the previous
    /// leader, or the start of this one.
    pub watched: Secs,
    pub sunset: Vec<SunsetRule>,
    /// Labels of each namespace, for the `namespaceSelector` of sunset rules.
    pub namespaces: HashMap<String, BTreeMap<String, String>>,
    /// Algorithms of the cluster ServiceAccount issuer, for pods with a token.
    pub cluster_tokens: Vec<TokenAlg>,
    /// Algorithms of the issuers of `--oidc-issuer`. No workload maps to them, so they reach
    /// only the metrics.
    pub issuer_tokens: Vec<TokenAlg>,
    pub trust_domain: String,
    /// Where the controller of Envoy Gateway runs the proxies of all Gateways.
    pub envoy_gateway_namespace: String,
    /// The address ranges of the Services, by the name of their `ServiceCIDR`.
    pub service_ranges: HashMap<String, Vec<(IpAddr, u8)>>,
    /// Addresses of the nodes that run pods.
    pub node_ips: HashSet<IpAddr>,
}

impl Cluster {
    /// Whether an address belongs to no pod, Service or node. Before the Service ranges are known,
    /// no address is outside, because a Service would then count as an external destination.
    pub fn outside(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        let local = ip.is_loopback()
            || match ip {
                IpAddr::V4(a) => a.is_link_local(),
                IpAddr::V6(a) => a.is_unicast_link_local(),
            };
        !local
            && !self.service_ranges.is_empty()
            && !self.by_ip.contains_key(&ip)
            && !self.node_ips.contains(&ip)
            && !self
                .service_ranges
                .values()
                .flatten()
                .any(|r| in_range(ip, *r))
    }

    pub fn upsert_pod(&mut self, p: PodInfo) {
        self.remove_pod(&p.uid);
        for ip in &p.ips {
            self.by_ip.insert(*ip, p.uid.clone());
        }
        self.by_name
            .insert((p.namespace.clone(), p.name.clone()), p.uid.clone());
        self.by_workload
            .entry(p.workload.clone())
            .or_default()
            .insert(p.uid.clone());
        self.pods.insert(p.uid.clone(), p);
    }

    /// Adds a pod that finished. A new pod can already have its addresses.
    pub fn finish_pod(&mut self, mut p: PodInfo, now: Secs) {
        let uid = p.uid.clone();
        if !self.pods.contains_key(&uid) {
            p.ips.retain(|ip| !self.by_ip.contains_key(ip));
            self.upsert_pod(p);
        }
        self.end_pod(&uid, false, now);
    }

    /// Starts the grace period of a pod that finished or was deleted.
    pub fn end_pod(&mut self, uid: &str, deleted: bool, now: Secs) {
        if self.pods.contains_key(uid) {
            let e = self.ended.entry(uid.to_owned());
            e.or_insert(Ended { at: now, deleted }).deleted |= deleted;
        }
    }

    pub fn has_ended(&self, p: &PodInfo) -> bool {
        self.ended.contains_key(&p.uid)
    }

    /// A pod of the workload that the API server still has.
    pub fn existing_pod(&self, w: &WorkloadKey) -> Option<&PodInfo> {
        self.workload_pods(w)
            .find(|p| self.ended.get(&p.uid).is_none_or(|e| !e.deleted))
    }

    /// Ends the grace periods and returns the workloads that lost a pod. A CronJob keeps its last
    /// pod until the next run, because the document names the tokens and certificates of the pods.
    /// Without it, each run would publish two documents.
    fn expire_pods(&mut self, now: Secs, ttl: Secs) -> Vec<WorkloadKey> {
        let mut over: Vec<(Secs, String)> = self
            .ended
            .iter()
            .filter(|(_, e)| e.at + POD_GRACE <= now)
            .map(|(uid, e)| (e.at, uid.clone()))
            .collect();
        over.sort_unstable();
        let mut lost = Vec::new();
        for (at, uid) in over {
            let Some(w) = self.pods.get(&uid).map(|p| p.workload.clone()) else {
                continue;
            };
            let last = self.workload_pods(&w).nth(1).is_none();
            if w.kind == "CronJob" && last && at + ttl > now {
                self.release(&uid);
            } else {
                self.remove_pod(&uid);
                lost.push(w);
            }
        }
        lost
    }

    /// Takes the node, the name and the addresses from a pod.
    fn release(&mut self, uid: &str) {
        let Some(p) = self.pods.get_mut(uid) else {
            return;
        };
        p.node.clear();
        for ip in std::mem::take(&mut p.ips) {
            if self.by_ip.get(&ip).is_some_and(|u| u == uid) {
                self.by_ip.remove(&ip);
            }
        }
        let name = (p.namespace.clone(), p.name.clone());
        if self.by_name.get(&name).is_some_and(|u| u == uid) {
            self.by_name.remove(&name);
        }
    }

    pub fn remove_pod(&mut self, uid: &str) {
        self.release(uid);
        self.ended.remove(uid);
        let Some(p) = self.pods.remove(uid) else {
            return;
        };
        if let Some(set) = self.by_workload.get_mut(&p.workload) {
            set.remove(uid);
            if set.is_empty() {
                self.by_workload.remove(&p.workload);
            }
        }
    }

    /// Ends the pods that a complete list does not have.
    pub fn end_other_pods(&mut self, listed: &HashSet<String>, now: Secs) {
        let gone: Vec<String> = self
            .pods
            .keys()
            .filter(|uid| !listed.contains(*uid))
            .cloned()
            .collect();
        for uid in gone {
            self.end_pod(&uid, true, now);
        }
    }

    pub fn pod_by_ip(&self, ip: IpAddr) -> Option<&PodInfo> {
        self.by_ip
            .get(&ip.to_canonical())
            .and_then(|u| self.pods.get(u))
    }

    pub fn pod_by_name(&self, namespace: &str, name: &str) -> Option<&PodInfo> {
        self.by_name
            .get(&(namespace.to_owned(), name.to_owned()))
            .and_then(|u| self.pods.get(u))
    }

    pub fn workload_pods(&self, w: &WorkloadKey) -> impl Iterator<Item = &PodInfo> {
        self.by_workload
            .get(w)
            .into_iter()
            .flatten()
            .filter_map(|u| self.pods.get(u))
    }

    /// The labels of a namespace. Before the namespace watch has it, the API server's own
    /// `kubernetes.io/metadata.name` label stands in.
    pub fn namespace_labels(&self, ns: &str) -> BTreeMap<String, String> {
        self.namespaces.get(ns).cloned().unwrap_or_else(|| {
            BTreeMap::from([("kubernetes.io/metadata.name".to_owned(), ns.to_owned())])
        })
    }

    pub fn spiffe(&self, p: &PodInfo) -> String {
        format!(
            "spiffe://{}/ns/{}/sa/{}",
            self.trust_domain, p.namespace, p.service_account
        )
    }

    /// The policy that selects the pod. When several select it, the oldest wins and then the
    /// first `<namespace>/<name>`: the operator gives the others the condition `Conflict`.
    pub fn policy_of(&self, p: &PodInfo) -> Option<&Policy> {
        self.policies
            .values()
            .filter(|pol| pol.selects(p, &self.envoy_gateway_namespace))
            .min_by_key(|pol| (&pol.created, format!("{}/{}", pol.namespace, pol.name)))
    }

    /// Whether the policy selects a pod of the workload on `node`. The breaker of a policy must
    /// not count results from a node that runs none of its pods.
    pub fn policy_on_node(&self, namespace: &str, name: &str, w: &WorkloadKey, node: &str) -> bool {
        self.policies
            .get(&(namespace.to_owned(), name.to_owned()))
            .is_some_and(|pol| {
                self.workload_pods(w)
                    .any(|p| p.node == node && pol.selects(p, &self.envoy_gateway_namespace))
            })
    }

    /// The policy of a workload: the policy of its first pod.
    pub fn workload_policy(&self, w: &WorkloadKey) -> Option<&Policy> {
        self.workload_pods(w).find_map(|p| self.policy_of(p))
    }

    /// Records a window of the default probe of `node`. Returns whether too much is missing before it.
    fn covered(&mut self, node: &str, start: Secs, end: Secs, period: Secs, now: Secs) -> bool {
        let c = self.coverage.entry(node.to_owned()).or_insert(Coverage {
            until: self.watched,
            missed: 0,
            counted: now,
        });
        if c.counted + period < now {
            c.missed = 0;
            c.counted = now;
        }
        c.missed += start.saturating_sub(c.until);
        c.until = c.until.max(end);
        let gap = c.missed > MAX_GAP;
        if gap {
            c.missed = 0;
        }
        gap
    }

    /// Forgets the nodes that run no pods and do not report.
    fn forget_nodes(&mut self, now: Secs) {
        let nodes: HashSet<&str> = self.pods.values().map(|p| p.node.as_str()).collect();
        self.coverage
            .retain(|n, c| c.until + MAX_GAP >= now || nodes.contains(n.as_str()));
    }

    /// The nodes on which a pod of the workload runs without reports of the probe.
    fn unobserved(&self, w: &WorkloadKey, now: Secs) -> Vec<String> {
        let silent = |p: &&PodInfo| {
            let until = self.coverage.get(&p.node).map_or(self.watched, |c| c.until);
            !p.node.is_empty() && until.max(p.started).saturating_add(MAX_GAP) < now
        };
        let nodes: BTreeSet<&String> = self
            .workload_pods(w)
            .filter(silent)
            .map(|p| &p.node)
            .collect();
        nodes.into_iter().cloned().collect()
    }

    /// Nodes that run pods of the workload.
    pub fn workload_nodes(&self, w: &WorkloadKey) -> BTreeSet<String> {
        if w.kind == "Host" {
            return BTreeSet::from([w.name.clone()]);
        }
        self.workload_pods(w)
            .map(|p| p.node.clone())
            .filter(|n| !n.is_empty())
            .collect()
    }

    /// The certificates that the workload's pods receive (tier 1) and the CA bundles of the
    /// webhooks and APIServices that call them, deduplicated by fingerprint.
    pub fn workload_certs(&self, w: &WorkloadKey) -> Vec<Cert> {
        let pods: Vec<&PodInfo> = self.workload_pods(w).collect();
        let mut latest: HashMap<&str, &IssuedCert> = HashMap::new();
        // The requests of Gateway Envoy pods are in the namespace of their policy. A request in
        // any other namespace that names a pod is not trusted: its author may be another tenant.
        let policy_ns = self.workload_policy(w).map(|p| p.namespace.as_str());
        let namespaces: BTreeSet<&str> = policy_ns
            .into_iter()
            .chain([w.namespace.as_str()])
            .collect();
        let requests = namespaces.into_iter().flat_map(|ns| {
            let first = (ns.to_owned(), String::new(), String::new());
            self.issued
                .range(first..)
                .take_while(move |(k, _)| k.0 == ns)
                .map(|(_, c)| c)
        });
        for c in requests {
            let mine = pods.iter().any(|p| {
                c.pod_uid.as_deref() == Some(p.uid.as_str())
                    || (c.namespace == p.namespace
                        && c.certificate.as_ref().is_some_and(|name| {
                            self.certificates
                                .get(&(c.namespace.clone(), name.clone()))
                                .is_some_and(|secret| p.secrets.contains(secret))
                        }))
            });
            if mine {
                let e = latest.entry(c.group.as_str()).or_insert(c);
                if c.order > e.order {
                    *e = c;
                }
            }
        }
        let mut out: BTreeMap<[u8; 32], Cert> = BTreeMap::new();
        let mut add = |chain: &[CertSummary], source| {
            for summary in chain {
                out.entry(summary.sha256).or_insert_with(|| Cert {
                    summary: summary.clone(),
                    source,
                    leaf: source == CertSource::Issued && !summary.is_ca,
                });
            }
        };
        for c in latest.values() {
            add(&c.chain, CertSource::Issued);
        }
        for b in self.ca_bundles.values().flatten() {
            let calls = pods.iter().any(|p| {
                p.namespace == b.namespace
                    && b.selector.as_ref().is_some_and(|s| s.matches(&p.labels))
            });
            if calls {
                add(&b.chain, CertSource::CaBundle);
            }
        }
        out.into_values().take(MAX_CERTS).collect()
    }
}

pub const MAX_CERTS: usize = 32;

/// A ratchet violation.
#[derive(Clone, Debug, PartialEq)]
pub struct Downgrade {
    pub namespace: String,
    pub caller: String,
    pub callee: String,
    pub previous: Mark,
    pub current: Mark,
    pub named_group: u16,
    pub action: String,
}

/// One Envoy access log record, with `-` and empty values as `None`.
#[derive(Clone, Debug, Default)]
pub struct AccessLog {
    pub connection_id: String,
    pub downstream_group: Option<String>,
    pub downstream_version: Option<String>,
    pub downstream_cipher: Option<String>,
    pub downstream_peer: Option<String>,
    pub downstream_address: Option<IpAddr>,
    pub filter_chain: Option<String>,
    pub upstream_group: Option<String>,
    pub upstream_version: Option<String>,
    pub upstream_peer: Option<String>,
}

pub struct Model {
    pub limits: Limits,
    pub workloads: HashMap<WorkloadKey, Workload>,
    edges: usize,
    pub cluster: Cluster,
}

pub type Reject = &'static str;

fn handshakes(f: &FlowCryptoSummary) -> u64 {
    f.handshake_success_count
        .saturating_add(f.abort_client_alert_count)
        .saturating_add(f.abort_server_alert_count)
        .saturating_add(f.abort_close_count)
}

/// Whether a codepoint names a hybrid or pure ML-KEM group.
pub fn is_pq(group: u32) -> bool {
    u16::try_from(group).is_ok_and(registry::is_pq)
}

/// Whether a caller of the flow offered a hybrid or pure ML-KEM group.
pub fn offers_pq(f: &FlowCryptoSummary) -> bool {
    f.offered_groups
        .iter()
        .chain(&f.caller_offered_groups)
        .any(|&g| is_pq(g))
}

fn in_range(ip: IpAddr, (net, bits): (IpAddr, u8)) -> bool {
    let (difference, width) = match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(b)) => (u128::from(a.to_bits() ^ b.to_bits()), 32),
        (IpAddr::V6(a), IpAddr::V6(b)) => (a.to_bits() ^ b.to_bits(), 128),
        _ => return false,
    };
    difference.checked_shr(width - u32::from(bits)).unwrap_or(0) == 0
}

fn short(s: &str, max: usize) -> bool {
    s.len() <= max
}

fn address(b: &[u8]) -> Option<IpAddr> {
    <[u8; 4]>::try_from(b)
        .map(IpAddr::from)
        .or_else(|_| <[u8; 16]>::try_from(b).map(IpAddr::from))
        .ok()
}

/// Checks the fields of a flow that cross the trust boundary.
fn validate(f: &FlowCryptoSummary) -> Result<(), Reject> {
    let ok = short(&f.workload_namespace, 63)
        && !f.workload_name.is_empty()
        && short(&f.workload_name, 253)
        && WORKLOAD_KINDS.contains(&f.workload_kind.as_str())
        && short(&f.peer_identity, 320)
        && (f.peer_address.is_empty() || address(&f.peer_address).is_some())
        && short(&f.cert_sig_oid, 128)
        && short(&f.jwt_alg, 32)
        && short(&f.ssh_kex, 128)
        && short(&f.ssh_host_key_alg, 128)
        && short(&f.policy_name, 253)
        && short(&f.policy_namespace, 63)
        && [
            &f.offered_groups,
            &f.caller_offered_groups,
            &f.key_share_groups,
        ]
        .iter()
        .all(|g| g.len() <= 64 && g.iter().all(|&g| g <= 0xffff))
        && f.server_certificates.len() <= 4
        && f.server_certificates
            .iter()
            .all(|c| cert_summary(c).is_some())
        && f.alert_counts_by_desc.len() <= 256
        && f.tls_version <= 0xffff
        && f.cipher_suite <= 0xffff
        && f.named_group <= 0xffff;
    if !ok {
        return Err("invalid_flow");
    }
    if f.prefix_capped_failure_count > f.prefix_capped_handshake_count {
        return Err("failures_exceed_handshakes");
    }
    Ok(())
}

impl Model {
    pub fn new(limits: Limits, trust_domain: &str) -> Self {
        Self {
            limits,
            workloads: HashMap::new(),
            edges: 0,
            cluster: Cluster {
                trust_domain: trust_domain.into(),
                envoy_gateway_namespace: "envoy-gateway-system".into(),
                watched: crate::engine::now(),
                ..Cluster::default()
            },
        }
    }

    pub fn edge_count(&self) -> usize {
        self.edges
    }

    /// The workload of a flow from the probe on `node`. A probe can report only workloads
    /// with a pod on its node, or the host itself.
    pub fn flow_workload(&self, node: &str, f: &FlowCryptoSummary) -> Result<WorkloadKey, Reject> {
        validate(f)?;
        if f.workload_kind == "Host" {
            return if f.workload_name == node {
                Ok(WorkloadKey::new("", "Host", node))
            } else {
                Err("host_of_another_node")
            };
        }
        self.workload_on_node(
            node,
            WorkloadKey::new(&f.workload_namespace, &f.workload_kind, &f.workload_name),
        )
    }

    fn workload_on_node(&self, node: &str, key: WorkloadKey) -> Result<WorkloadKey, Reject> {
        if self.cluster.workload_pods(&key).any(|p| p.node == node) {
            Ok(key)
        } else {
            Err("workload_not_on_node")
        }
    }

    /// Adds one chain that deep discovery on `node` found. A workload is in the inventory from
    /// its first handshake; before that the chain has no effect, and deep discovery repeats it.
    pub fn ingest_certificate(
        &mut self,
        node: &str,
        c: &WorkloadCertificate,
        now: Secs,
    ) -> Result<(), Reject> {
        let source = match c.origin() {
            CertificateOrigin::Uprobe => CertSource::Uprobe,
            CertificateOrigin::Mount => CertSource::Mount,
            CertificateOrigin::Unspecified => return Err("invalid_certificate"),
        };
        let chain: Vec<CertSummary> = c.chain.iter().map_while(cert_summary).collect();
        if chain.is_empty() || chain.len() != c.chain.len() || chain.len() > 4 {
            return Err("invalid_certificate");
        }
        let key = WorkloadKey::new(&c.workload_namespace, &c.workload_kind, &c.workload_name);
        let key = self.workload_on_node(node, key)?;
        let Some(w) = self.workloads.get_mut(&key) else {
            return Ok(());
        };
        let certs = match c.r#use() {
            CertificateUse::Own => &mut w.seen_certs,
            CertificateUse::Peer => &mut w.peer_certs,
            CertificateUse::Unspecified => return Err("invalid_certificate"),
        };
        w.changed |= saw(certs, chain.into_iter(), source, now);
        Ok(())
    }

    /// The pod at the other end of a flow, which makes the peer a verified one. The probe names the
    /// pods of its own node and gives the address of every other peer.
    pub fn peer_pod(&self, f: &FlowCryptoSummary) -> Option<&PodInfo> {
        if let Some(ip) = address(&f.peer_address) {
            return self.cluster.pod_by_ip(ip);
        }
        let (ns, pod) = f.peer_identity.split_once('/')?;
        self.cluster.pod_by_name(ns, pod)
    }

    /// Adds one flow of the probe on `node`. `now` is the receive time.
    pub fn ingest_flow(
        &mut self,
        node: &str,
        f: &FlowCryptoSummary,
        now: Secs,
    ) -> Result<(), Reject> {
        let key = self.flow_workload(node, f)?;
        let transport = f.transport();
        let role = f.role();
        let mut tunnel = f.tunnel();
        let peer = self.peer_pod(f).map(|p| {
            let local = self.cluster.workload_nodes(&key);
            // Cilium encrypts traffic between pods on two nodes with WireGuard, not on one node.
            if tunnel == Tunnel::None
                && !local.contains(&p.node)
                && self.cluster.wireguard_nodes.contains(&p.node)
                && local
                    .iter()
                    .all(|n| self.cluster.wireguard_nodes.contains(n))
            {
                tunnel = Tunnel::Wireguard;
            }
            self.cluster.spiffe(p)
        });
        let posture = Posture {
            transport,
            role,
            tls_version: f.tls_version as u16,
            cipher_suite: f.cipher_suite as u16,
            named_group: f.named_group as u16,
            tunnel,
            cert_sig_oid: f.cert_sig_oid.clone(),
            ssh_kex: f.ssh_kex.clone(),
            ssh_host_key_alg: f.ssh_host_key_alg.clone(),
            quic_version: if transport == Transport::Quic {
                f.quic_version
            } else {
                0
            },
        };
        let limits = self.limits;
        let hs = handshakes(f);
        // A lost first segment is evidence of the path. It does not prove that the socket was
        // for TLS, so it does not put a workload into the inventory.
        if hs == 0
            && f.outcome_unknown_count == 0
            && f.guard_blocked_count == 0
            && !self.workloads.contains_key(&key)
        {
            return Ok(());
        }
        let w = workload_mut(&mut self.workloads, &limits, &key)?;
        if hs > 0 || f.outcome_unknown_count > 0 {
            w.last_handshake = w.last_handshake.max(now);
        }
        // ztunnel accepts HBONE for the workload, so no policy changes the groups of these callers.
        if role == Role::Server && tunnel != Tunnel::Hbone {
            if w.evidence.since == 0 && hs > 0 {
                w.evidence.since = now;
                w.unsaved = true;
            }
            let b = bucket(w, limits.slot(now));
            b.handshakes += hs;
            b.retrans += f.handshake_retrans_count;
            b.psk += f.psk_resumed_count;
            b.psk_ke += f.psk_ke_count;
            if transport == Transport::Quic {
                b.quic_handshakes += hs;
                b.quic_retries += f.quic_retry_count;
            }
            b.quic_listener |= f.is_quic_listener;
            b.by_class[posture.group_class() as usize] += hs;
            if f.min_observed_mss_bytes > 0 && hs > 0 {
                let mss = f.min_observed_mss_bytes;
                if b.mss.len() < MSS_VALUES_PER_BUCKET || b.mss.contains_key(&mss) {
                    *b.mss.entry(mss).or_default() += hs;
                } else {
                    // A full table folds the value into the next lower one, so the
                    // percentile never rises above the truth.
                    let lower = b.mss.range(..mss).next_back().map(|(k, _)| *k);
                    *b.mss.entry(lower.unwrap_or(mss)).or_default() += hs;
                }
            }
            let draft = |g: &u32| registry::group(*g as u16).is_some_and(|g| g.class as u8 == 1);
            b.obsolete |= posture.group_class() == GroupClass::ObsoleteDraft
                || f.offered_groups.iter().any(draft)
                || f.caller_offered_groups.iter().any(draft);
            let legacy = matches!(
                posture.group_class(),
                GroupClass::Classical | GroupClass::ObsoleteDraft
            ) || posture.tls_version < 0x0304;
            let id = peer.as_deref().unwrap_or(&f.peer_identity);
            let (g, v) = (posture.named_group, posture.tls_version);
            if legacy && hs > 0 && transport != Transport::Ssh {
                let no_offer = if offers_pq(f) { 0 } else { hs };
                b.no_offer += no_offer;
                let same =
                    |c: &&mut LegacyCaller| (&*c.peer, c.named_group, c.tls_version) == (id, g, v);
                if let Some(c) = b.legacy.iter_mut().find(same) {
                    c.handshakes += hs;
                    c.no_offer += no_offer;
                } else if b.legacy.len() < LEGACY_PER_BUCKET {
                    b.legacy.push(LegacyCaller {
                        peer: id.into(),
                        named_group: g,
                        tls_version: v,
                        handshakes: hs,
                        no_offer,
                    });
                }
            }
            // The probe lost track of a connection with an unknown outcome. Its caller still counts.
            let connections = hs.saturating_add(f.outcome_unknown_count);
            if legacy && connections > 0 && transport != Transport::Ssh && !offers_pq(f) {
                w.unsaved |= w.evidence.add((id.to_owned(), g, v), connections, now);
            }
        }
        if !f.jwt_alg.is_empty()
            && (w.jwt_algs.len() < JWT_ALGS || w.jwt_algs.contains_key(&f.jwt_alg))
        {
            w.changed |= w.jwt_algs.insert(f.jwt_alg.clone(), now).is_none();
        }
        if f.handshake_success_count == 0 {
            return Ok(());
        }
        if role == Role::Server {
            let chain = f.server_certificates.iter().filter_map(cert_summary);
            w.changed |= saw(&mut w.seen_certs, chain, CertSource::Wire, now);
        }
        match peer {
            Some(peer) => {
                let k = EdgeKey::new(peer, &posture);
                upsert_edge(w, &mut self.edges, &limits, k, posture, now, None).map(|_| ())
            }
            None if role == Role::Server => upsert_posture(w, &limits, posture, now),
            None if address(&f.peer_address).is_some_and(|ip| self.cluster.outside(ip)) => {
                if posture.kem_level() == 0 {
                    let k = (
                        f.peer_identity.clone(),
                        posture.named_group,
                        posture.tls_version,
                    );
                    w.destinations.add(k, f.handshake_success_count, now);
                }
                upsert_posture(w, &limits, posture, now)
            }
            // A Service or a node: the document of the server names the client.
            None => Ok(()),
        }
    }

    /// Records the latest kernel guard self-test of a node.
    pub fn guard_result(&mut self, node: &str, r: KernelGuardSelfTest) {
        self.cluster.guard.insert(node.to_owned(), r);
    }

    /// Adds one access log record of the Envoy pod `envoy`. Returns the ratchet violations, and
    /// the policy of a canary filter chain of the record, for `proxy_canary_chain_handshakes`.
    pub fn ingest_access_log(
        &mut self,
        envoy: &PodInfo,
        r: &AccessLog,
        callee_sig: Option<u8>,
        now: Secs,
    ) -> Result<(Vec<Downgrade>, Option<PolicyRef>), Reject> {
        let me = self.cluster.spiffe(envoy);
        let policy = self.cluster.policy_of(envoy).cloned();
        let canary = r
            .filter_chain
            .as_deref()
            .and_then(|c| c.strip_prefix("epitaxy-canary-"))
            .and_then(|c| c.rsplit_once('-'))
            .filter(|(_, n)| n.parse::<u32>().is_ok())
            .and_then(|(name, _)| {
                self.cluster
                    .policies
                    .values()
                    .find(|p| {
                        p.name == name && p.selects(envoy, &self.cluster.envoy_gateway_namespace)
                    })
                    .map(|p| (p.namespace.clone(), p.name.clone(), p.generation))
            });
        let limits = self.limits;
        let key = envoy.workload.clone();
        let mut events = Vec::new();
        let legs = [
            (
                Role::Server,
                &r.downstream_version,
                &r.downstream_group,
                &r.downstream_cipher,
                &r.downstream_peer,
            ),
            (
                Role::Client,
                &r.upstream_version,
                &r.upstream_group,
                &None,
                &r.upstream_peer,
            ),
        ];
        for (role, version, group, cipher, peer) in legs {
            let Some(version) = version.as_deref().and_then(tls_version) else {
                continue;
            };
            let named_group = group.as_deref().and_then(group_codepoint).unwrap_or(0);
            let posture = Posture {
                transport: Transport::TcpTls,
                role,
                tls_version: version,
                cipher_suite: cipher.as_deref().and_then(cipher_codepoint).unwrap_or(0),
                named_group,
                tunnel: Tunnel::None,
                cert_sig_oid: String::new(),
                ssh_kex: String::new(),
                ssh_host_key_alg: String::new(),
                quic_version: 0,
            };
            let peer = peer
                .as_ref()
                .filter(|p| p.starts_with("spiffe://") && p.len() <= 512);
            let w = workload_mut(&mut self.workloads, &limits, &key)?;
            w.last_handshake = w.last_handshake.max(now);
            let Some(peer) = peer else {
                if role == Role::Server {
                    upsert_posture(w, &limits, posture, now)?;
                }
                continue;
            };
            let mark = Mark {
                kem: posture.kem_level(),
                sig: if role == Role::Server {
                    callee_sig
                } else {
                    None
                },
                tls: version,
            };
            let k = EdgeKey::new(peer.clone(), &posture);
            let previous = upsert_edge(w, &mut self.edges, &limits, k, posture, now, Some(mark))?;
            if let (Some(prev), Some(p)) = (previous, policy.as_ref().filter(|p| p.enforced()))
                && mark.below(&prev)
            {
                let (caller, callee) = if role == Role::Server {
                    (peer.clone(), me.clone())
                } else {
                    (me.clone(), peer.clone())
                };
                events.push(Downgrade {
                    namespace: p.namespace.clone(),
                    caller,
                    callee,
                    previous: prev,
                    current: mark,
                    named_group,
                    action: p.downgrade_mode.clone(),
                });
            }
        }
        Ok((events, canary))
    }

    /// Records a window of the default probe of `node`. `lost` tells that a handshake in it can be
    /// absent from the flows. Returns the workloads whose caller evidence starts again.
    pub fn covered(
        &mut self,
        node: &str,
        start: Secs,
        end: Secs,
        lost: bool,
        now: Secs,
    ) -> BTreeSet<WorkloadKey> {
        let period = self.limits.evidence_period;
        if !self.cluster.covered(node, start, end, period, now) && !lost {
            return BTreeSet::new();
        }
        // The first window of a new node comes a short time after its first pods.
        let affected =
            |p: &&PodInfo| p.node == node && (lost || p.started.saturating_add(MAX_GAP) < start);
        let pods = self.cluster.pods.values().filter(affected);
        let mut keys: BTreeSet<WorkloadKey> = pods.map(|p| p.workload.clone()).collect();
        keys.retain(|k| {
            let w = self.workloads.get_mut(k).filter(|w| w.evidence.since > 0);
            w.is_some_and(|w| {
                w.evidence.restart(now);
                w.unsaved = true;
                true
            })
        });
        keys
    }

    /// Removes edges and postures older than the edge TTL, and workloads with nothing left.
    pub fn expire(&mut self, now: Secs) {
        for w in self.cluster.expire_pods(now, self.limits.edge_ttl) {
            if let Some(w) = self.workloads.get_mut(&w) {
                w.changed = true;
            }
        }
        let cutoff = now.saturating_sub(self.limits.edge_ttl);
        let evidence_cutoff = now.saturating_sub(self.limits.evidence_period);
        let slot = self.limits.slot(now);
        self.cluster.forget_nodes(now);
        let cluster = &self.cluster;
        let edges = &mut self.edges;
        self.workloads.retain(|k, w| {
            let before = w.edges.len();
            w.edges.retain(|_, e| e.last >= cutoff);
            *edges -= before - w.edges.len();
            let postures = |w: &Workload| w.accepted.len() + w.outbound.len() + w.jwt_algs.len();
            let postures_before = postures(w);
            w.accepted.retain(|_, t| *t >= cutoff);
            w.outbound.retain(|_, t| *t >= cutoff);
            w.jwt_algs.retain(|_, t| *t >= cutoff);
            w.destinations.map.retain(|_, (_, t)| *t >= cutoff);
            let e = &mut w.evidence;
            e.callers.map.retain(|_, (_, t)| *t >= evidence_cutoff);
            if e.omitted < evidence_cutoff {
                e.omitted = 0;
            }
            e.until = now;
            let silent = cluster.unobserved(k, now);
            if e.since > 0 && silent != e.unobserved {
                e.restart(now);
                e.unobserved = silent;
                w.unsaved = true;
            }
            for certs in [&mut w.seen_certs, &mut w.peer_certs] {
                let before = certs.len();
                certs.retain(|_, c| match c.cert.source {
                    CertSource::Wire => c.last >= cutoff,
                    _ => c.last + DISCOVERED_TTL >= now,
                });
                w.changed |= before != certs.len();
            }
            w.changed |= before != w.edges.len() || postures_before != postures(w);
            w.buckets.retain(|b| b.slot + WINDOW_SLOTS > slot);
            let pending = w.pending_marks.len();
            w.pending_marks.retain(|_, (_, t)| *t >= cutoff);
            w.unsaved |= pending != w.pending_marks.len();
            !(w.edges.is_empty()
                && w.pending_marks.is_empty()
                && w.accepted.is_empty()
                && w.outbound.is_empty()
                && w.evidence.callers.is_empty()
                && w.buckets.is_empty()
                && cluster.workload_pods(k).next().is_none())
        });
    }

    /// Restores the marks that the summary status of a workload held for the next publication.
    pub fn restore_marks(
        &mut self,
        key: &WorkloadKey,
        marks: Vec<(EdgeKey, Mark)>,
        now: Secs,
    ) -> Result<(), Reject> {
        let w = workload_mut(&mut self.workloads, &self.limits, key)?;
        for (k, m) in marks.into_iter().take(PENDING_MARKS) {
            if let Some(e) = w.edges.get_mut(&k) {
                e.mark = Some(m.max(e.mark));
            }
            w.pending_marks.insert(k, (m, now));
        }
        Ok(())
    }

    /// Restores the classical destinations that the summary status of a workload held.
    pub fn restore_destinations(
        &mut self,
        key: &WorkloadKey,
        peers: Vec<(CallerKey, (u64, Secs))>,
    ) -> Result<(), Reject> {
        let w = workload_mut(&mut self.workloads, &self.limits, key)?;
        for (k, (handshakes, last)) in peers {
            w.destinations.add(k, handshakes, last);
        }
        Ok(())
    }

    /// Restores the evidence that the summary status of a workload held.
    pub fn restore_evidence(&mut self, key: &WorkloadKey, e: CallerEvidence) -> Result<(), Reject> {
        workload_mut(&mut self.workloads, &self.limits, key)?.evidence = e;
        Ok(())
    }

    /// The time of the last handshake of each entry of a snapshot, in its order.
    pub fn last_seen(&self, key: &WorkloadKey, entries: &[Entry]) -> Vec<Secs> {
        let Some(w) = self.workloads.get(key) else {
            return Vec::new();
        };
        let last = |(peer, p, _): &Entry| match peer {
            Some(peer) => w.edges.get(&EdgeKey::new(peer.clone(), p)).map(|e| e.last),
            None if p.role == Role::Client => w.outbound.get(p).copied(),
            None => w.accepted.get(p).copied(),
        };
        entries.iter().filter_map(last).collect()
    }

    /// Restores the posture and ratchet marks of a workload from its latest published CBOM. An
    /// edge that a handshake updated since the failover keeps its newer posture. `last_seen` has
    /// the time of each posture. A missing time is `now`.
    pub fn restore(
        &mut self,
        key: &WorkloadKey,
        postures: Vec<Entry>,
        last_seen: &[Secs],
        now: Secs,
    ) -> Result<(), Reject> {
        let limits = self.limits;
        let w = workload_mut(&mut self.workloads, &limits, key)?;
        w.changed = true;
        for (i, (peer, posture, mark)) in postures.into_iter().enumerate() {
            let last = last_seen.get(i).map_or(now, |t| now.min(*t));
            let Some(peer) = peer else {
                upsert_posture(w, &limits, posture, last)?;
                continue;
            };
            let k = EdgeKey::new(peer, &posture);
            if let Some(e) = w.edges.get_mut(&k) {
                e.mark = mark.map_or(e.mark, |m| Some(m.max(e.mark)));
                continue;
            }
            if self.edges >= limits.max_edges || w.edges.len() >= limits.max_edges_per_workload {
                return Err("edge_limit");
            }
            let pending = w.pending_marks.get(&k).map(|(m, _)| *m);
            let mark = mark.map_or(pending, |m| Some(m.max(pending)));
            w.edges.insert(
                k,
                Edge {
                    posture,
                    last,
                    mark,
                },
            );
            self.edges += 1;
        }
        Ok(())
    }

    /// The evidence of the summary window of a workload.
    pub fn evidence(&self, key: &WorkloadKey, now: Secs) -> Evidence {
        let mut e = Evidence::default();
        let Some(w) = self.workloads.get(key) else {
            return e;
        };
        let slot = self.limits.slot(now);
        let mut mss: BTreeMap<u32, u64> = BTreeMap::new();
        let mut legacy: HashMap<CallerKey, (u64, u64)> = HashMap::new();
        for b in w.buckets.iter().filter(|b| b.slot + WINDOW_SLOTS > slot) {
            e.handshakes += b.handshakes;
            e.retrans += b.retrans;
            e.psk += b.psk;
            e.psk_ke += b.psk_ke;
            e.quic_handshakes += b.quic_handshakes;
            e.quic_retries += b.quic_retries;
            for (i, c) in b.by_class.iter().enumerate() {
                e.by_class[i] += c;
            }
            for (m, n) in &b.mss {
                *mss.entry(*m).or_default() += n;
            }
            for c in &b.legacy {
                let n = legacy
                    .entry((c.peer.to_string(), c.named_group, c.tls_version))
                    .or_default();
                n.0 += c.handshakes;
                n.1 += c.no_offer;
            }
            e.no_offer += b.no_offer;
            e.obsolete |= b.obsolete;
            e.quic_listener |= b.quic_listener;
        }
        e.mss_min = mss.keys().next().copied().unwrap_or(0);
        e.mss_p1 = percentile(&mss, 1);
        let mut legacy: Vec<_> = legacy.into_iter().collect();
        legacy.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        legacy.truncate(10);
        e.legacy = legacy;
        e
    }
}

fn workload_mut<'a>(
    workloads: &'a mut HashMap<WorkloadKey, Workload>,
    limits: &Limits,
    key: &WorkloadKey,
) -> Result<&'a mut Workload, Reject> {
    if !workloads.contains_key(key) {
        if workloads.len() >= limits.max_workloads {
            return Err("workload_limit");
        }
        workloads.insert(key.clone(), Workload::default());
    }
    Ok(workloads.get_mut(key).expect("inserted above"))
}

fn bucket(w: &mut Workload, slot: u64) -> &mut Bucket {
    if w.buckets.back().is_none_or(|b| b.slot < slot) {
        w.buckets.push_back(Bucket {
            slot,
            ..Bucket::default()
        });
        while w.buckets.len() as u64 > WINDOW_SLOTS {
            w.buckets.pop_front();
        }
    }
    // A late flow of an earlier slot counts in the newest one.
    w.buckets.back_mut().expect("pushed above")
}

/// Inserts or updates an edge and returns its previous high-water mark.
fn upsert_edge(
    w: &mut Workload,
    edges: &mut usize,
    limits: &Limits,
    k: EdgeKey,
    posture: Posture,
    now: Secs,
    mark: Option<Mark>,
) -> Result<Option<Mark>, Reject> {
    if let Some(e) = w.edges.get_mut(&k) {
        let previous = e.mark;
        w.changed |= e.posture != posture;
        e.posture = posture;
        e.last = e.last.max(now);
        if let Some(m) = mark {
            e.mark.get_or_insert(m).raise(&m);
        }
        if e.mark != previous {
            w.changed = true;
            let raised = e.mark.expect("a mark only rises");
            w.mark_raised(&k, raised, now);
        }
        return Ok(previous);
    }
    if *edges >= limits.max_edges {
        return Err("edge_limit");
    }
    if w.edges.len() >= limits.max_edges_per_workload {
        return Err("workload_edge_limit");
    }
    // After a crash, the status can hold the mark of an edge that no document has.
    let previous = w.pending_marks.get(&k).map(|(m, _)| *m);
    let mark = mark.map_or(previous, |m| Some(m.max(previous)));
    if let Some(m) = mark.filter(|_| mark != previous) {
        w.mark_raised(&k, m, now);
    }
    w.edges.insert(
        k,
        Edge {
            posture,
            last: now,
            mark,
        },
    );
    *edges += 1;
    w.changed = true;
    Ok(previous)
}

/// Records a posture without a verified peer.
fn upsert_posture(w: &mut Workload, limits: &Limits, p: Posture, now: Secs) -> Result<(), Reject> {
    let (postures, max, reject) = if p.role == Role::Client {
        (&mut w.outbound, OUTBOUND_POSTURES, "outbound_posture_limit")
    } else {
        let max = limits.max_postures_per_workload;
        (&mut w.accepted, max, "posture_limit")
    };
    if let Some(last) = postures.get_mut(&p) {
        *last = now.max(*last);
        return Ok(());
    }
    if postures.len() >= max {
        return Err(reject);
    }
    postures.insert(p, now);
    w.changed = true;
    Ok(())
}

/// The smallest value whose cumulative weight reaches `pct` percent of the total. 0 without data.
pub fn percentile(weights: &BTreeMap<u32, u64>, pct: u64) -> u32 {
    let total: u128 = weights.values().map(|&n| u128::from(n)).sum();
    if total == 0 {
        return 0;
    }
    let need = (total * u128::from(pct)).div_ceil(100).max(1);
    let mut acc = 0u128;
    for (v, n) in weights {
        acc += u128::from(*n);
        if acc >= need {
            return *v;
        }
    }
    0
}

/// Identity, selected group and TLS version of a caller or a destination.
pub type CallerKey = (String, u16, u16);

/// Window sums of one workload, before the ratio and percentile arithmetic of the status.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Evidence {
    pub handshakes: u64,
    pub retrans: u64,
    pub psk: u64,
    pub psk_ke: u64,
    pub quic_handshakes: u64,
    pub quic_retries: u64,
    pub by_class: [u64; 4],
    pub mss_min: u32,
    pub mss_p1: u32,
    pub obsolete: bool,
    pub quic_listener: bool,
    /// Handshakes of each caller, and those without a hybrid offer.
    pub legacy: Vec<(CallerKey, (u64, u64))>,
    pub no_offer: u64,
}

/// Envoy prints `TLSv1.3`; QUIC listeners log the same text.
pub fn tls_version(s: &str) -> Option<u16> {
    Some(match s {
        "TLSv1.3" => 0x0304,
        "TLSv1.2" => 0x0303,
        "TLSv1.1" => 0x0302,
        "TLSv1" => 0x0301,
        _ => return None,
    })
}

/// Envoy logs BoringSSL group names; the registry has both those and the IANA names.
pub fn group_codepoint(s: &str) -> Option<u16> {
    registry::group_by_envoy_name(s)
        .or_else(|| registry::group_by_name(s))
        .map(|g| g.codepoint)
}

/// Envoy logs the IANA cipher suite name. Only the TLS 1.3 suites are in the registry.
pub fn cipher_codepoint(s: &str) -> Option<u16> {
    (0x1301..=0x1305).find(|&c| registry::cipher_suite(c).is_some_and(|x| x.name == s))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pod(uid: &str, ns: &str, name: &str, node: &str, ip: &str, w: &str) -> PodInfo {
        PodInfo {
            uid: uid.into(),
            namespace: ns.into(),
            name: name.into(),
            node: node.into(),
            ips: vec![ip.parse().unwrap()],
            labels: BTreeMap::from([("app".into(), w.into())]),
            service_account: w.into(),
            workload: WorkloadKey::new(ns, "Deployment", w),
            owner: None,
            secrets: vec![],
            sa_token: true,
            mirror: false,
            started: 0,
        }
    }

    fn flow(w: &str, peer: &str) -> FlowCryptoSummary {
        FlowCryptoSummary {
            workload_namespace: "shop".into(),
            workload_name: w.into(),
            workload_kind: "Deployment".into(),
            peer_identity: peer.into(),
            tls_version: 0x0304,
            cipher_suite: 0x1301,
            named_group: 0x11EC,
            transport: Transport::TcpTls as i32,
            role: Role::Server as i32,
            handshake_success_count: 10,
            ..Default::default()
        }
    }

    /// A flow with a peer that is not a pod of the node of the probe.
    fn flow_from(w: &str, ip: [u8; 4]) -> FlowCryptoSummary {
        FlowCryptoSummary {
            peer_address: ip.into(),
            ..flow(w, &format!("{}.{}.{}.0/24", ip[0], ip[1], ip[2]))
        }
    }

    fn model() -> Model {
        let mut m = Model::new(Limits::default(), "cluster.local");
        m.cluster
            .upsert_pod(pod("u1", "shop", "api-1", "n1", "10.0.0.1", "api"));
        m.cluster
            .upsert_pod(pod("u2", "shop", "web-1", "n2", "10.0.0.2", "web"));
        m
    }

    #[test]
    fn probe_may_report_only_workloads_on_its_node() {
        let mut m = model();
        assert_eq!(
            m.ingest_flow("n2", &flow("api", "shop/web-1"), 100),
            Err("workload_not_on_node")
        );
        let mut host = flow("n2", "");
        host.workload_kind = "Host".into();
        assert_eq!(m.ingest_flow("n1", &host, 100), Err("host_of_another_node"));
        assert_eq!(m.ingest_flow("n2", &host, 100), Ok(()));
        m.ingest_flow("n1", &flow("api", "shop/web-1"), 100)
            .unwrap();
        let w = &m.workloads[&WorkloadKey::new("shop", "Deployment", "api")];
        let peers: Vec<_> = w.edges.keys().map(|k| k.peer.as_str()).collect();
        assert_eq!(peers, ["spiffe://cluster.local/ns/shop/sa/web"]);
    }

    #[test]
    fn a_finished_pod_reports_its_last_flows() {
        let mut m = model();
        let f = flow("api", "shop/web-1");
        let ip = "10.0.0.1".parse().unwrap();
        m.cluster.end_pod("u1", false, 100);
        m.cluster.end_pod("u2", true, 100);
        m.expire(159);
        assert_eq!(m.ingest_flow("n1", &f, 159), Ok(()));
        let w = &m.workloads[&WorkloadKey::new("shop", "Deployment", "api")];
        assert_eq!(w.edges.len(), 1, "the deleted peer still has its identity");

        // A new pod takes the address and the name at once, and the old one takes nothing back.
        m.cluster
            .upsert_pod(pod("u3", "shop", "api-1", "n2", "10.0.0.1", "new"));
        m.cluster
            .finish_pod(pod("u4", "shop", "old-1", "n1", "10.0.0.1", "old"), 100);
        assert_eq!(m.cluster.pod_by_ip(ip).unwrap().uid, "u3");
        m.expire(160);
        assert_eq!(m.ingest_flow("n1", &f, 160), Err("workload_not_on_node"));
        assert_eq!(m.cluster.pod_by_ip(ip).unwrap().uid, "u3");
        assert_eq!(m.cluster.pod_by_name("shop", "api-1").unwrap().uid, "u3");
    }

    #[test]
    fn a_cron_job_keeps_its_document_between_two_runs() {
        use crate::cbom::{Snapshot, document};
        let mut m = model();
        let key = WorkloadKey::new("shop", "CronJob", "backup");
        let run = |uid: &str| {
            let mut p = pod(uid, "shop", uid, "n1", "10.0.0.9", "backup");
            p.workload = key.clone();
            p
        };
        let mut f = flow("backup", "shop/web-1");
        f.workload_kind = "CronJob".into();
        m.cluster.cluster_tokens = vec![TokenAlg {
            issuer: "https://issuer".into(),
            alg: "RS256".into(),
            algorithm: None,
        }];
        let digest = |m: &Model| document(&Snapshot::of(m, &key), 0).unwrap().digest;

        m.cluster.upsert_pod(run("r1"));
        m.ingest_flow("n1", &f, 100).unwrap();
        let first = digest(&m);
        m.cluster.end_pod("r1", true, 100);
        m.expire(400);
        assert_eq!(digest(&m), first);
        assert_eq!(m.ingest_flow("n1", &f, 400), Err("workload_not_on_node"));
        assert!(m.cluster.existing_pod(&key).is_none());
        assert!(m.cluster.pod_by_ip("10.0.0.9".parse().unwrap()).is_none());

        m.cluster.upsert_pod(run("r2"));
        m.expire(401);
        let uids: Vec<_> = m.cluster.workload_pods(&key).map(|p| &p.uid).collect();
        assert_eq!(uids, ["r2"]);
        assert_eq!(digest(&m), first);
        m.cluster.end_pod("r2", true, 500);
        m.expire(500 + m.limits.edge_ttl);
        assert!(m.cluster.workload_pods(&key).next().is_none());
    }

    #[test]
    fn unverified_peers_add_only_server_posture() {
        let mut m = model();
        m.ingest_flow("n1", &flow("api", "203.0.113.0/24"), 100)
            .unwrap();
        m.ingest_flow("n1", &flow("api", "shop/gone"), 100).unwrap();
        m.ingest_flow("n1", &flow_from("api", [203, 0, 113, 9]), 100)
            .unwrap();
        let mut bad = flow_from("api", [10, 0, 0, 2]);
        bad.peer_address.pop();
        assert!(m.ingest_flow("n1", &bad, 100).is_err());
        let mut client = flow("api", "198.51.100.0/24");
        client.role = Role::Client as i32;
        m.ingest_flow("n1", &client, 100).unwrap();
        let w = &m.workloads[&WorkloadKey::new("shop", "Deployment", "api")];
        assert!(w.edges.is_empty());
        assert_eq!(w.accepted.len(), 1);
    }

    /// A connection that leaves the cluster is in the document and has a level of its own. Its
    /// address changes nothing in the document, and a Service or a node is not a destination.
    #[test]
    fn outbound_connections_have_their_own_level() {
        use crate::cbom::{Snapshot, document, parse};
        let mut m = model();
        let key = WorkloadKey::new("shop", "Deployment", "api");
        let ingest = |m: &mut Model, ip: [u8; 4], group, now| {
            let mut f = flow_from("api", ip);
            f.role = Role::Client as i32;
            f.named_group = group;
            m.ingest_flow("n1", &f, now).unwrap();
        };
        ingest(&mut m, [198, 51, 100, 7], 0x001D, 100);
        assert!(
            m.workloads[&key].outbound.is_empty(),
            "no Service range yet"
        );
        let range = ("10.96.0.0".parse().unwrap(), 12);
        m.cluster
            .service_ranges
            .insert("kubernetes".into(), vec![range]);
        m.cluster.node_ips.insert("192.0.2.1".parse().unwrap());
        for ip in [
            [10, 111, 3, 4],
            [192, 0, 2, 1],
            [127, 0, 0, 1],
            [169, 254, 169, 254],
        ] {
            ingest(&mut m, ip, 0x001D, 100);
        }
        assert!(m.workloads[&key].outbound.is_empty());

        m.ingest_flow("n1", &flow("api", "203.0.113.0/24"), 100)
            .unwrap();
        ingest(&mut m, [198, 51, 100, 7], 0x001D, 100);
        let s = Snapshot::of(&m, &key);
        assert_eq!((s.min_kem_level(), s.outbound_kem_level()), (3, Some(0)));
        let doc = document(&s, 100).unwrap();
        ingest(&mut m, [198, 51, 100, 7], 0x001D, 101);
        for i in 0..200 {
            ingest(&mut m, [11, i, 2, 3], 0x001D, 101);
        }
        ingest(&mut m, [198, 51, 100, 8], 0x001D, 102);
        assert_eq!(
            document(&Snapshot::of(&m, &key), 102).unwrap().digest,
            doc.digest
        );
        let w = &m.workloads[&key];
        let top = w.destinations.top();
        assert_eq!(top.len(), PEERS);
        assert_eq!(
            top[0],
            (&("198.51.100.0/24".into(), 0x001D, 0x0304), (30, 102))
        );

        let mut restored = model();
        restored
            .restore(&key, parse(&doc.json).unwrap().2, &[], 200)
            .unwrap();
        assert_eq!(
            document(&Snapshot::of(&restored, &key), 200)
                .unwrap()
                .digest,
            doc.digest
        );
        restored.expire(200 + 24 * 3600 + 1);
        assert_eq!(Snapshot::of(&restored, &key).outbound_kem_level(), None);
    }

    #[test]
    fn wireguard_between_nodes_with_keys() {
        let mut m = model();
        m.cluster.wireguard_nodes = HashSet::from(["n1".into(), "n2".into()]);
        m.ingest_flow("n1", &flow_from("api", [10, 0, 0, 2]), 100)
            .unwrap();
        let w = &m.workloads[&WorkloadKey::new("shop", "Deployment", "api")];
        let (k, e) = w.edges.iter().next().unwrap();
        assert_eq!(k.peer, "spiffe://cluster.local/ns/shop/sa/web");
        assert_eq!(e.posture.tunnel, Tunnel::Wireguard);
        m.cluster.wireguard_nodes.remove("n2");
        m.ingest_flow("n1", &flow_from("api", [10, 0, 0, 2]), 101)
            .unwrap();
        let w = &m.workloads[&WorkloadKey::new("shop", "Deployment", "api")];
        assert_eq!(
            w.edges.values().next().unwrap().posture.tunnel,
            Tunnel::None
        );
    }

    #[test]
    fn hbone_and_the_tls_inside_it_are_two_edges() {
        let mut m = model();
        let key = WorkloadKey::new("shop", "Deployment", "api");
        let inner = flow_from("api", [10, 0, 0, 2]);
        let outer = FlowCryptoSummary {
            tunnel: Tunnel::Hbone as i32,
            named_group: 0x001D,
            ..inner.clone()
        };
        for f in [&inner, &outer, &inner] {
            m.ingest_flow("n1", f, 60).unwrap();
        }
        let w = &m.workloads[&key];
        let mut edges: Vec<_> = w
            .edges
            .values()
            .map(|e| (e.posture.tunnel, e.posture.named_group))
            .collect();
        edges.sort();
        assert_eq!(edges, [(Tunnel::None, 0x11EC), (Tunnel::Hbone, 0x001D)]);
        let e = m.evidence(&key, 60);
        assert_eq!((e.handshakes, e.legacy.len()), (20, 0));

        let entries = w
            .edges
            .iter()
            .map(|(k, e)| (Some(k.peer.clone()), e.posture.clone(), e.mark))
            .collect();
        let mut next = model();
        next.restore(&key, entries, &[], 61).unwrap();
        assert_eq!(next.workloads[&key].edges.len(), 2);
    }

    #[test]
    fn flood_stays_inside_the_limits() {
        let limits = Limits {
            max_workloads: 3,
            max_edges: 50,
            max_edges_per_workload: 20,
            max_postures_per_workload: 4,
            ..Limits::default()
        };
        let mut m = Model::new(limits, "cluster.local");
        let range = ("10.96.0.0".parse().unwrap(), 12);
        m.cluster
            .service_ranges
            .insert("kubernetes".into(), vec![range]);
        for i in 0..2000 {
            let mut p = pod(
                &format!("p{i}"),
                "shop",
                &format!("p-{i}"),
                "n1",
                &format!("10.1.{}.{}", i / 250, i % 250),
                &format!("w{}", i % 5),
            );
            p.service_account = format!("sa{i}");
            m.cluster.upsert_pod(p);
        }
        let mut rejected: HashMap<Reject, u64> = HashMap::new();
        for i in 0..2000 {
            let mut f = flow(&format!("w{}", i % 5), &format!("shop/p-{i}"));
            f.named_group = [0x11EC, 0x001D, 0x0017, 0x11EB, 0x0018, 0x0200][i % 6];
            if let Err(r) = m.ingest_flow("n1", &f, 100) {
                *rejected.entry(r).or_default() += 1;
            }
            let mut ext = flow(&format!("w{}", i % 5), "198.51.100.0/24");
            ext.cipher_suite = 0x1300 + (i % 1000) as u32;
            if let Err(r) = m.ingest_flow("n1", &ext, 100) {
                *rejected.entry(r).or_default() += 1;
            }
            ext.role = Role::Client as i32;
            ext.peer_address = vec![198, 51, 100, (i % 250) as u8];
            if let Err(r) = m.ingest_flow("n1", &ext, 100) {
                *rejected.entry(r).or_default() += 1;
            }
        }
        assert_eq!(m.workloads.len(), 3);
        assert_eq!(m.edge_count(), 50);
        assert!(m.workloads.values().all(|w| w.edges.len() <= 20
            && w.accepted.len() <= 4
            && w.outbound.len() <= OUTBOUND_POSTURES));
        for r in [
            "workload_limit",
            "edge_limit",
            "posture_limit",
            "outbound_posture_limit",
        ] {
            assert!(
                rejected.get(r).copied().unwrap_or(0) > 0,
                "{r}: {rejected:?}"
            );
        }
        m.expire(100 + 24 * 3600 + 1);
        assert_eq!(m.edge_count(), 0);
        assert!(
            m.workloads
                .values()
                .all(|w| w.edges.is_empty() && w.accepted.is_empty())
        );
    }

    #[test]
    fn percentile_edges() {
        assert_eq!(percentile(&BTreeMap::new(), 1), 0);
        assert_eq!(percentile(&BTreeMap::from([(1460, 1)]), 1), 1460);
        // 1 of 100 at 1200: the 1st percentile is that value.
        assert_eq!(
            percentile(&BTreeMap::from([(1200, 1), (1460, 99)]), 1),
            1200
        );
        // 1 of 101: below 1 percent, so the next value.
        assert_eq!(
            percentile(&BTreeMap::from([(1200, 1), (1460, 100)]), 1),
            1460
        );
        assert_eq!(
            percentile(&BTreeMap::from([(1200, u64::MAX), (1460, u64::MAX)]), 1),
            1200
        );
    }

    #[test]
    fn evidence_window_and_weights() {
        let mut m = model();
        let mut f = flow("api", "shop/web-1");
        f.min_observed_mss_bytes = 1300;
        f.handshake_success_count = 1;
        f.handshake_retrans_count = 3;
        m.ingest_flow("n1", &f, 60).unwrap();
        let mut g = flow("api", "203.0.113.0/24");
        g.min_observed_mss_bytes = 1460;
        g.handshake_success_count = 98;
        g.abort_close_count = 1;
        g.named_group = 0x001D;
        g.transport = Transport::Quic as i32;
        g.quic_retry_count = 90;
        // 40 of the 99 handshakes come from summaries in which a caller offered a hybrid group.
        let mut h = g.clone();
        h.offered_groups = vec![0x11EC, 0x001D];
        (h.handshake_success_count, g.handshake_success_count) = (40, 58);
        (h.abort_close_count, h.quic_retry_count) = (0, 0);
        m.ingest_flow("n1", &h, 61).unwrap();
        m.ingest_flow("n1", &g, 61).unwrap();
        let key = WorkloadKey::new("shop", "Deployment", "api");
        let e = m.evidence(&key, 120);
        assert_eq!(
            (e.handshakes, e.retrans, e.mss_min, e.mss_p1),
            (100, 3, 1300, 1300)
        );
        assert_eq!((e.quic_handshakes, e.quic_retries), (99, 90));
        assert_eq!(e.by_class, [99, 0, 1, 0]);
        assert_eq!(
            e.legacy,
            vec![(("203.0.113.0/24".into(), 0x001D, 0x0304), (99, 59))]
        );
        assert_eq!(e.no_offer, 59);
        // Ten minutes later the slot has left the window.
        assert_eq!(m.evidence(&key, 60 + 600).handshakes, 0);
    }

    #[test]
    fn a_lost_first_segment_is_evidence_only_for_a_known_workload() {
        let mut m = model();
        let key = WorkloadKey::new("shop", "Deployment", "api");
        let lost = FlowCryptoSummary {
            tls_version: 0,
            handshake_success_count: 0,
            handshake_retrans_count: 1,
            ..flow("api", "203.0.113.0/24")
        };
        m.ingest_flow("n1", &lost, 60).unwrap();
        assert!(m.workloads.is_empty());
        m.ingest_flow("n1", &flow("api", "203.0.113.0/24"), 60)
            .unwrap();
        m.ingest_flow("n1", &lost, 60).unwrap();
        assert_eq!(m.evidence(&key, 60).retrans, 1);
    }

    /// The cases of `TestSelects` in `internal/agentsync`.
    #[test]
    fn a_policy_selects_only_pods_of_its_owner_or_of_envoy_gateway() {
        let mut m = model();
        m.cluster.envoy_gateway_namespace = "gateways".into();
        for (mode, ns, want) in [
            ("DownstreamListenerWeighted", "shop", true),
            ("DownstreamListenerWeighted", "gateways", true),
            ("DownstreamListenerWeighted", "attacker", false),
            ("DownstreamListenerWeighted", "envoy-gateway-system", false),
            ("ReplicaCanary", "shop", true),
            ("ReplicaCanary", "gateways", false),
        ] {
            m.cluster.policies.insert(
                ("shop".into(), "p".into()),
                Policy {
                    namespace: "shop".into(),
                    name: "p".into(),
                    execution_mode: mode.into(),
                    selector: Some(Selector {
                        labels: BTreeMap::from([("app".into(), "web".into())]),
                        ..Selector::default()
                    }),
                    ..Policy::default()
                },
            );
            let mut web = pod("u", ns, "web-0", "n1", "10.0.0.9", "web");
            assert_eq!(
                m.cluster.policy_of(&web).is_some(),
                want,
                "{mode}, namespace {ns}"
            );
            web.mirror = true;
            assert!(m.cluster.policy_of(&web).is_none(), "mirror pod in {ns}");
        }
    }

    #[test]
    fn ratchet_flags_a_lower_edge_only_when_enforced() {
        let mut m = model();
        let mut envoy = pod(
            "e1",
            "envoy-gateway-system",
            "envoy-1",
            "n1",
            "10.0.0.9",
            "envoy",
        );
        envoy.labels.insert("gw".into(), "edge".into());
        m.cluster.upsert_pod(envoy.clone());
        m.cluster.policies.insert(
            ("shop".into(), "gw".into()),
            Policy {
                namespace: "shop".into(),
                name: "gw".into(),
                stage: "HybridCanary".into(),
                generation: 7,
                execution_mode: "DownstreamListenerWeighted".into(),
                downgrade_mode: "AuditAndAlert".into(),
                selector: Some(Selector {
                    labels: BTreeMap::from([("gw".into(), "edge".into())]),
                    ..Selector::default()
                }),
                ..Policy::default()
            },
        );
        let rec = |group: &str, version: &str| AccessLog {
            connection_id: "1".into(),
            downstream_group: Some(group.into()),
            downstream_version: Some(version.into()),
            downstream_cipher: Some("TLS_AES_128_GCM_SHA256".into()),
            downstream_peer: Some("spiffe://cluster.local/ns/shop/sa/checkout".into()),
            filter_chain: Some("epitaxy-canary-gw-0".into()),
            ..AccessLog::default()
        };
        let (ev, canary) = m
            .ingest_access_log(&envoy, &rec("X25519MLKEM768", "TLSv1.3"), Some(0), 10)
            .unwrap();
        assert!(ev.is_empty());
        assert_eq!(canary, Some(("shop".into(), "gw".into(), 7)));
        let (ev, _) = m
            .ingest_access_log(&envoy, &rec("X25519", "TLSv1.3"), Some(0), 11)
            .unwrap();
        assert!(ev.is_empty(), "the ratchet starts at an enforced stage");
        let mut ev = Vec::new();
        for (stage, events) in [
            ("PurePQCCanary", 0),
            ("TrustSync", 1),
            ("PurePQCEnforced", 1),
            ("HybridEnforced", 1),
        ] {
            m.cluster
                .policies
                .get_mut(&("shop".into(), "gw".into()))
                .unwrap()
                .stage = stage.into();
            (ev, _) = m
                .ingest_access_log(&envoy, &rec("X25519", "TLSv1.2"), Some(0), 12)
                .unwrap();
            assert_eq!(ev.len(), events, "{stage}");
        }
        assert_eq!(
            (ev[0].previous.kem, ev[0].current.kem, ev[0].current.tls),
            (3, 0, 0x0303)
        );
        assert_eq!(
            ev[0].callee,
            "spiffe://cluster.local/ns/envoy-gateway-system/sa/envoy"
        );
        let (ev, _) = m
            .ingest_access_log(&envoy, &rec("X25519MLKEM768", "TLSv1.3"), Some(0), 13)
            .unwrap();
        assert!(ev.is_empty());
        // The mark survives a restore, as a new leader does from the CBOM.
        let w = &m.workloads[&envoy.workload];
        let saved: Vec<_> = w
            .edges
            .iter()
            .map(|(k, e)| (Some(k.peer.clone()), e.posture.clone(), e.mark))
            .collect();
        let mut fresh = model();
        fresh.cluster = std::mem::take(&mut m.cluster);
        fresh.restore(&envoy.workload, saved, &[], 20).unwrap();
        let (ev, _) = fresh
            .ingest_access_log(&envoy, &rec("X25519", "TLSv1.3"), Some(0), 21)
            .unwrap();
        assert_eq!(ev.len(), 1);
    }
}
