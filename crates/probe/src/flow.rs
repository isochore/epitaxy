// SPDX-License-Identifier: Apache-2.0

//! Joins the kernel records of one connection into one [`Observation`]. The kernel decides the
//! outcome of a TLS connection over TCP; for QUIC and SSH the parsers of `wire` do.
//!
//! The three ring buffers have no common order. The kernel submits the chunks of a
//! connection before its summary, but an unfinished record of another CPU can hide
//! them from one drain. A summary therefore waits [`SUMMARY_GRACE`] for its chunks.
//! The join key is the socket cookie, and for QUIC the pair of addresses. All state
//! is bounded: a full table evicts its oldest entry, and every eviction and expiry
//! is counted in [`Stats`].

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use proto::agility::v1::{CertificateSummary, Role, Transport};
use wire::{Dir, QuicDir, QuicFlow, TcpCapture};

/// TCP connections with state in user space. The design target is 10,000 handshakes in progress.
pub const MAX_TCP_CONNS: usize = 16_384;
/// Capture bytes over all TCP connections. The reassembly bitmap adds one eighth.
pub const MAX_CAPTURE_BYTES: usize = 64 << 20;
/// QUIC flows with state in user space.
pub const MAX_QUIC_FLOWS: usize = 4_096;
/// Datagram bytes over all QUIC flows. The kernel sends at most 16 datagrams of
/// 1,500 bytes per flow; a flow keeps at most three copies of each byte.
pub const MAX_QUIC_BYTES: usize = 16 << 20;
/// Certificates of one server chain in an observation, leaf first.
pub const MAX_CHAIN: usize = 4;
/// Longest OID of a certificate. The engine rejects a flow with a longer one, and a hostile
/// server must not suppress its own flows that way.
pub const MAX_OID_BYTES: usize = 128;
/// Longest SSH algorithm name (RFC 4251 section 6).
pub const MAX_SSH_NAME: usize = 64;
/// Subject and issuer strings are cut to this many bytes.
pub const MAX_NAME_BYTES: usize = 256;
/// Capture state without a summary is dropped after this time. The kernel emits
/// every summary at the latest at close.
pub const CONN_EXPIRY: Duration = Duration::from_secs(30);
/// Time that a summary waits for its capture chunks: one more poll of user space,
/// which polls every 100 ms. The local fuse gets each outcome this much later.
pub const SUMMARY_GRACE: Duration = Duration::from_millis(100);

/// The ABI constants of `bpf/abi.h` that the pipeline reads.
pub mod kabi {
    pub const OUT_OK: u8 = 1;
    pub const OUT_ABORT_CLIENT_ALERT: u8 = 2;
    pub const OUT_ABORT_SERVER_ALERT: u8 = 3;
    pub const OUT_ABORT_CLOSE: u8 = 4;
    pub const OUT_BLOCKED: u8 = 5;
    pub const TR_TCP_TLS: u8 = 1;
    pub const TR_SSH: u8 = 3;
    pub const ROLE_CLIENT: u8 = 1;
    pub const ROLE_SERVER: u8 = 2;
    pub const F_SH_SEEN: u32 = 1 << 0;
    pub const F_PSK_SELECTED: u32 = 1 << 2;
    pub const F_DOWNGRADE_SENTINEL: u32 = 1 << 3;
    pub const F_ALERT_PLAINTEXT: u32 = 1 << 4;
    pub const F_HEAD_LOST: u32 = 1 << 6;
    pub const F_CAPTURE_TRUNC: u32 = 1 << 15;
    pub const CHUNK_TRUNCATED: u8 = 0x02;
    pub const QUIC_SHORT: u8 = 4;
    pub const QUIC_START_NONE: u8 = 0;
    pub const QUIC_START_REUSE: u8 = 2;
}

/// The kernel outcome is an abort.
pub fn is_abort(outcome: u8) -> bool {
    Outcome::from_kernel(outcome).is_failure()
}

/// `struct epitaxy_conn_summary`, decoded.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Summary {
    pub cookie: u64,
    pub cgroup_id: u64,
    pub local: Option<SocketAddr>,
    pub remote: Option<SocketAddr>,
    pub transport: u8,
    pub role: u8,
    pub outcome: u8,
    pub flags: u32,
    pub tls_version: u16,
    pub cipher_suite: u16,
    pub selected_group: u16,
    pub group_class: u8,
    pub alert_desc: u8,
    pub hrr_count: u8,
    pub close_kind: u8,
    pub retrans_segs: u16,
    pub mss: u32,
}

/// `struct epitaxy_capture_chunk`, decoded.
#[derive(Debug, Clone, Copy)]
pub struct Chunk<'a> {
    pub cookie: u64,
    pub dir: u8,
    pub stream_off: u32,
    pub flags: u8,
    pub data: &'a [u8],
}

/// `struct epitaxy_quic_dgram`, decoded.
#[derive(Debug, Clone, Copy)]
pub struct Datagram<'a> {
    pub cgroup_id: u64,
    pub local: SocketAddr,
    pub peer: SocketAddr,
    /// 0 ingress, 1 egress.
    pub dir: u8,
    pub pkt_type: u8,
    /// `enum epitaxy_quic_start`.
    pub start: u8,
    pub data: &'a [u8],
}

/// The outcome of one connection. Only the abort outcomes are failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Outcome {
    Ok,
    AbortClientAlert,
    AbortServerAlert,
    AbortClose,
    Blocked,
    Unknown,
}

impl Outcome {
    pub fn is_failure(self) -> bool {
        matches!(
            self,
            Self::AbortClientAlert | Self::AbortServerAlert | Self::AbortClose
        )
    }

    /// Counts as a handshake for the quota. A blocked socket is a guard action, not a handshake.
    pub fn is_handshake(self) -> bool {
        !matches!(self, Self::Unknown | Self::Blocked)
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::AbortClientAlert => "abort_client_alert",
            Self::AbortServerAlert => "abort_server_alert",
            Self::AbortClose => "abort_close",
            Self::Blocked => "blocked",
            Self::Unknown => "unknown",
        }
    }

    fn from_kernel(v: u8) -> Self {
        match v {
            kabi::OUT_OK => Self::Ok,
            kabi::OUT_ABORT_CLIENT_ALERT => Self::AbortClientAlert,
            kabi::OUT_ABORT_SERVER_ALERT => Self::AbortServerAlert,
            kabi::OUT_ABORT_CLOSE => Self::AbortClose,
            kabi::OUT_BLOCKED => Self::Blocked,
            _ => Self::Unknown,
        }
    }

    fn from_wire(o: wire::Outcome) -> Self {
        match o {
            wire::Outcome::Ok => Self::Ok,
            wire::Outcome::AbortClientAlert => Self::AbortClientAlert,
            wire::Outcome::AbortServerAlert => Self::AbortServerAlert,
            wire::Outcome::AbortClose => Self::AbortClose,
            wire::Outcome::Unknown => Self::Unknown,
        }
    }
}

/// Everything that `FlowCryptoSummary` needs from one connection, before attribution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observation {
    pub cgroup_id: u64,
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub transport: Transport,
    pub role: Role,
    pub outcome: Outcome,
    /// The abort happened after a ServerHello.
    pub post_sh: bool,
    pub tls_version: u16,
    pub cipher_suite: u16,
    pub named_group: u16,
    pub group_class: u8,
    /// The ClientHello `supported_groups` without GREASE.
    pub offered_groups: Vec<u16>,
    pub key_share_groups: Vec<u16>,
    pub psk_resumed: bool,
    /// PSK resumption without a new key exchange.
    pub psk_ke: bool,
    /// TLS HelloRetryRequest messages.
    pub hello_retries: u32,
    /// A server QUIC flow that sent a Retry.
    pub quic_retry: bool,
    /// A server QUIC flow that answered a client Initial.
    pub quic_answered: bool,
    /// The alert description of an alert abort; 255 when the alert was encrypted.
    pub alert_desc: Option<u8>,
    pub retrans_segs: u32,
    /// Not a connection: the first segment of a possible ClientHello did not arrive.
    pub head_lost: bool,
    /// `mss_cache` at the outcome; 0 for QUIC.
    pub mss: u32,
    pub capture_truncated: bool,
    pub downgrade_sentinel: bool,
    /// The signature algorithm OID of the server leaf certificate (TLS 1.2).
    pub cert_sig_oid: String,
    pub ssh_kex: String,
    pub ssh_host_key_alg: String,
    /// The negotiated QUIC version; 0 for other transports.
    pub quic_version: u32,
    /// The plaintext server chain of TLS 1.2, leaf first, at most [`MAX_CHAIN`].
    pub server_chain: Vec<CertificateSummary>,
}

impl Observation {
    /// A server refused a client that offered no post-quantum group, before its ServerHello.
    pub fn refused_classical_client(&self) -> bool {
        self.role == Role::Server
            && self.outcome == Outcome::AbortServerAlert
            && !self.post_sh
            && !self.offered_groups.is_empty()
            && !self.offered_groups.iter().any(|g| {
                registry::group(*g).is_some_and(|g| {
                    matches!(
                        g.class,
                        registry::GroupClass::HybridMlkem | registry::GroupClass::PureMlkem
                    )
                })
            })
    }
}

/// Counts of state that the pipeline dropped or truncated.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    /// TCP state evicted because a bound was reached.
    pub tcp_evicted: u64,
    /// TCP capture state without a summary after [`CONN_EXPIRY`].
    pub tcp_expired: u64,
    /// QUIC flows evicted because a bound was reached.
    pub quic_evicted: u64,
    /// Capture directions that reached the kernel cap, by direction.
    pub capture_truncated: [u64; 2],
}

struct Tcp {
    capture: TcpCapture,
    bytes: usize,
    first: Instant,
    summary: Option<(Summary, Instant)>,
    truncated: [bool; 2],
}

impl Tcp {
    fn new(now: Instant) -> Self {
        Self {
            capture: TcpCapture::new(),
            bytes: 0,
            first: now,
            summary: None,
            truncated: [false; 2],
        }
    }
}

/// Not the socket cookie: a server can move a connection from its listener to a connected socket
/// after the first Initial packet, as HAProxy does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct QuicKey {
    cgroup_id: u64,
    local: SocketAddr,
    peer: SocketAddr,
}

struct Quic {
    flow: QuicFlow,
    bytes: usize,
    first_ns: u64,
    /// Data arrived since the last poll. A poll parses the whole flow, so only these
    /// flows and expired flows are polled.
    dirty: bool,
}

pub struct Pipeline {
    epoch: Instant,
    tcp: HashMap<u64, Tcp>,
    tcp_order: VecDeque<u64>,
    capture_bytes: usize,
    /// Leaves at the next tick.
    ready: Vec<Observation>,
    quic: HashMap<QuicKey, Quic>,
    quic_order: VecDeque<QuicKey>,
    quic_bytes: usize,
    pub stats: Stats,
}

impl Pipeline {
    pub fn new(now: Instant) -> Self {
        Self {
            epoch: now,
            tcp: HashMap::new(),
            tcp_order: VecDeque::new(),
            capture_bytes: 0,
            ready: Vec::new(),
            quic: HashMap::new(),
            quic_order: VecDeque::new(),
            quic_bytes: 0,
            stats: Stats::default(),
        }
    }

    /// Connections and flows with state.
    pub fn len(&self) -> (usize, usize) {
        (self.tcp.len(), self.quic.len())
    }

    fn tcp_entry(&mut self, cookie: u64, now: Instant) -> &mut Tcp {
        if !self.tcp.contains_key(&cookie) {
            while self.tcp.len() >= MAX_TCP_CONNS {
                self.evict_tcp();
            }
            self.tcp_order.push_back(cookie);
            self.compact();
        }
        self.tcp.entry(cookie).or_insert_with(|| Tcp::new(now))
    }

    /// Drops the oldest connection. Its kernel summary, if one comes later, still
    /// produces an observation from the kernel fields.
    fn evict_tcp(&mut self) {
        while let Some(c) = self.tcp_order.pop_front() {
            if let Some(t) = self.tcp.remove(&c) {
                self.capture_bytes -= t.bytes;
                self.stats.tcp_evicted += 1;
                return;
            }
        }
    }

    /// `tcp_order` keeps the cookies of removed connections until they reach the front.
    fn compact(&mut self) {
        if self.tcp_order.len() > 2 * self.tcp.len() + 64 {
            let tcp = &self.tcp;
            self.tcp_order.retain(|c| tcp.contains_key(c));
        }
    }

    pub fn summary(&mut self, s: Summary, now: Instant) {
        // The connection can still start, with the same cookie, when its first segment arrives.
        if s.flags & kabi::F_HEAD_LOST != 0 {
            self.ready.extend(tcp_observation(&s, &Tcp::new(now)));
            return;
        }
        self.tcp_entry(s.cookie, now).summary = Some((s, now));
    }

    pub fn chunk(&mut self, c: &Chunk, now: Instant) {
        let dir = usize::from(c.dir.min(1));
        while self.capture_bytes + c.data.len() > MAX_CAPTURE_BYTES && !self.tcp.is_empty() {
            self.evict_tcp();
        }
        let t = self.tcp_entry(c.cookie, now);
        t.capture.push(
            if dir == 0 { Dir::C2s } else { Dir::S2c },
            c.stream_off,
            c.data,
        );
        let newly_truncated = c.flags & kabi::CHUNK_TRUNCATED != 0 && !t.truncated[dir];
        t.truncated[dir] |= newly_truncated;
        t.bytes += c.data.len();
        self.capture_bytes += c.data.len();
        if newly_truncated {
            self.stats.capture_truncated[dir] += 1;
        }
    }

    pub fn datagram(&mut self, d: &Datagram, now: Instant) {
        let key = QuicKey {
            cgroup_id: d.cgroup_id,
            local: d.local,
            peer: d.peer,
        };
        if d.start == kabi::QUIC_START_REUSE {
            self.end_quic(&key);
        }
        // The rest of a connection that has its result already.
        if d.start == kabi::QUIC_START_NONE && !self.quic.contains_key(&key) {
            return;
        }
        while (self.quic.len() >= MAX_QUIC_FLOWS && !self.quic.contains_key(&key))
            || self.quic_bytes + d.data.len() > MAX_QUIC_BYTES
        {
            if !self.evict_quic() {
                break;
            }
        }
        let ns = self.ns(now);
        let q = match self.quic.entry(key) {
            std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
            std::collections::hash_map::Entry::Vacant(e) => {
                self.quic_order.push_back(key);
                e.insert(Quic {
                    flow: QuicFlow::new(ns),
                    bytes: 0,
                    first_ns: ns,
                    dirty: false,
                })
            }
        };
        let dir = if d.dir == 0 {
            QuicDir::Ingress
        } else {
            QuicDir::Egress
        };
        if d.pkt_type == kabi::QUIC_SHORT {
            q.flow.push_short(dir);
        } else {
            q.flow.push(dir, d.data);
            q.bytes += d.data.len();
            self.quic_bytes += d.data.len();
        }
        q.dirty = true;
    }

    /// The peer used its port again: the earlier connection gets the result of its expiry now.
    fn end_quic(&mut self, key: &QuicKey) {
        if let Some(q) = self.quic.remove(key) {
            self.quic_bytes -= q.bytes;
            let r = q.flow.poll(q.first_ns + wire::quic::EXPIRY_NS);
            self.ready.extend(r.and_then(|r| quic_observation(key, r)));
        }
    }

    fn evict_quic(&mut self) -> bool {
        while let Some(k) = self.quic_order.pop_front() {
            if let Some(q) = self.quic.remove(&k) {
                self.quic_bytes -= q.bytes;
                self.stats.quic_evicted += 1;
                return true;
            }
        }
        false
    }

    fn ns(&self, now: Instant) -> u64 {
        u64::try_from(now.saturating_duration_since(self.epoch).as_nanos()).unwrap_or(u64::MAX)
    }

    /// Emits the observations whose outcome is final at `now`.
    pub fn tick(&mut self, now: Instant, out: &mut Vec<Observation>) {
        out.append(&mut self.ready);
        let done: Vec<u64> = self
            .tcp
            .iter()
            .filter(|(_, t)| match t.summary {
                Some((_, at)) => now.saturating_duration_since(at) >= SUMMARY_GRACE,
                None => now.saturating_duration_since(t.first) >= CONN_EXPIRY,
            })
            .map(|(c, _)| *c)
            .collect();
        for c in done {
            let Some(t) = self.tcp.remove(&c) else {
                continue;
            };
            self.capture_bytes -= t.bytes;
            match t.summary {
                Some((s, _)) => out.extend(tcp_observation(&s, &t)),
                None => self.stats.tcp_expired += 1,
            }
        }
        self.compact();

        let ns = self.ns(now);
        let done: Vec<(QuicKey, wire::QuicResult)> = self
            .quic
            .iter_mut()
            .filter(|(_, q)| q.dirty || ns.saturating_sub(q.first_ns) >= wire::quic::EXPIRY_NS)
            .filter_map(|(k, q)| {
                q.dirty = false;
                q.flow.poll(ns).map(|r| (*k, r))
            })
            .collect();
        for (k, r) in done {
            if let Some(q) = self.quic.remove(&k) {
                self.quic_bytes -= q.bytes;
                out.extend(quic_observation(&k, r));
            }
        }
        if self.quic_order.len() > 2 * self.quic.len() + 64 {
            let quic = &self.quic;
            self.quic_order.retain(|k| quic.contains_key(k));
        }
    }
}

fn class_of(group: u16) -> u8 {
    registry::group(group).map_or(0, |g| g.class as u8)
}

fn tcp_observation(s: &Summary, t: &Tcp) -> Option<Observation> {
    let (local, remote) = (s.local?, s.remote?);
    let has = |f: u32| s.flags & f != 0;
    let mut o = Observation {
        cgroup_id: s.cgroup_id,
        local,
        remote,
        transport: Transport::TcpTls,
        role: match s.role {
            kabi::ROLE_CLIENT => Role::Client,
            kabi::ROLE_SERVER => Role::Server,
            _ => Role::Unspecified,
        },
        outcome: Outcome::from_kernel(s.outcome),
        post_sh: has(kabi::F_SH_SEEN),
        tls_version: s.tls_version,
        cipher_suite: s.cipher_suite,
        named_group: s.selected_group,
        group_class: s.group_class,
        offered_groups: Vec::new(),
        key_share_groups: Vec::new(),
        psk_resumed: has(kabi::F_PSK_SELECTED),
        psk_ke: has(kabi::F_PSK_SELECTED) && s.selected_group == 0 && s.tls_version >= 0x0304,
        hello_retries: s.hrr_count.into(),
        quic_retry: false,
        quic_answered: false,
        alert_desc: None,
        retrans_segs: s.retrans_segs.into(),
        head_lost: has(kabi::F_HEAD_LOST),
        mss: s.mss,
        capture_truncated: has(kabi::F_CAPTURE_TRUNC) || t.truncated != [false; 2],
        downgrade_sentinel: has(kabi::F_DOWNGRADE_SENTINEL),
        cert_sig_oid: String::new(),
        ssh_kex: String::new(),
        ssh_host_key_alg: String::new(),
        quic_version: 0,
        server_chain: Vec::new(),
    };
    if s.transport == kabi::TR_SSH {
        let hs = t.capture.ssh();
        o.transport = Transport::Ssh;
        o.tls_version = 0;
        o.post_sh = false;
        // Capture direction 0 holds the bytes that the local socket sent.
        o.role = match hs.client_dir {
            Some(Dir::C2s) => Role::Client,
            Some(Dir::S2c) => Role::Server,
            None => Role::Unspecified,
        };
        o.outcome = Outcome::from_wire(hs.outcome(s.close_kind != 0));
        let name = |n: Option<String>| n.filter(|n| n.len() <= MAX_SSH_NAME).unwrap_or_default();
        o.ssh_kex = name(hs.kex.clone());
        o.ssh_host_key_alg = name(hs.host_key_algorithm.clone());
        o.group_class = registry::ssh_kex(&o.ssh_kex).map_or(0, |k| k.class as u8);
        return Some(o);
    }
    if matches!(
        o.outcome,
        Outcome::AbortClientAlert | Outcome::AbortServerAlert
    ) {
        o.alert_desc = Some(if has(kabi::F_ALERT_PLAINTEXT) {
            s.alert_desc
        } else {
            255
        });
    }
    let hs = t.capture.tls();
    if let Some(ch) = hs.client_hellos.last() {
        o.offered_groups.clone_from(&ch.supported_groups);
        o.key_share_groups.clone_from(&ch.key_share_groups);
    }
    if o.named_group == 0
        && let Some(curve) = hs.server_key_exchange.and_then(|k| k.named_curve)
    {
        o.named_group = curve;
        o.group_class = class_of(curve);
    }
    if let Some(Ok(leaf)) = hs.server_certificates.first()
        && oids_fit(leaf)
    {
        o.cert_sig_oid.clone_from(&leaf.signature_algorithm_oid);
    }
    // A certificate that does not parse or fit ends the chain, so the list stays leaf first.
    o.server_chain = hs
        .server_certificates
        .iter()
        .map_while(|c| c.as_ref().ok().filter(|c| oids_fit(c)))
        .take(MAX_CHAIN)
        .map(certificate)
        .collect();
    Some(o)
}

pub(crate) fn oids_fit(c: &wire::x509::CertSummary) -> bool {
    [
        Some(&c.signature_algorithm_oid),
        Some(&c.public_key_algorithm_oid),
        c.public_key_curve_oid.as_ref(),
    ]
    .into_iter()
    .flatten()
    .all(|o| o.len() <= MAX_OID_BYTES)
}

fn cut(s: &str) -> String {
    let mut n = s.len().min(MAX_NAME_BYTES);
    while !s.is_char_boundary(n) {
        n -= 1;
    }
    s[..n].to_owned()
}

pub(crate) fn certificate(c: &wire::x509::CertSummary) -> CertificateSummary {
    let ts = |secs: i64| {
        Some(prost_types::Timestamp {
            seconds: secs,
            nanos: 0,
        })
    };
    CertificateSummary {
        signature_algorithm_oid: c.signature_algorithm_oid.clone(),
        public_key_algorithm_oid: c.public_key_algorithm_oid.clone(),
        public_key_curve_oid: c.public_key_curve_oid.clone().unwrap_or_default(),
        public_key_bits: c.rsa_modulus_bits.unwrap_or(0),
        not_before: ts(c.not_before),
        not_after: ts(c.not_after),
        subject: cut(&c.subject),
        issuer: cut(&c.issuer),
        sha256_fingerprint: c.sha256.to_vec(),
        is_ca: c.is_ca,
        key_usage: c.key_usage.map_or(0, u32::from),
        subject_alt_names: c.alt_names.clone(),
    }
}

fn quic_observation(k: &QuicKey, r: wire::QuicResult) -> Option<Observation> {
    let sh = r.tls.server_hello.as_ref();
    let role = match r.client_dir {
        Some(QuicDir::Egress) => Role::Client,
        Some(QuicDir::Ingress) => Role::Server,
        None => Role::Unspecified,
    };
    let named_group = sh.and_then(|s| s.selected_group).unwrap_or(0);
    let ch = r.tls.client_hellos.last();
    let closer = match r.outcome {
        wire::Outcome::AbortClientAlert => r.close[0],
        wire::Outcome::AbortServerAlert => r.close[1],
        _ => None,
    };
    Some(Observation {
        cgroup_id: k.cgroup_id,
        local: k.local,
        remote: k.peer,
        transport: Transport::Quic,
        role,
        outcome: Outcome::from_wire(r.outcome),
        post_sh: sh.is_some(),
        tls_version: sh.map_or(0, |s| s.version),
        cipher_suite: sh.map_or(0, |s| s.cipher_suite),
        named_group,
        group_class: class_of(named_group),
        offered_groups: ch.map(|c| c.supported_groups.clone()).unwrap_or_default(),
        key_share_groups: ch.map(|c| c.key_share_groups.clone()).unwrap_or_default(),
        psk_resumed: sh.is_some_and(|s| s.selected_psk_identity.is_some()),
        psk_ke: sh.is_some_and(|s| s.psk_ke()),
        hello_retries: u32::from(r.tls.hello_retry.is_some()),
        quic_retry: r.retry && role == Role::Server,
        quic_answered: role == Role::Server && r.negotiated_version.is_some(),
        alert_desc: closer.map(|c| c.tls_alert().unwrap_or(255)),
        retrans_segs: 0,
        head_lost: false,
        mss: 0,
        capture_truncated: false,
        downgrade_sentinel: sh.is_some_and(|s| s.downgrade_sentinel),
        cert_sig_oid: String::new(),
        ssh_kex: String::new(),
        ssh_host_key_alg: String::new(),
        quic_version: r.negotiated_version.or(r.original_version).unwrap_or(0),
        server_chain: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fixture of `crates/wire/testdata`: direction (0 is the client) and bytes.
    fn load(name: &str) -> Vec<(u8, Vec<u8>)> {
        let path = format!("{}/../wire/testdata/{name}", env!("CARGO_MANIFEST_DIR"));
        let b = std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
        let mut out = Vec::new();
        let mut rest = &b[..];
        while let [dir, a, b, tail @ ..] = rest {
            let n = usize::from(u16::from_be_bytes([*a, *b]));
            out.push((*dir, tail[..n].to_vec()));
            rest = &tail[n..];
        }
        out
    }

    /// Feeds the streams of a fixture as 2 KiB chunks, as the kernel cuts them.
    fn chunks(
        p: &mut Pipeline,
        cookie: u64,
        name: &str,
        local_dir: impl Fn(u8) -> u8,
        now: Instant,
    ) {
        let mut off = [0u32; 2];
        for (dir, b) in load(name) {
            let d = local_dir(dir);
            for part in b.chunks(2048) {
                p.chunk(
                    &Chunk {
                        cookie,
                        dir: d,
                        stream_off: off[usize::from(d)],
                        flags: 0,
                        data: part,
                    },
                    now,
                );
                off[usize::from(d)] += part.len() as u32;
            }
        }
    }

    fn summary(cookie: u64) -> Summary {
        Summary {
            cookie,
            cgroup_id: 77,
            local: Some("10.0.0.5:443".parse().unwrap()),
            remote: Some("198.51.100.7:50000".parse().unwrap()),
            transport: kabi::TR_TCP_TLS,
            role: kabi::ROLE_SERVER,
            outcome: kabi::OUT_OK,
            flags: kabi::F_SH_SEEN,
            tls_version: 0x0304,
            cipher_suite: 0x1301,
            selected_group: 0x11ec,
            group_class: 2,
            mss: 1448,
            retrans_segs: 2,
            ..Default::default()
        }
    }

    fn drain(p: &mut Pipeline, at: Instant) -> Vec<Observation> {
        let mut out = Vec::new();
        p.tick(at, &mut out);
        out
    }

    #[test]
    fn summary_waits_for_chunks_that_follow_it() {
        let t0 = Instant::now();
        let mut p = Pipeline::new(t0);
        // The first drain sees the summary only.
        p.summary(summary(1), t0);
        assert!(drain(&mut p, t0 + SUMMARY_GRACE / 2).is_empty());
        chunks(
            &mut p,
            1,
            "tls13-x25519mlkem768.bin",
            |d| d,
            t0 + SUMMARY_GRACE / 2,
        );
        let o = drain(&mut p, t0 + SUMMARY_GRACE);
        assert_eq!(o.len(), 1);
        let o = &o[0];
        assert_eq!(
            (o.transport, o.role, o.outcome),
            (Transport::TcpTls, Role::Server, Outcome::Ok)
        );
        assert_eq!(
            (o.named_group, o.group_class, o.tls_version),
            (0x11ec, 2, 0x0304)
        );
        assert!(o.offered_groups.contains(&0x11ec) && o.key_share_groups.contains(&0x11ec));
        assert_eq!((o.mss, o.retrans_segs, o.cgroup_id), (1448, 2, 77));
        assert_eq!(p.len(), (0, 0));
    }

    #[test]
    fn tls12_takes_the_group_and_leaf_from_the_capture() {
        let t0 = Instant::now();
        let mut p = Pipeline::new(t0);
        chunks(&mut p, 2, "tls12-ecdsa-mutual.bin", |d| d, t0);
        let mut s = summary(2);
        s.tls_version = 0x0303;
        s.selected_group = 0;
        s.group_class = 0;
        s.cipher_suite = 0xc02b;
        p.summary(s, t0);
        let o = drain(&mut p, t0 + SUMMARY_GRACE).remove(0);
        assert_ne!(o.named_group, 0, "ServerKeyExchange curve");
        assert_eq!(o.group_class, 0);
        assert_eq!(
            o.cert_sig_oid, "1.2.840.10045.4.3.2",
            "ecdsa-with-SHA256 leaf"
        );
        assert!((1..=MAX_CHAIN).contains(&o.server_chain.len()));
        let leaf = &o.server_chain[0];
        assert_eq!(
            (
                leaf.signature_algorithm_oid.as_str(),
                leaf.sha256_fingerprint.len()
            ),
            ("1.2.840.10045.4.3.2", 32)
        );
        assert!(!leaf.is_ca && leaf.not_before.is_some() && !leaf.subject.is_empty());
        assert!(o.server_chain.iter().skip(1).all(|c| c.is_ca), "leaf first");
    }

    #[test]
    fn alerts_hrr_psk_and_sentinel_come_from_the_kernel() {
        let t0 = Instant::now();
        let mut p = Pipeline::new(t0);
        let mut s = summary(3);
        s.outcome = kabi::OUT_ABORT_SERVER_ALERT;
        s.flags |= kabi::F_ALERT_PLAINTEXT | kabi::F_DOWNGRADE_SENTINEL | kabi::F_PSK_SELECTED;
        s.alert_desc = 40;
        s.hrr_count = 1;
        s.selected_group = 0;
        p.summary(s, t0);
        let mut enc = summary(4);
        enc.outcome = kabi::OUT_ABORT_CLIENT_ALERT;
        enc.alert_desc = 0;
        p.summary(enc, t0);
        let mut out = drain(&mut p, t0 + SUMMARY_GRACE);
        out.sort_by_key(|o| o.alert_desc);
        let (a, b) = (&out[0], &out[1]);
        assert_eq!(
            (a.outcome, a.alert_desc, a.hello_retries),
            (Outcome::AbortServerAlert, Some(40), 1)
        );
        assert!(a.psk_resumed && a.psk_ke && a.downgrade_sentinel && a.post_sh);
        assert_eq!(
            (b.outcome, b.alert_desc),
            (Outcome::AbortClientAlert, Some(255)),
            "encrypted alert"
        );
    }

    #[test]
    fn ssh_role_and_kex_from_the_local_direction() {
        let t0 = Instant::now();
        for (local_is_client, role) in [(true, Role::Client), (false, Role::Server)] {
            let mut p = Pipeline::new(t0);
            // Direction 0 is what the local socket sent.
            chunks(
                &mut p,
                5,
                "ssh-mlkem768x25519.bin",
                |d| if local_is_client { d } else { 1 - d },
                t0,
            );
            let mut s = summary(5);
            s.transport = kabi::TR_SSH;
            s.role = 0;
            s.outcome = 6;
            s.close_kind = 1;
            p.summary(s, t0);
            let o = drain(&mut p, t0 + SUMMARY_GRACE).remove(0);
            assert_eq!(
                (o.transport, o.role, o.outcome),
                (Transport::Ssh, role, Outcome::Ok)
            );
            assert_eq!(o.ssh_kex, "mlkem768x25519-sha256");
            assert_eq!(o.group_class, 2);
            assert!(!o.ssh_host_key_alg.is_empty());
        }
    }

    fn quic(p: &mut Pipeline, name: &str, client_egress: bool, now: Instant) {
        quic_from(p, name, client_egress, 1, now);
    }

    fn quic_from(p: &mut Pipeline, name: &str, client_egress: bool, start: u8, now: Instant) {
        for (i, (dir, b)) in load(name).into_iter().enumerate() {
            let egress = (dir == 0) == client_egress;
            p.datagram(
                &Datagram {
                    cgroup_id: 3,
                    local: "10.0.0.5:443".parse().unwrap(),
                    peer: "198.51.100.7:4433".parse().unwrap(),
                    dir: u8::from(egress),
                    pkt_type: if b[0] & 0x80 == 0 {
                        kabi::QUIC_SHORT
                    } else {
                        0
                    },
                    start: if i == 0 { start } else { kabi::QUIC_START_NONE },
                    data: &b,
                },
                now,
            );
        }
    }

    #[test]
    fn quic_retry_counts_for_the_server_only() {
        let t0 = Instant::now();
        for (client_egress, role, retry) in
            [(false, Role::Server, true), (true, Role::Client, false)]
        {
            let mut p = Pipeline::new(t0);
            quic(&mut p, "quic-v1-retry.bin", client_egress, t0);
            let mut out = drain(&mut p, t0);
            if out.is_empty() {
                out = drain(&mut p, t0 + Duration::from_nanos(wire::quic::EXPIRY_NS));
            }
            let o = &out[0];
            assert_eq!(
                (o.transport, o.role, o.outcome),
                (Transport::Quic, role, Outcome::Ok)
            );
            assert_eq!((o.quic_retry, o.quic_answered), (retry, retry));
            assert_eq!(
                (o.tls_version, o.quic_version),
                (0x0304, wire::quic::VERSION_1)
            );
            assert_ne!(o.named_group, 0);
            assert_eq!(p.len(), (0, 0));
        }
        let mut p = Pipeline::new(t0);
        quic(&mut p, "quic-v2.bin", false, t0);
        let mut out = drain(&mut p, t0);
        out.extend(drain(
            &mut p,
            t0 + Duration::from_nanos(wire::quic::EXPIRY_NS),
        ));
        assert_eq!(
            (out[0].outcome, out[0].quic_version),
            (Outcome::Ok, wire::quic::VERSION_2)
        );
    }

    #[test]
    fn quic_connections_on_one_client_port_count_separately() {
        let t0 = Instant::now();
        let mut p = Pipeline::new(t0);
        let datagram = |p: &mut Pipeline, pkt_type, start, data: &[u8]| {
            let d = Datagram {
                cgroup_id: 3,
                local: "10.0.0.5:443".parse().unwrap(),
                peer: "198.51.100.7:4433".parse().unwrap(),
                dir: 0,
                pkt_type,
                start,
                data,
            };
            p.datagram(&d, t0);
        };
        // The first client sends its ClientHello and stops.
        let hello = &load("quic-v1-retry.bin")[0].1;
        datagram(&mut p, 0, 1, hello);
        quic_from(&mut p, "quic-v2.bin", false, kabi::QUIC_START_REUSE, t0);
        // A late packet after the result is not a connection.
        let mut out = drain(&mut p, t0);
        datagram(&mut p, kabi::QUIC_SHORT, kabi::QUIC_START_NONE, &[]);
        out.extend(drain(
            &mut p,
            t0 + Duration::from_nanos(wire::quic::EXPIRY_NS),
        ));
        let got: Vec<_> = out.iter().map(|o| (o.role, o.outcome)).collect();
        assert_eq!(
            got,
            [
                (Role::Server, Outcome::AbortClose),
                (Role::Server, Outcome::Ok)
            ]
        );
        assert_eq!((p.len().1, p.quic_bytes), (0, 0));
    }

    #[test]
    fn long_oids_and_names_do_not_reach_the_engine() {
        let pem = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../wire/testdata/certs/ecdsa-chain.pem"
        ))
        .unwrap();
        let mut c = wire::x509::from_pem(&pem).remove(0).unwrap();
        assert!(oids_fit(&c));
        c.public_key_curve_oid = Some("1".repeat(MAX_OID_BYTES + 1));
        assert!(!oids_fit(&c));
    }

    #[test]
    fn names_are_cut_on_a_character_boundary() {
        assert_eq!(cut(&"a".repeat(300)).len(), MAX_NAME_BYTES);
        let s = format!("{}é", "a".repeat(MAX_NAME_BYTES - 1));
        assert_eq!(cut(&s), "a".repeat(MAX_NAME_BYTES - 1));
    }

    fn half_open(p: &mut Pipeline, cookie: u64, bytes: usize, now: Instant) {
        let data = vec![0x16; 2048];
        let mut off = 0;
        while off < bytes {
            let n = (bytes - off).min(2048);
            p.chunk(
                &Chunk {
                    cookie,
                    dir: 0,
                    stream_off: off as u32,
                    flags: 0,
                    data: &data[..n],
                },
                now,
            );
            off += n;
        }
    }

    #[test]
    fn half_open_flood_is_bounded_by_connections() {
        // A flood of ClientHellos that never finish.
        let t0 = Instant::now();
        let mut p = Pipeline::new(t0);
        for c in 0..(MAX_TCP_CONNS + 100) as u64 {
            half_open(&mut p, c, 600, t0);
        }
        assert_eq!(p.len().0, MAX_TCP_CONNS);
        assert_eq!(p.stats.tcp_evicted, 100);
        // An evicted connection still reports its kernel outcome.
        p.summary(summary(0), t0);
        let o = drain(&mut p, t0 + SUMMARY_GRACE);
        assert_eq!(o.len(), 1);
        assert!(o[0].offered_groups.is_empty());
    }

    #[test]
    fn capture_bytes_are_bounded() {
        let t0 = Instant::now();
        let mut p = Pipeline::new(t0);
        let per = 8 * 1024;
        let n = MAX_CAPTURE_BYTES / per + 50;
        for c in 0..n as u64 {
            half_open(&mut p, c, per, t0);
        }
        assert!(p.capture_bytes <= MAX_CAPTURE_BYTES);
        assert_eq!(p.len().0, MAX_CAPTURE_BYTES / per);
        assert_eq!(p.stats.tcp_evicted, 50);
    }

    #[test]
    fn capture_without_summary_expires() {
        let t0 = Instant::now();
        let mut p = Pipeline::new(t0);
        half_open(&mut p, 1, 100, t0);
        assert!(drain(&mut p, t0 + CONN_EXPIRY - Duration::from_millis(1)).is_empty());
        assert_eq!(p.len().0, 1);
        assert!(drain(&mut p, t0 + CONN_EXPIRY).is_empty());
        assert_eq!((p.len().0, p.stats.tcp_expired, p.capture_bytes), (0, 1, 0));
    }

    #[test]
    fn truncation_counts_once_per_direction() {
        let t0 = Instant::now();
        let mut p = Pipeline::new(t0);
        for off in [0u32, 2048] {
            p.chunk(
                &Chunk {
                    cookie: 1,
                    dir: 1,
                    stream_off: off,
                    flags: kabi::CHUNK_TRUNCATED,
                    data: &[0x16; 2048],
                },
                t0,
            );
        }
        assert_eq!(p.stats.capture_truncated, [0, 1]);
        p.summary(summary(1), t0);
        assert!(drain(&mut p, t0 + SUMMARY_GRACE)[0].capture_truncated);
    }

    #[test]
    fn quic_flows_and_bytes_are_bounded() {
        let t0 = Instant::now();
        let mut p = Pipeline::new(t0);
        let initial = {
            let mut v = vec![0xc0, 0, 0, 0, 1, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0];
            v.resize(1200, 0);
            v
        };
        let push = |p: &mut Pipeline, port: u16| {
            p.datagram(
                &Datagram {
                    cgroup_id: 1,
                    local: "10.0.0.5:443".parse().unwrap(),
                    peer: SocketAddr::new("198.51.100.7".parse().unwrap(), port),
                    dir: 0,
                    pkt_type: 0,
                    start: 1,
                    data: &initial,
                },
                t0,
            )
        };
        for port in 0..(MAX_QUIC_FLOWS + 10) as u16 {
            push(&mut p, port);
        }
        assert_eq!((p.len().1, p.stats.quic_evicted), (MAX_QUIC_FLOWS, 10));
        // Each flow below holds four datagrams: the byte bound evicts first.
        let mut p = Pipeline::new(t0);
        for port in 0..(MAX_QUIC_BYTES / 1200 / 4 + 10) as u16 {
            for _ in 0..4 {
                push(&mut p, 10_000 + port);
            }
        }
        assert!(p.quic_bytes <= MAX_QUIC_BYTES);
        assert!(p.stats.quic_evicted >= 10);
    }
}
