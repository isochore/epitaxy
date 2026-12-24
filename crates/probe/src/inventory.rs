// SPDX-License-Identifier: Apache-2.0

//! What deep discovery knows about the certificates of each pod, and the batches that tell the
//! engine. The engine forgets a certificate that is no longer reported, and a new engine leader
//! starts without them, so every report has all of them.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::{Duration, Instant, SystemTime};

use prost::Message;
use proto::agility::v1::{
    CertificateOrigin, CertificateSummary, CertificateUse, CryptoTelemetryBatch,
    WorkloadCertificate,
};
use wire::x509::CertSummary;

use crate::cluster::Cluster;
use crate::flow::{MAX_CHAIN, certificate, oids_fit};

/// Chains from the TLS libraries of one pod, for its own and for those of its peers. The engine
/// keeps the same number per workload.
pub const MAX_LIBRARY_CHAINS: usize = 16;
/// A chain that no handshake used for this time is forgotten, as the engine does with an edge.
pub const LIBRARY_TTL: Duration = Duration::from_secs(24 * 3600);
/// Threads with a chain in progress.
pub const MAX_TASKS: usize = 1_024;
/// The certificates of one chain follow each other within this time.
pub const CHAIN_WINDOW: Duration = Duration::from_secs(1);
/// Bytes of the certificates in one batch, below the message limit of the engine.
const MAX_BATCH_BYTES: usize = 4 << 20;
/// A pod can start before the watch reports it, and end after the watch forgot it.
const UNKNOWN_POD_GRACE: Duration = Duration::from_secs(60);

pub type Chain = Vec<CertificateSummary>;

/// The kind of a certificate record from the kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Own,
    Peer,
    /// A peer certificate of a library that tells the role later.
    Pending,
}

struct Partial {
    kind: Kind,
    chain: Vec<CertSummary>,
    at: Instant,
}

/// Joins the certificates that one thread handles into chains.
#[derive(Default)]
pub struct Assembler {
    tasks: HashMap<u64, Partial>,
    /// Records that are not a certificate, or that belong to a chain without a leaf.
    pub invalid: u64,
}

impl Assembler {
    /// Adds a certificate and returns the chain so far when its use is known.
    pub fn push(
        &mut self,
        task: u64,
        kind: Kind,
        index: u8,
        der: &[u8],
        now: Instant,
    ) -> Option<(CertificateUse, Chain)> {
        let Some(cert) = CertSummary::from_der(der).ok().filter(oids_fit) else {
            self.invalid += 1;
            self.tasks.remove(&task);
            return None;
        };
        let open = self.tasks.get_mut(&task).filter(|p| {
            // OpenSSL can move its message buffer inside a chain, and the kernel then starts a
            // new chain. The names tell: an issuer follows the certificate that it issued.
            let issuer = cert.is_ca
                && p.chain
                    .last()
                    .is_some_and(|c| c.issuer == cert.subject && c.sha256 != cert.sha256);
            p.kind == kind && now.duration_since(p.at) < CHAIN_WINDOW && (index > 0 || issuer)
        });
        if let Some(p) = open {
            p.at = now;
            if p.chain.len() < MAX_CHAIN {
                p.chain.push(cert);
            }
        } else if index > 0 || cert.is_ca && cert.subject != cert.issuer {
            // The leaf of this chain was lost, and an issuer must not pass for a leaf.
            self.invalid += 1;
            self.tasks.remove(&task);
            return None;
        } else {
            if self.tasks.len() >= MAX_TASKS {
                self.tasks
                    .retain(|_, p| now.duration_since(p.at) < CHAIN_WINDOW);
            }
            if self.tasks.len() >= MAX_TASKS {
                self.tasks.clear();
            }
            let p = Partial {
                kind,
                chain: vec![cert],
                at: now,
            };
            self.tasks.insert(task, p);
        }
        let r#use = match kind {
            Kind::Own => CertificateUse::Own,
            Kind::Peer => CertificateUse::Peer,
            Kind::Pending => return None,
        };
        let p = self.tasks.get(&task)?;
        Some((r#use, p.chain.iter().map(certificate).collect()))
    }

    /// The pending chain of the thread came from a server.
    pub fn confirm(&mut self, task: u64) -> Option<(CertificateUse, Chain)> {
        let p = self.tasks.remove(&task)?;
        let chain = p.chain.iter().map(certificate).collect();
        (p.kind == Kind::Pending).then_some((CertificateUse::Peer, chain))
    }
}

#[derive(Default)]
struct PodCerts {
    /// By container id.
    files: HashMap<String, Vec<Chain>>,
    library: HashMap<(CertificateUse, Vec<u8>), (Chain, Instant)>,
    unknown_since: Option<Instant>,
}

#[derive(Default)]
pub struct Inventory {
    pods: HashMap<String, PodCerts>,
}

fn fingerprint(c: &Chain) -> Vec<u8> {
    c.first()
        .map(|l| l.sha256_fingerprint.clone())
        .unwrap_or_default()
}

impl Inventory {
    /// Replaces the chains in the volumes of a container.
    pub fn files(&mut self, pod: &str, container: &str, chains: Vec<Chain>) {
        self.pods
            .entry(pod.to_owned())
            .or_default()
            .files
            .insert(container.to_owned(), chains);
    }

    /// Forgets the volumes of containers that are gone.
    pub fn retain_containers(&mut self, live: &HashSet<String>) {
        for p in self.pods.values_mut() {
            p.files.retain(|c, _| live.contains(c));
        }
    }

    pub fn library(&mut self, pod: &str, r#use: CertificateUse, chain: Chain, now: Instant) {
        let certs = &mut self.pods.entry(pod.to_owned()).or_default().library;
        let key = (r#use, fingerprint(&chain));
        let same = certs.keys().filter(|k| k.0 == r#use).count();
        if !certs.contains_key(&key) && same >= MAX_LIBRARY_CHAINS {
            let oldest = certs
                .iter()
                .filter(|(k, _)| k.0 == r#use)
                .min_by_key(|(_, (_, at))| *at)
                .map(|(k, _)| k.clone());
            if let Some(k) = oldest {
                certs.remove(&k);
            }
        }
        // A chain arrives one certificate at a time, so a repeated leaf alone must not cut it.
        let e = certs.entry(key).or_insert_with(|| (Vec::new(), now));
        e.1 = now;
        if chain.len() >= e.0.len() {
            e.0 = chain;
        }
    }

    /// All chains by workload, without duplicates, in batches below the message limit.
    pub fn batches(
        &mut self,
        cluster: &Cluster,
        now: Instant,
        wall: SystemTime,
    ) -> Vec<CryptoTelemetryBatch> {
        self.pods.retain(|uid, p| {
            p.library
                .retain(|_, (_, at)| now.duration_since(*at) < LIBRARY_TTL);
            p.unknown_since = match cluster.pod(uid) {
                Some(_) => None,
                None => p.unknown_since.or(Some(now)),
            };
            p.unknown_since
                .is_none_or(|t| now.duration_since(t) < UNKNOWN_POD_GRACE)
        });
        let mut certs: BTreeMap<_, WorkloadCertificate> = BTreeMap::new();
        for (uid, p) in &self.pods {
            let Some(pod) = cluster.pod(uid) else {
                continue;
            };
            let files = p.files.values().flatten();
            let files = files.map(|c| (CertificateOrigin::Mount, CertificateUse::Own, c));
            let library = p
                .library
                .iter()
                .map(|((u, _), (c, _))| (CertificateOrigin::Uprobe, *u, c));
            for (origin, r#use, chain) in files.chain(library) {
                let workload = (&pod.namespace, pod.workload_kind, &pod.workload_name);
                let key = (workload, origin, r#use, fingerprint(chain));
                certs.entry(key).or_insert_with(|| WorkloadCertificate {
                    workload_namespace: pod.namespace.clone(),
                    workload_kind: pod.workload_kind.into(),
                    workload_name: pod.workload_name.clone(),
                    origin: origin.into(),
                    r#use: r#use.into(),
                    chain: chain.clone(),
                });
            }
        }
        let mut out: Vec<CryptoTelemetryBatch> = Vec::new();
        let mut size = MAX_BATCH_BYTES;
        for c in certs.into_values() {
            size += c.encoded_len();
            if size > MAX_BATCH_BYTES {
                size = c.encoded_len();
                out.push(CryptoTelemetryBatch {
                    node_name: cluster.node.clone(),
                    window_start: Some(wall.into()),
                    window_end: Some(wall.into()),
                    ..Default::default()
                });
            }
            if let Some(b) = out.last_mut() {
                b.certificates.push(c);
            }
        }
        out
    }

    /// The number of chains from the volumes and from the libraries.
    pub fn counts(&self) -> (usize, usize) {
        self.pods.values().fold((0, 0), |(f, l), p| {
            let files: usize = p.files.values().map(Vec::len).sum();
            (f + files, l + p.library.len())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cluster::Pod;
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};

    fn params(cn: &str, ca: bool) -> CertificateParams {
        let mut p = CertificateParams::new(vec![format!("{cn}.svc")]).unwrap();
        p.distinguished_name.push(DnType::CommonName, cn);
        if ca {
            p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        }
        p
    }

    /// A leaf, its intermediate and another self-signed certificate.
    fn certs() -> [Vec<u8>; 3] {
        let [root, inter, leaf] = [(); 3].map(|()| KeyPair::generate().unwrap());
        let root = Issuer::new(params("root", true), root);
        let i = params("inter", true).signed_by(&inter, &root).unwrap();
        let issuer = Issuer::new(params("inter", true), inter);
        let l = params("leaf", false).signed_by(&leaf, &issuer).unwrap();
        let s = params("self", true).self_signed(&leaf).unwrap();
        [l, i, s].map(|c| c.der().to_vec())
    }

    #[test]
    fn chains_join_and_an_issuer_never_passes_for_a_leaf() {
        let [leaf, inter, own] = certs();
        let mut a = Assembler::default();
        let t = Instant::now();
        let (u, c) = a.push(1, Kind::Own, 0, &leaf, t).unwrap();
        assert_eq!((u, c.len()), (CertificateUse::Own, 1));
        assert_eq!(a.push(1, Kind::Own, 1, &inter, t).unwrap().1.len(), 2);
        // The kernel restarted the count, because the message buffer moved.
        a.push(1, Kind::Own, 0, &leaf, t).unwrap();
        assert_eq!(a.push(1, Kind::Own, 0, &inter, t).unwrap().1.len(), 2);
        // A self-signed CA certificate can be a server certificate.
        assert_eq!(a.push(1, Kind::Own, 0, &own, t).unwrap().1.len(), 1);
        assert_eq!(a.invalid, 0);
        // An issuer without its leaf: after a loss, on another thread, or too late.
        assert!(a.push(2, Kind::Own, 1, &inter, t).is_none());
        assert!(a.push(3, Kind::Own, 0, &inter, t).is_none());
        a.push(4, Kind::Own, 0, &leaf, t).unwrap();
        assert!(a.push(4, Kind::Own, 0, &inter, t + CHAIN_WINDOW).is_none());
        assert!(
            a.push(5, Kind::Own, 0, b"\x30\x03\x02\x01\x01", t)
                .is_none()
        );
        assert_eq!(a.invalid, 4);
    }

    #[test]
    fn a_pending_chain_needs_its_role() {
        let [leaf, inter, _] = certs();
        let mut a = Assembler::default();
        let t = Instant::now();
        assert!(a.push(1, Kind::Pending, 0, &leaf, t).is_none());
        assert!(a.push(1, Kind::Pending, 1, &inter, t).is_none());
        let (u, c) = a.confirm(1).unwrap();
        assert_eq!((u, c.len()), (CertificateUse::Peer, 2));
        assert!(a.confirm(1).is_none());
        a.push(1, Kind::Own, 0, &leaf, t).unwrap();
        assert!(a.confirm(1).is_none(), "an own chain is not the peer's");
        for task in 0..5_000 {
            a.push(task, Kind::Pending, 0, &leaf, t);
        }
        assert!(a.tasks.len() <= MAX_TASKS);
    }

    fn chain(fp: u32) -> Chain {
        vec![CertificateSummary {
            sha256_fingerprint: fp.to_be_bytes().repeat(8),
            ..Default::default()
        }]
    }

    #[test]
    fn reports_are_complete_deduplicated_and_bounded() {
        let mut cl = Cluster::new("n1".into(), &[], "envoy-gateway-system");
        for uid in ["u1", "u2"] {
            cl.put_pod(Pod {
                uid: uid.into(),
                namespace: "shop".into(),
                name: uid.into(),
                workload_kind: "Deployment",
                workload_name: "web".into(),
                ..Default::default()
            });
        }
        let mut inv = Inventory::default();
        let (t, w) = (Instant::now(), SystemTime::UNIX_EPOCH);
        // Two replicas with the same volume are one fact.
        inv.files("u1", "c1", vec![chain(1)]);
        inv.files("u2", "c2", vec![chain(1)]);
        inv.library("u1", CertificateUse::Own, chain(1), t);
        inv.library("ghost", CertificateUse::Own, chain(9), t);
        let count = |b: &[CryptoTelemetryBatch]| -> usize {
            assert!(b.iter().all(|b| b.node_name == "n1" && b.flows.is_empty()));
            b.iter().map(|b| b.certificates.len()).sum()
        };
        assert_eq!(count(&inv.batches(&cl, t, w)), 2);
        assert_eq!(count(&inv.batches(&cl, t, w)), 2, "each report is complete");
        assert_eq!(inv.pods.len(), 3, "the watch can be late");
        inv.batches(&cl, t + UNKNOWN_POD_GRACE, w);
        assert_eq!(inv.pods.len(), 2);
        inv.retain_containers(&HashSet::new());
        assert_eq!(count(&inv.batches(&cl, t, w)), 1);

        for i in 0..100 {
            let at = t + Duration::from_secs(i.into());
            inv.library("u1", CertificateUse::Peer, chain(i), at);
        }
        assert_eq!(inv.counts(), (0, 1 + MAX_LIBRARY_CHAINS));
        assert!(
            inv.pods["u1"]
                .library
                .contains_key(&(CertificateUse::Peer, fingerprint(&chain(99))))
        );
        assert_eq!(count(&inv.batches(&cl, t + 2 * LIBRARY_TTL, w)), 0);
    }

    #[test]
    fn large_reports_are_split() {
        let mut cl = Cluster::new("n1".into(), &[], "envoy-gateway-system");
        let mut inv = Inventory::default();
        for i in 0..200 {
            let uid = format!("u{i}");
            cl.put_pod(Pod {
                uid: uid.clone(),
                workload_name: uid.clone(),
                ..Default::default()
            });
            let mut c = chain(i);
            c[0].subject = "x".repeat(50_000);
            inv.files(&uid, "c", vec![c]);
        }
        let b = inv.batches(&cl, Instant::now(), SystemTime::UNIX_EPOCH);
        assert_eq!(b.iter().map(|b| b.certificates.len()).sum::<usize>(), 200);
        assert!(b.len() > 1 && b.iter().all(|b| b.encoded_len() < 5 << 20));
    }
}
