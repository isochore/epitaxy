// SPDX-License-Identifier: Apache-2.0

//! Deep discovery: the loop of `valence-probe --deep-discovery`. It finds certificates that the
//! network does not show, in the volumes of pods ([`crate::certfiles`]) and in their TLS
//! libraries ([`crate::uprobes`]).
//!
//! It runs beside the default probe on a node. The default probe owns every connection: its
//! counts, its negotiated parameters, the kernel guard and the canary outcomes. This process
//! loads none of the sensor programs and reports only certificates, so nothing counts twice.
//! The ServerHello gives the version, the cipher suite and the group of each connection in
//! plaintext, so the uprobes do not read them again.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime};

use proto::agility::v1::CryptoTelemetryBatch;
use tokio::sync::{mpsc, watch};

use crate::certfiles::{Root, Scanner};
use crate::cgroup::{self, CgroupCache, Owner, Watcher};
use crate::cluster::Cluster;
use crate::inventory::{Assembler, Inventory};
use crate::metrics::Metrics;
use crate::uplink::LinkStats;
use crate::uprobes::{Record, Uprobes};

const POLL: Duration = Duration::from_millis(500);
/// How often the processes of the pods are listed. A new container is looked at within
/// [`MIN_TRACK_INTERVAL`].
pub const TRACK_INTERVAL: Duration = Duration::from_secs(5);
pub const MIN_TRACK_INTERVAL: Duration = Duration::from_secs(1);
/// How often the volumes of a container are scanned. The first scans are earlier, because an
/// application can write its certificate after its start.
pub const SCAN_INTERVAL: Duration = Duration::from_secs(60);
const FIRST_RESCAN: Duration = Duration::from_secs(10);
/// Containers that one round scans.
pub const MAX_SCANS_PER_ROUND: usize = 32;
/// The engine publishes a posture that is stable for 60 s, so a new leader has all
/// certificates before its first publication.
pub const REPORT_INTERVAL: Duration = Duration::from_secs(20);

pub struct Config {
    /// The host cgroup v2 root.
    pub cgroup_root: PathBuf,
}

/// The next scan of a container and the time to the one after it.
type Schedule = (Instant, Duration);

/// Runs until `stop` turns true. `synced` is true after the first complete list of pods.
pub fn run(
    cfg: Config,
    cluster: Arc<RwLock<Cluster>>,
    metrics: Arc<Metrics>,
    batches: mpsc::Sender<CryptoTelemetryBatch>,
    engine: Arc<LinkStats>,
    synced: watch::Receiver<bool>,
    stop: Arc<AtomicBool>,
) -> Result<(), crate::Error> {
    let mut uprobes = Uprobes::load()?;
    let start = Instant::now();
    let mut tree = CgroupCache::new(&cfg.cgroup_root);
    tree.walk(start);
    let tree = Arc::new(Mutex::new(tree));
    Watcher::follow(tree.clone(), stop.clone()).map_err(|e| crate::Error::Io {
        context: "inotify".into(),
        source: e.into(),
    })?;
    let own = crate::kernel::own_cgroup_id()?;
    let mut scanner = Scanner::default();
    let mut inventory = Inventory::default();
    let mut assembler = Assembler::default();
    let mut schedule: HashMap<String, Schedule> = HashMap::new();
    let mut last = [0; 8];
    let (mut tracked, mut generation, mut reported) = (None::<Instant>, 0, start);
    let mut records = Vec::new();
    tracing::info!(node = %read(&cluster).node, "deep discovery running");

    while !stop.load(Ordering::Relaxed) {
        uprobes.poll(POLL, &mut records)?;
        let (now, wall) = (Instant::now(), SystemTime::now());
        metrics.tick(wall);
        for r in records.drain(..) {
            let (cgroup_id, found) = match r {
                Record::Certificate {
                    cgroup_id,
                    task,
                    kind,
                    index,
                    der,
                } => (cgroup_id, assembler.push(task, kind, index, &der, now)),
                Record::Server { cgroup_id, task } => (cgroup_id, assembler.confirm(task)),
            };
            let Some((r#use, chain)) = found else {
                continue;
            };
            match cgroup::lock(&tree).lookup(cgroup_id, now) {
                Owner::Pod(o) => inventory.library(&o.pod_uid, r#use, chain, now),
                _ => metrics.dropped("owner_unknown", 1),
            }
        }
        if !*synced.borrow() {
            continue;
        }
        let since = tracked.map(|t| now.duration_since(t));
        let current = cgroup::lock(&tree).generation;
        if since
            .is_none_or(|s| s >= TRACK_INTERVAL || s >= MIN_TRACK_INTERVAL && current != generation)
        {
            (tracked, generation) = (Some(now), current);
            let containers = {
                let mut t = cgroup::lock(&tree);
                t.expire(now);
                t.containers(own)
            };
            let mut pids = HashSet::new();
            let mut by_container: HashMap<String, (String, Vec<i32>)> = HashMap::new();
            for (owner, path) in containers {
                let p = processes(&path);
                pids.extend(&p);
                by_container
                    .entry(owner.container_id)
                    .or_insert_with(|| (owner.pod_uid, Vec::new()))
                    .1
                    .extend(p);
            }
            uprobes.track(&pids, now);
            let live: HashSet<String> = by_container.keys().cloned().collect();
            schedule.retain(|c, _| live.contains(c));
            scanner.retain_containers(&live);
            inventory.retain_containers(&live);
            scan(
                &cluster,
                &by_container,
                &mut schedule,
                &mut scanner,
                &mut inventory,
                now,
            );
            metrics.libraries(&uprobes.libraries());
        }
        if now.duration_since(reported) >= REPORT_INTERVAL {
            reported = now;
            let out = {
                let mut c = cluster.write().unwrap_or_else(|e| e.into_inner());
                c.expire(now);
                inventory.batches(&c, now, wall)
            };
            for b in out {
                if batches.try_send(b).is_err() {
                    metrics.dropped("telemetry_queue", 1);
                }
            }
            let (files, library) = inventory.counts();
            metrics.certificates(files, library);
            let s = scanner.take_stats();
            for (result, n) in [
                ("read", s.read),
                ("too_large", s.too_large),
                ("denied", s.denied),
                ("limit", s.limit),
                ("filesystem", s.filesystem),
                ("refused", s.refused),
            ] {
                metrics.certificate_files(result, n);
            }
            let k = uprobes.counters()?;
            let totals = [
                k[0],
                k[1],
                k[2],
                k[3],
                ("uprobe_records", uprobes.invalid),
                ("uprobe_chains", assembler.invalid),
                ("uprobe_processes", uprobes.over_limit),
                ("telemetry_buffer", engine.dropped.load(Ordering::Relaxed)),
            ];
            for ((reason, n), last) in totals.into_iter().zip(&mut last) {
                metrics.dropped(reason, n.saturating_sub(*last));
                *last = n;
            }
        }
    }
    tracing::info!("deep discovery stopped");
    Ok(())
}

fn read(cluster: &RwLock<Cluster>) -> std::sync::RwLockReadGuard<'_, Cluster> {
    cluster.read().unwrap_or_else(|e| e.into_inner())
}

/// The processes in a cgroup. The kernel gives their numbers in the PID namespace of the
/// reader, so this needs hostPID.
fn processes(cgroup: &std::path::Path) -> Vec<i32> {
    std::fs::read_to_string(cgroup.join("cgroup.procs"))
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.parse().ok().filter(|&p| p > 0))
        .collect()
}

/// Scans the containers that are due, the longest overdue first.
fn scan(
    cluster: &RwLock<Cluster>,
    containers: &HashMap<String, (String, Vec<i32>)>,
    schedule: &mut HashMap<String, Schedule>,
    scanner: &mut Scanner,
    inventory: &mut Inventory,
    now: Instant,
) {
    let mut due: Vec<(Instant, &String)> = containers
        .keys()
        .map(|c| (schedule.get(c).map_or(now, |s| s.0), c))
        .filter(|(at, _)| *at <= now)
        .collect();
    due.sort();
    for (_, id) in due.into_iter().take(MAX_SCANS_PER_ROUND) {
        let Some((uid, pids)) = containers.get(id) else {
            continue;
        };
        let mounts = read(cluster)
            .pod(uid)
            .and_then(|p| p.cert_mounts.iter().find(|(c, _)| c == id))
            .map(|(_, m)| m.clone());
        let Some(mounts) = mounts else {
            // The pod status names a container some time after its start, and never the sandbox.
            schedule.insert(id.clone(), (now + TRACK_INTERVAL, Duration::ZERO));
            continue;
        };
        let every = match schedule.get(id) {
            Some((_, last)) if !last.is_zero() => SCAN_INTERVAL,
            _ => FIRST_RESCAN,
        };
        schedule.insert(id.clone(), (now + every, every));
        if mounts.is_empty() {
            continue;
        }
        let root = pids.iter().find_map(|&pid| {
            let root = Root::of(pid).ok()??;
            // The number belongs to this container only if the process is still in its cgroup.
            in_container(pid, id).then_some(root)
        });
        if let Some(root) = root {
            inventory.files(uid, id, scanner.scan(id, &root, &mounts));
        }
    }
}

fn in_container(pid: i32, id: &str) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/cgroup"))
        .is_ok_and(|s| s.lines().any(|l| l.starts_with("0::") && l.contains(id)))
}
