// SPDX-License-Identifier: Apache-2.0

//! The sensor loop: one thread owns the loaded [`Probe`]. It drains the ring buffers every
//! 100 ms, runs the pipeline, attributes the observations, closes a window every second, and
//! keeps `strict_cgroups` equal to the guard floors of the pods.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime};

use proto::agility::v1::{CanaryOutcome, CryptoTelemetryBatch, KernelGuardSelfTest, ProbeCounters};
use tokio::sync::{mpsc, watch};

use crate::abi::{self, Counter};
use crate::cgroup::{self, CgroupCache, Watcher};
use crate::cluster::{Cluster, Floor};
use crate::flow::{self, Pipeline};
use crate::metrics::Metrics;
use crate::telemetry::{Effects, Telemetry};
use crate::uplink::LinkStats;
use crate::{Event, Options, Probe};

pub const POLL: Duration = Duration::from_millis(100);
pub const WINDOW: Duration = Duration::from_secs(1);
/// Entries of the kernel map `strict_cgroups`.
pub const MAX_STRICT_CGROUPS: usize = 16_384;
/// Observations that wait until the pod and policy watches delivered their first list.
pub const MAX_HELD_OBSERVATIONS: usize = 16_384;
/// Downgrade log events per window. The metric counts all of them; a client that retries in a
/// loop must not flood the log.
pub const MAX_DOWNGRADE_EVENTS: usize = 100;

pub struct Config {
    pub node: String,
    pub probe: Options,
    /// The cgroup tree to attribute; the attach point in production.
    pub cgroup_root: PathBuf,
    pub max_prefixes: usize,
}

pub struct Outputs {
    pub batches: mpsc::Sender<CryptoTelemetryBatch>,
    pub outcomes: mpsc::Sender<CanaryOutcome>,
    pub engine: Arc<LinkStats>,
    pub agent: Arc<LinkStats>,
}

/// Loads the probe, runs the self-test and the loop until `stop` turns true. The
/// pinned links and maps stay after the return, so the hooks keep running.
pub fn run(
    cfg: Config,
    cluster: Arc<RwLock<Cluster>>,
    metrics: Arc<Metrics>,
    out: Outputs,
    stop: Arc<AtomicBool>,
    ready: watch::Sender<bool>,
) -> Result<(), crate::Error> {
    let probe = Probe::load(&cfg.probe)?;
    for v in probe.verified_insns()? {
        tracing::info!(
            program = v.program,
            verified_insns = v.verified_insns,
            "program loaded"
        );
    }
    let mut tel = Telemetry::new(cfg.node.clone(), cfg.max_prefixes, SystemTime::now());
    tel.self_test = match probe.guard_self_test() {
        Ok(d) => {
            tracing::info!(ms = d.as_millis() as u64, "kernel guard self-test passed");
            KernelGuardSelfTest::Passed
        }
        Err(e) => {
            tracing::error!(error = %e, "kernel guard self-test failed");
            KernelGuardSelfTest::Failed
        }
    };
    let mut events = probe.events()?;
    let start = Instant::now();
    let mut tree = CgroupCache::new(&cfg.cgroup_root);
    tree.walk(start);
    let tree = Arc::new(Mutex::new(tree));
    Watcher::follow(tree.clone(), stop.clone()).map_err(|e| crate::Error::Io {
        context: "inotify".into(),
        source: e.into(),
    })?;
    let mut pipe = Pipeline::new(start);
    // Entries of an earlier probe are compared like unknown floors, so they are rewritten or removed.
    let unknown = Floor {
        min_tls_version: 0,
        min_class: u8::MAX,
        kem_level: 0,
    };
    let mut applied: HashMap<u64, Floor> = probe
        .strict_cgroups()
        .into_iter()
        .map(|id| (id, unknown))
        .collect();
    let mut reconciled = None;
    let mut last = Snapshot::take(&probe, &pipe, &out)?;
    let mut next_window = start + WINDOW;
    let mut events_left = MAX_DOWNGRADE_EVENTS;
    let (mut recs, mut obs, mut fx) = (Vec::new(), Vec::new(), Effects::default());
    ready.send_replace(true);
    tracing::info!(node = %cfg.node, cgroups = cgroup::lock(&tree).pod_cgroups().count(), "sensor running");

    loop {
        let stopping = stop.load(Ordering::Relaxed);
        if let Err(e) = events.poll(POLL, &mut recs) {
            tracing::warn!(error = %e, "ring buffer record");
        }
        let now = Instant::now();
        let wall = SystemTime::now();
        for ev in recs.drain(..) {
            feed(&mut pipe, &ev, now);
        }
        // The last round does not wait for chunks that follow a summary.
        pipe.tick(
            if stopping {
                now + flow::SUMMARY_GRACE
            } else {
                now
            },
            &mut obs,
        );
        if read(&cluster).has_retired() {
            cluster
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .expire(now);
        }
        {
            let cl = read(&cluster);
            let mut cache = cgroup::lock(&tree);
            cache.expire(now);
            if cl.synced() {
                for o in obs.drain(..) {
                    let owner = cache.lookup(o.cgroup_id, now);
                    if let Some(f) = tel.observe(o, &cl, &owner, wall, &mut fx) {
                        metrics.flow(&f);
                    }
                }
                // Without both lists a missing floor means nothing, and the floors of an
                // earlier probe stay in the pinned map.
                let state = Some((cl.generation, cache.generation));
                if reconciled != state && reconcile_strict(&probe, &cl, &cache, &mut applied) {
                    reconciled = state;
                }
            } else if obs.len() > MAX_HELD_OBSERVATIONS {
                let over = obs.len() - MAX_HELD_OBSERVATIONS;
                obs.drain(..over);
                tel.lost += over as u64;
                metrics.dropped("held_observations", over as u64);
            }
        }
        for o in fx.outcomes.drain(..) {
            if out.outcomes.try_send(o).is_err() {
                metrics.dropped("outcome_queue", 1);
            }
        }
        for d in fx.downgrades.drain(..) {
            metrics.downgrade(&d, events_left > 0);
            events_left = events_left.saturating_sub(1);
        }
        if stopping || now >= next_window {
            next_window = (next_window + WINDOW).max(now);
            events_left = MAX_DOWNGRADE_EVENTS;
            let snap = Snapshot::take(&probe, &pipe, &out)?;
            close(&mut tel, &metrics, &out, &last, &snap, wall);
            last = snap;
        }
        metrics.tick(wall);
        if stopping {
            break;
        }
    }
    ready.send_replace(false);
    tracing::info!("sensor stopped; the pinned programs stay attached");
    Ok(())
}

fn read(cluster: &RwLock<Cluster>) -> std::sync::RwLockReadGuard<'_, Cluster> {
    cluster.read().unwrap_or_else(|e| e.into_inner())
}

fn feed(pipe: &mut Pipeline, ev: &Event, now: Instant) {
    match ev {
        Event::Summary(s) => {
            let s = flow::Summary {
                cookie: s.sock_cookie,
                cgroup_id: s.cgroup_id,
                local: Some(s.local()),
                remote: Some(s.remote()),
                transport: s.transport,
                role: s.role,
                outcome: s.outcome,
                flags: s.flags,
                tls_version: s.tls_version,
                cipher_suite: s.cipher_suite,
                selected_group: s.selected_group,
                group_class: s.group_class,
                alert_desc: s.alert_desc,
                hrr_count: s.hrr_count,
                close_kind: s.close_kind,
                retrans_segs: s.retrans_segs,
                mss: s.mss_cache,
            };
            if flow::is_abort(s.outcome) {
                tracing::debug!(summary = ?s, "handshake failure");
            }
            pipe.summary(s, now);
        }
        Event::Chunk(c) => pipe.chunk(
            &flow::Chunk {
                cookie: c.sock_cookie,
                dir: c.dir,
                stream_off: c.stream_off,
                flags: c.flags,
                data: c.data(),
            },
            now,
        ),
        Event::Quic(q) => pipe.datagram(
            &flow::Datagram {
                cgroup_id: q.cgroup_id,
                local: q.local(),
                peer: q.peer(),
                dir: q.dir,
                pkt_type: q.pkt_type,
                start: q.start,
                data: q.data(),
            },
            now,
        ),
    }
}

/// Makes `strict_cgroups` hold exactly the floors of the pod cgroups. Returns false when a map
/// operation failed, so the caller tries again.
fn reconcile_strict(
    probe: &Probe,
    cluster: &Cluster,
    cache: &CgroupCache,
    applied: &mut HashMap<u64, Floor>,
) -> bool {
    let want: HashMap<u64, Floor> = cache
        .pod_cgroups()
        .filter_map(|(id, o)| {
            cluster
                .pod(&o.pod_uid)
                .and_then(|p| cluster.floor(p))
                .map(|f| (id, f))
        })
        .take(MAX_STRICT_CGROUPS)
        .collect();
    let mut ok = true;
    let stale: Vec<u64> = applied
        .keys()
        .filter(|id| !want.contains_key(id))
        .copied()
        .collect();
    for id in stale {
        match probe.set_strict(id, None) {
            Ok(()) => {
                applied.remove(&id);
                tracing::info!(cgroup = id, "kernel guard floor removed");
            }
            Err(e) => {
                ok = false;
                tracing::error!(cgroup = id, error = %e, "remove kernel guard floor");
            }
        }
    }
    for (id, f) in want {
        if applied.get(&id) == Some(&f) {
            continue;
        }
        let s = abi::Strict {
            min_tls_version: f.min_tls_version,
            min_class: f.min_class,
            ..Default::default()
        };
        match probe.set_strict(id, Some(s)) {
            Ok(()) => {
                tracing::info!(
                    cgroup = id,
                    min_tls_version = f.min_tls_version,
                    min_class = f.min_class,
                    "kernel guard floor set"
                );
                applied.insert(id, f);
            }
            Err(e) => {
                ok = false;
                tracing::error!(cgroup = id, error = %e, "set kernel guard floor");
            }
        }
    }
    ok
}

/// Cumulative counts at the end of a window.
struct Snapshot {
    kernel: [u64; abi::COUNTERS],
    pipe: flow::Stats,
    engine_dropped: u64,
    engine_late: u64,
    agent_dropped: u64,
}

impl Snapshot {
    fn take(probe: &Probe, pipe: &Pipeline, out: &Outputs) -> Result<Self, crate::Error> {
        Ok(Self {
            kernel: probe.counters()?.0,
            pipe: pipe.stats,
            engine_dropped: out.engine.dropped.load(Ordering::Relaxed),
            engine_late: out.engine.late.load(Ordering::Relaxed),
            agent_dropped: out.agent.dropped.load(Ordering::Relaxed),
        })
    }
}

fn close(
    tel: &mut Telemetry,
    metrics: &Metrics,
    out: &Outputs,
    a: &Snapshot,
    b: &Snapshot,
    wall: SystemTime,
) {
    let k: Vec<u64> = a
        .kernel
        .iter()
        .zip(&b.kernel)
        .map(|(x, y)| y.saturating_sub(*x))
        .collect();
    let c = |n: Counter| k[n.0 as usize];
    metrics.kernel(&k);
    for dir in 0..2 {
        metrics.truncated(
            dir,
            b.pipe.capture_truncated[dir] - a.pipe.capture_truncated[dir],
        );
    }
    metrics.dropped("tcp_evicted", b.pipe.tcp_evicted - a.pipe.tcp_evicted);
    metrics.dropped("tcp_expired", b.pipe.tcp_expired - a.pipe.tcp_expired);
    metrics.dropped("quic_evicted", b.pipe.quic_evicted - a.pipe.quic_evicted);
    metrics.dropped("telemetry_buffer", b.engine_dropped - a.engine_dropped);
    metrics.dropped("late_flows", b.engine_late - a.engine_late);
    metrics.dropped("outcome_buffer", b.agent_dropped - a.agent_dropped);
    let (keys, peers, chains) = tel.window_bounds();
    metrics.dropped("flow_keys", keys);
    metrics.dropped("flow_peers", peers);
    metrics.dropped("flow_chains", chains);
    metrics.dropped("owner_unknown", tel.pod_unknown);
    // Not here: a lost capture chunk, because its connection then counts as one without a hybrid
    // offer, and a cursor that stops, because its connection has the outcome `Unknown`.
    let lost_handshakes = c(Counter::EPITAXY_CNT_RB_DROP_EVENTS)
        + c(Counter::EPITAXY_CNT_RB_DROP_QUIC)
        + c(Counter::EPITAXY_CNT_MISSED_ON_LISTENER)
        + c(Counter::EPITAXY_CNT_STORAGE_CREATE_FAILED)
        + c(Counter::EPITAXY_CNT_IPV6_EXT_SKIPPED)
        + c(Counter::EPITAXY_CNT_CB_FLAGS_FAILED)
        + (b.pipe.tcp_evicted - a.pipe.tcp_evicted)
        + (b.pipe.quic_evicted - a.pipe.quic_evicted)
        + keys
        + tel.lost;
    let counters = ProbeCounters {
        lost_handshakes,
        ringbuf_dropped_events: c(Counter::EPITAXY_CNT_RB_DROP_EVENTS)
            + c(Counter::EPITAXY_CNT_RB_DROP_CAPTURE)
            + c(Counter::EPITAXY_CNT_RB_DROP_QUIC),
        capture_truncated: c(Counter::EPITAXY_CNT_CAPTURE_TRUNCATED),
        cursor_desync: c(Counter::EPITAXY_CNT_DESYNC),
        missed_on_listener: c(Counter::EPITAXY_CNT_MISSED_ON_LISTENER),
        quic_flows_evicted: b.pipe.quic_evicted - a.pipe.quic_evicted,
    };
    let batch = tel.close(wall, counters);
    metrics.batch(&batch);
    if out.batches.try_send(batch).is_err() {
        metrics.dropped("telemetry_queue", 1);
    }
}
