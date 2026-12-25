// SPDX-License-Identifier: Apache-2.0

//! Policies, volumes and their credentials. Every change of what a volume serves runs under the
//! fence of its policy, so an apply, a trip, an issuance and a STEK tick never
//! interleave.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime};

use proto::agility::v1::{
    CredentialSlot, FenceSnapshot, FuseTripped, IssueRequest, MigrationStage, PodBinding,
    PodBindings, StageAck, StageDirective, StageResult, TrafficCohort, agent_message::Msg,
};
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use zeroize::{Zeroize, Zeroizing};

use crate::fence::{Advanced, Fence, FenceError, FenceState, write_atomic};
use crate::fuse::{self, Fuse};
use crate::keys::{KeyAlg, SlotKey};
use crate::sync::Uplink;
use crate::{files, metrics, mount, sds, stek};

pub const TELEMETRY_RESOURCE: &str = "epitaxy/telemetry-client";
pub const TELEMETRY_TRUST_RESOURCE: &str = "epitaxy/telemetry-trust";
const MAX_CHAIN_BYTES: usize = 64 * 1024;
const MAX_TRUST_BYTES: usize = 256 * 1024;
const MAX_PODS: usize = 10_000;
const SOCKET: &str = "sds.sock";

pub fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

#[derive(Clone, Debug)]
pub struct Config {
    pub node_name: String,
    pub kubelet_dir: PathBuf,
    pub state_dir: PathBuf,
    /// Upper bound for one issuance and for the preparation of a directive.
    pub issue_timeout: Duration,
}

/// A DNS-1123 subdomain, which keeps fence file names and SDS resource names unambiguous.
pub fn dns_subdomain(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.split('.').all(|l| {
            !l.is_empty()
                && l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                && !l.starts_with('-')
                && !l.ends_with('-')
        })
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PolicyKey {
    pub namespace: String,
    pub name: String,
}

impl PolicyKey {
    pub fn new(namespace: &str, name: &str) -> Result<Self, String> {
        if !dns_subdomain(namespace) || namespace.len() > 63 || !dns_subdomain(name) {
            return Err(format!("invalid policy {namespace:?}/{name:?}"));
        }
        Ok(Self {
            namespace: namespace.to_owned(),
            name: name.to_owned(),
        })
    }

    /// The `policy` volume attribute: `<namespace>/<name>`.
    pub fn parse(s: &str) -> Result<Self, String> {
        let (ns, name) = s
            .split_once('/')
            .ok_or_else(|| format!("policy {s:?} is not <namespace>/<name>"))?;
        Self::new(ns, name)
    }

    pub fn resource(&self, suffix: &str) -> String {
        format!("epitaxy/{}/{}/{suffix}", self.namespace, self.name)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Sds,
    /// SDS with only the telemetry client certificate: the proxy keeps the certificate of its user.
    Telemetry,
    Files,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VolumeSpec {
    pub volume_id: String,
    pub target: PathBuf,
    pub mode: Mode,
    pub policy: PolicyKey,
    pub pod_namespace: String,
    pub pod_name: String,
    pub pod_uid: String,
    pub fs_group: Option<u32>,
}

pub struct Credential {
    pub key: SlotKey,
    pub chain: String,
    pub trust: String,
    pub renew_at: SystemTime,
}

pub struct Volume {
    pub spec: VolumeSpec,
    creds: Mutex<BTreeMap<CredentialSlot, Arc<Credential>>>,
    wanted: watch::Sender<BTreeSet<CredentialSlot>>,
    rotate: Mutex<BTreeSet<CredentialSlot>>,
    issued: watch::Sender<u64>,
    last_error: Mutex<String>,
    sds: Option<watch::Sender<sds::Resources>>,
    files: Option<files::Writer>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
    /// The last binding of the pod. It stays when the operator removes the binding, so the
    /// volume keeps its cohort and its credentials until unpublish.
    binding: Mutex<Option<PodBinding>>,
}

impl Volume {
    fn has(&self, slots: &BTreeSet<CredentialSlot>) -> bool {
        let c = lock(&self.creds);
        slots.iter().all(|s| c.contains_key(s))
    }

    pub fn credential(&self, slot: CredentialSlot) -> Option<Arc<Credential>> {
        lock(&self.creds).get(&slot).cloned()
    }

    /// Changes on every issuance attempt.
    pub fn changes(&self) -> watch::Receiver<u64> {
        self.issued.subscribe()
    }

    /// Waits until the last payload is in the volume. SDS secrets need no wait.
    async fn settled(&self) -> Result<(), String> {
        match &self.files {
            Some(f) => f.settled().await,
            None => Ok(()),
        }
    }

    /// Waits until the volume holds and serves credentials for all `slots`.
    pub async fn ready(
        &self,
        slots: &BTreeSet<CredentialSlot>,
        timeout: Duration,
    ) -> Result<(), String> {
        let mut rx = self.issued.subscribe();
        let wait = async {
            while !self.has(slots) {
                if rx.changed().await.is_err() {
                    return Ok(());
                }
            }
            self.settled().await
        };
        match tokio::time::timeout(timeout, wait).await {
            Ok(Err(e)) => Err(format!("pod {}: {e}", self.spec.pod_uid)),
            Err(_) if self.has(slots) => Err(format!(
                "pod {}: files not written in time",
                self.spec.pod_uid
            )),
            Ok(Ok(())) if self.has(slots) => Ok(()),
            _ => Err(format!(
                "pod {}: credentials not ready: {}",
                self.spec.pod_uid,
                lock(&self.last_error)
            )),
        }
    }
}

/// The data-plane state of a policy, owned by its fence. `bindings` is the last `PodBindings`
/// state of the operator; it changes without a generation.
#[derive(Default)]
pub struct Serving {
    directive: Option<StageDirective>,
    volumes: BTreeMap<String, Arc<Volume>>,
    bindings: HashMap<String, PodBinding>,
}

impl Serving {
    fn set_directive(&mut self, d: StageDirective) {
        if let Some(mut old) = self.directive.replace(d) {
            zeroize_stek(&mut old);
        }
    }

    /// The volumes whose pod has a binding. A volume without one gets no new credentials, so a
    /// directive does not wait for it; it keeps what it serves.
    fn bound(&self) -> Vec<Arc<Volume>> {
        self.volumes
            .values()
            .filter(|v| self.bindings.contains_key(&v.spec.pod_uid))
            .cloned()
            .collect()
    }
}

fn zeroize_stek(d: &mut StageDirective) {
    if let Some(r) = d.stek_ring.as_mut() {
        r.active
            .iter_mut()
            .chain(r.draining.iter_mut())
            .for_each(|k| k.key.zeroize());
    }
}

pub struct Policy {
    pub key: PolicyKey,
    pub fence: Fence<Serving>,
    /// The PQC key type of the newest directive that is not older than the fence. It does not
    /// enable the canary, so it also follows directives that a tripped fence rejects.
    pqc: Mutex<Option<KeyAlg>>,
    fuse: Mutex<Option<(u64, Fuse)>>,
    last_trip: Mutex<Option<FuseTripped>>,
    directives: mpsc::UnboundedSender<StageDirective>,
}

pub struct Agent {
    pub cfg: Config,
    pub uplink: Arc<Uplink>,
    policies: Mutex<BTreeMap<PolicyKey, Arc<Policy>>>,
    volumes: Mutex<BTreeMap<String, Arc<Volume>>>,
    fatal: watch::Sender<Option<String>>,
}

impl Agent {
    /// Restores the fences and the volumes of earlier runs.
    pub fn start(cfg: Config, uplink: Arc<Uplink>) -> std::io::Result<Arc<Self>> {
        for d in ["fence", "volumes"] {
            std::fs::create_dir_all(cfg.state_dir.join(d))?;
        }
        // A fence that cannot persist must stop the agent before it serves anything.
        write_atomic(&cfg.state_dir.join("fence").join(".probe"), b"{}")?;
        std::fs::remove_file(cfg.state_dir.join("fence").join(".probe"))?;
        let agent = Arc::new(Self {
            cfg,
            uplink,
            policies: Mutex::default(),
            volumes: Mutex::default(),
            fatal: watch::channel(None).0,
        });
        for e in std::fs::read_dir(agent.cfg.state_dir.join("fence"))? {
            let name = e?.file_name().to_string_lossy().into_owned();
            let Some((ns, policy)) = name.strip_suffix(".json").and_then(|n| n.split_once('_'))
            else {
                continue;
            };
            let key = PolicyKey::new(ns, policy).map_err(std::io::Error::other)?;
            agent.policy(&key)?;
        }
        agent.restore_volumes()?;
        Ok(agent)
    }

    /// Resolves with the reason when the agent must stop.
    pub fn fatal(&self) -> watch::Receiver<Option<String>> {
        self.fatal.subscribe()
    }

    fn stop(&self, reason: String) {
        tracing::error!(%reason, "stopping the agent");
        self.fatal.send_replace(Some(reason));
    }

    fn policy(self: &Arc<Self>, key: &PolicyKey) -> std::io::Result<Arc<Policy>> {
        let mut policies = lock(&self.policies);
        if let Some(p) = policies.get(key) {
            return Ok(p.clone());
        }
        let path = self
            .cfg
            .state_dir
            .join("fence")
            .join(format!("{}_{}.json", key.namespace, key.name));
        let (tx, mut rx) = mpsc::unbounded_channel();
        let policy = Arc::new(Policy {
            key: key.clone(),
            fence: Fence::open(path, Serving::default())?,
            pqc: Mutex::default(),
            fuse: Mutex::default(),
            last_trip: Mutex::default(),
            directives: tx,
        });
        let (agent, p) = (Arc::downgrade(self), Arc::downgrade(&policy));
        tokio::spawn(async move {
            while let Some(d) = rx.recv().await {
                let (Some(agent), Some(p)) = (agent.upgrade(), p.upgrade()) else {
                    return;
                };
                let ack = agent.handle(&p, d).await;
                agent.uplink.send(Msg::StageAck(ack));
            }
        });
        policies.insert(key.clone(), policy.clone());
        Ok(policy)
    }

    pub fn fence_snapshots(&self) -> Vec<FenceSnapshot> {
        lock(&self.policies)
            .values()
            .map(|p| {
                let st = p.fence.state();
                FenceSnapshot {
                    policy_uid: p.fence.owner().clone(),
                    policy_namespace: p.key.namespace.clone(),
                    policy_name: p.key.name.clone(),
                    generation: st.generation,
                    tripped_generation: st.tripped_at.unwrap_or(0),
                    payload_digest: if st.generation == 0 {
                        Vec::new()
                    } else {
                        st.digest.to_vec()
                    },
                }
            })
            .collect()
    }

    /// Reports of trips that the operator has not acknowledged yet, for a new stream.
    pub fn pending_trips(&self) -> Vec<FuseTripped> {
        lock(&self.policies)
            .values()
            .filter(|p| p.fence.state().tripped_at.is_some())
            .filter_map(|p| lock(&p.last_trip).clone())
            .collect()
    }

    // ---- Directives ----------------------------------------------------------------------

    pub fn directive(self: &Arc<Self>, d: StageDirective) {
        match PolicyKey::new(&d.policy_namespace, &d.policy_name)
            .and_then(|k| self.policy(&k).map_err(|e| e.to_string()))
        {
            Ok(p) => _ = p.directives.send(d),
            Err(e) => {
                tracing::warn!(error = %e, "reject directive");
                self.uplink.send(Msg::StageAck(StageAck {
                    policy_namespace: d.policy_namespace,
                    policy_name: d.policy_name,
                    policy_uid: d.policy_uid,
                    generation: d.generation,
                    result: StageResult::ApplyFailed.into(),
                    detail: e,
                    ..Default::default()
                }));
            }
        }
    }

    /// Replaces the bindings of a policy. It changes no generation; it re-renders, because a
    /// binding sets the cohort of a files volume, and wakes the issuers.
    pub fn bindings(self: &Arc<Self>, b: PodBindings) {
        let p = match PolicyKey::new(&b.policy_namespace, &b.policy_name)
            .and_then(|k| self.policy(&k).map_err(|e| e.to_string()))
        {
            Ok(p) => p,
            Err(e) => return tracing::warn!(error = %e, "reject PodBindings"),
        };
        if b.pods.len() > MAX_PODS {
            return tracing::warn!(policy = ?p.key, pods = b.pods.len(), "reject PodBindings: too many pods");
        }
        let volumes = p.fence.with(|st, s| {
            s.bindings = b.pods.into_iter().map(|b| (b.pod_uid.clone(), b)).collect();
            for v in s.volumes.values() {
                if let Some(b) = s.bindings.get(&v.spec.pod_uid) {
                    *lock(&v.binding) = Some(b.clone());
                }
            }
            render_all(st, s);
            s.volumes.values().cloned().collect::<Vec<_>>()
        });
        for v in volumes {
            v.wanted.send_modify(|_| {});
        }
    }

    async fn handle(self: &Arc<Self>, p: &Arc<Policy>, d: StageDirective) -> StageAck {
        let (generation, policy_uid) = (d.generation, d.policy_uid.clone());
        let (mut result, mut detail) = self.advance(p, d).await;
        if matches!(result, StageResult::Applied | StageResult::Idempotent)
            && let Err(e) = self.settled(p).await
        {
            (result, detail) = (StageResult::ApplyFailed, e);
        }
        let st = p.fence.state();
        tracing::info!(policy = ?p.key, generation, result = ?result, detail, "directive");
        StageAck {
            policy_namespace: p.key.namespace.clone(),
            policy_name: p.key.name.clone(),
            policy_uid,
            generation,
            result: result.into(),
            active_generation: st.generation,
            tripped_generation: st.tripped_at.unwrap_or(0),
            detail,
        }
    }

    /// Waits until the files of the bound pods are in place. It holds no lock, because a pod can
    /// delay the writes in its volume.
    async fn settled(&self, p: &Policy) -> Result<(), String> {
        let volumes = p.fence.with(|_, s| s.bound());
        let wait = async {
            for v in &volumes {
                v.settled().await?;
            }
            Ok(())
        };
        tokio::time::timeout(self.cfg.issue_timeout, wait)
            .await
            .unwrap_or_else(|_| Err("files not written in time".into()))
    }

    async fn advance(
        self: &Arc<Self>,
        p: &Arc<Policy>,
        mut d: StageDirective,
    ) -> (StageResult, String) {
        let pqc = match validate(&p.key, &d) {
            Ok(pqc) => pqc,
            Err(e) => return (StageResult::ApplyFailed, e),
        };
        let Ok(digest) = <[u8; 32]>::try_from(d.payload_digest.as_slice()) else {
            return (
                StageResult::ApplyFailed,
                "payload_digest is not 32 bytes".into(),
            );
        };
        match p.fence.adopt(&d.policy_uid) {
            Ok(false) => {}
            Ok(true) => {
                lock(&p.last_trip).take();
                lock(&p.fuse).take();
            }
            Err(e) => {
                self.stop(format!("persist fence of {:?}: {e}", p.key));
                return (
                    StageResult::ApplyFailed,
                    format!("persist fence state: {e}"),
                );
            }
        }
        let ack_trip =
            (d.acknowledged_trip_generation != 0).then_some(d.acknowledged_trip_generation);
        let st = p.fence.state();
        if d.generation > st.generation || (d.generation == st.generation && digest == st.digest) {
            *lock(&p.pqc) = pqc;
            let (volumes, bound) = p.fence.with(|_, s| {
                let all: Vec<_> = s.volumes.values().cloned().collect();
                (all, s.bound())
            });
            for v in &volumes {
                v.wanted
                    .send_modify(|w| w.extend(plan_slots(v.spec.mode, &d)));
            }
            if d.generation > st.generation
                && st
                    .tripped_at
                    .is_none_or(|t| ack_trip.is_some_and(|a| a >= t))
            {
                for v in &bound {
                    let slots = plan_slots(v.spec.mode, &d);
                    if let Err(e) = v.ready(&slots, self.cfg.issue_timeout).await {
                        return (StageResult::ApplyFailed, e);
                    }
                }
            }
        }
        let preflight = d.stage() == MigrationStage::Preflight;
        let result = p.fence.advance(d.generation, digest, ack_trip, |next, s| {
            s.set_directive(std::mem::take(&mut d));
            render_all(next, s);
            Ok(())
        });
        match result {
            Ok(Advanced::Applied) => {
                lock(&p.last_trip).take();
                lock(&p.fuse).take();
                if preflight {
                    self.credential_reload(p);
                }
                (StageResult::Applied, String::new())
            }
            Ok(Advanced::Idempotent) => {
                hydrate(p, d);
                (StageResult::Idempotent, String::new())
            }
            Err(FenceError::Tripped { generation }) => {
                hydrate(p, d);
                (
                    StageResult::Tripped,
                    format!("fuse tripped at generation {generation}"),
                )
            }
            Err(FenceError::Stale { current }) => {
                (StageResult::Stale, format!("active generation {current}"))
            }
            Err(FenceError::Conflict) => (
                StageResult::Conflict,
                "same generation, different payload digest".into(),
            ),
            Err(FenceError::ZeroGeneration) => (
                StageResult::ZeroGeneration,
                "generation 0 is reserved".into(),
            ),
            Err(FenceError::ApplyFailed(e)) => (StageResult::ApplyFailed, e),
            Err(FenceError::Persist(e)) => {
                self.stop(format!("persist fence of {:?}: {e}", p.key));
                (
                    StageResult::ApplyFailed,
                    format!("persist fence state: {e}"),
                )
            }
        }
    }

    // ---- Fuse ----------------------------------------------------------------------------

    pub fn outcome(&self, o: proto::agility::v1::CanaryOutcome) {
        let Ok(key) = PolicyKey::new(&o.policy_namespace, &o.policy_name) else {
            return;
        };
        let Some(p) = lock(&self.policies).get(&key).cloned() else {
            return;
        };
        let Some(ip) = fuse::addr_from_bytes(&o.remote_addr) else {
            return;
        };
        let (generation, params, stage) = p.fence.with(|st, s| {
            let d = s
                .directive
                .as_ref()
                .filter(|d| d.generation == st.generation);
            (
                st.generation,
                d.and_then(|d| d.fuse),
                d.map_or(MigrationStage::Unspecified, |d| d.stage()),
            )
        });
        let Some(params) = params.filter(|_| generation != 0 && o.rollout_generation == generation)
        else {
            return;
        };
        let report = {
            let mut f = lock(&p.fuse);
            if f.as_ref().is_none_or(|(g, _)| *g != generation) {
                let window = params
                    .window
                    .and_then(|w| Duration::try_from(w).ok())
                    .unwrap_or(Duration::from_secs(10));
                *f = Some((
                    generation,
                    Fuse::new(
                        window,
                        params.distinct_prefixes as usize,
                        params.min_failure_ratio_bps,
                    ),
                ));
            }
            let Some((_, fuse)) = f.as_mut() else { return };
            if !fuse.record(Instant::now(), ip, o.post_sh_abort) {
                return;
            }
            let s = fuse.stats();
            FuseTripped {
                policy_uid: p.fence.owner().clone(),
                policy_namespace: key.namespace.clone(),
                policy_name: key.name.clone(),
                generation,
                distinct_failed_prefixes: s.distinct_failed_prefixes,
                failures: s.failures,
                attempts: s.attempts,
                window: fuse.window().try_into().ok(),
                tripped_at: Some(SystemTime::now().into()),
            }
        };
        let started = Instant::now();
        match p.fence.trip(generation, |st, s| {
            render_all(st, s);
        }) {
            Ok(true) => {
                tracing::warn!(policy = ?key, generation, fallback_us = started.elapsed().as_micros() as u64,
                    distinct_prefixes = report.distinct_failed_prefixes, failures = report.failures,
                    attempts = report.attempts, "local fuse tripped");
                metrics::local_trip(&key, stage);
                *lock(&p.last_trip) = Some(report.clone());
                self.uplink.send(Msg::FuseTripped(report));
            }
            Ok(false) | Err(FenceError::Stale { .. }) => {}
            Err(FenceError::Persist(e)) => self.stop(format!("persist fence of {key:?}: {e}")),
            Err(e) => tracing::error!(policy = ?key, error = ?e, "trip"),
        }
    }

    /// Calls [`Agent::tick`] for ever.
    pub async fn run_ticks(self: Arc<Self>) {
        let mut t = tokio::time::interval(stek::DRAIN_TICK);
        loop {
            t.tick().await;
            self.tick();
        }
    }

    /// Re-renders every volume, so the STEK drain and certificate expiry take effect.
    pub fn tick(&self) {
        let policies: Vec<_> = lock(&self.policies).values().cloned().collect();
        for p in policies {
            p.fence.with(|st, s| render_all(st, s));
        }
    }

    // ---- Volumes -------------------------------------------------------------------------

    pub fn volume(&self, volume_id: &str) -> Option<Arc<Volume>> {
        lock(&self.volumes).get(volume_id).cloned()
    }

    fn record_path(&self, volume_id: &str) -> PathBuf {
        self.cfg
            .state_dir
            .join("volumes")
            .join(format!("{volume_id}.json"))
    }

    /// Publishes a volume, or confirms a republish. For `files`, waits for the classical files.
    pub async fn publish(self: &Arc<Self>, spec: VolumeSpec) -> Result<(), tonic::Status> {
        let existing = lock(&self.volumes).get(&spec.volume_id).cloned();
        let v = match existing {
            Some(v) if v.spec == spec => v,
            Some(_) => {
                return Err(tonic::Status::already_exists(
                    "volume ID is published with other parameters",
                ));
            }
            None => {
                let body = serde_json::to_vec(&spec)
                    .map_err(|e| tonic::Status::internal(e.to_string()))?;
                write_atomic(&self.record_path(&spec.volume_id), &body)
                    .map_err(|e| tonic::Status::internal(format!("write volume record: {e}")))?;
                self.mount(&spec).map_err(|e| {
                    tonic::Status::internal(format!("mount {}: {e}", spec.target.display()))
                })?;
                let listener = match spec.mode {
                    Mode::Sds | Mode::Telemetry => {
                        let l = mount::bind_unix(&spec.target.join(SOCKET)).await;
                        Some(l.map_err(|e| {
                            tonic::Status::internal(format!("bind SDS socket: {e}"))
                        })?)
                    }
                    Mode::Files => None,
                };
                self.attach(spec, listener)
                    .map_err(tonic::Status::internal)?
            }
        };
        if v.spec.mode == Mode::Files {
            v.ready(
                &BTreeSet::from([CredentialSlot::Classical]),
                self.cfg.issue_timeout,
            )
            .await
            .map_err(tonic::Status::unavailable)?;
        }
        Ok(())
    }

    fn mount(&self, spec: &VolumeSpec) -> std::io::Result<()> {
        if mount::is_mounted(&spec.target)? {
            return Ok(());
        }
        std::fs::create_dir_all(&spec.target)?;
        match (spec.mode, spec.fs_group) {
            (Mode::Files, Some(gid)) => mount::mount_tmpfs(&spec.target, 0o750, Some(gid)),
            _ => mount::mount_tmpfs(&spec.target, 0o755, None),
        }
    }

    /// Starts serving a mounted volume. Without a `listener`, the SDS task binds the socket: the pod
    /// runs already and can delay it.
    fn attach(
        self: &Arc<Self>,
        spec: VolumeSpec,
        listener: Option<tokio::net::UnixListener>,
    ) -> Result<Arc<Volume>, String> {
        let p = self.policy(&spec.policy).map_err(|e| e.to_string())?;
        let mut tasks = Vec::new();
        let (sds, files) = match spec.mode {
            Mode::Sds | Mode::Telemetry => {
                let (tx, rx) = watch::channel(sds::Resources::default());
                tasks.push(tokio::spawn(serve_sds(
                    spec.target.join(SOCKET),
                    listener,
                    rx,
                )));
                (Some(tx), None)
            }
            Mode::Files => {
                let (writer, run) = files::Writer::new(spec.target.clone(), spec.fs_group);
                tasks.push(tokio::spawn(run));
                (None, Some(writer))
            }
        };
        let base = base_slots(spec.mode);
        let v = Arc::new(Volume {
            spec,
            creds: Mutex::default(),
            wanted: watch::channel(base).0,
            rotate: Mutex::default(),
            issued: watch::channel(0).0,
            last_error: Mutex::new("no issuance yet".into()),
            sds,
            files,
            tasks: Mutex::new(tasks),
            binding: Mutex::default(),
        });
        p.fence.with(|st, s| {
            if let Some(d) = &s.directive {
                v.wanted
                    .send_modify(|w| w.extend(plan_slots(v.spec.mode, d)));
            }
            *lock(&v.binding) = s.bindings.get(&v.spec.pod_uid).cloned();
            s.volumes.insert(v.spec.volume_id.clone(), v.clone());
            render(st, s, &v, &lock(&v.creds));
        });
        lock(&self.volumes).insert(v.spec.volume_id.clone(), v.clone());
        let (agent, pw, vw) = (Arc::downgrade(self), Arc::downgrade(&p), Arc::downgrade(&v));
        lock(&v.tasks).push(tokio::spawn(issuer(agent, pw, vw)));
        tracing::info!(volume = %v.spec.volume_id, pod = %v.spec.pod_uid, policy = ?v.spec.policy, mode = ?v.spec.mode, "volume published");
        Ok(v)
    }

    /// Unpublishes a volume. Idempotent, also for volumes that this process never saw.
    pub async fn unpublish(&self, volume_id: &str, target: &Path) -> Result<(), tonic::Status> {
        let v = lock(&self.volumes).remove(volume_id);
        if let Some(v) = &v {
            if let Some(p) = lock(&self.policies).get(&v.spec.policy).cloned() {
                p.fence.with(|_, s| s.volumes.remove(volume_id));
            }
            let tasks = std::mem::take(&mut *lock(&v.tasks));
            for t in tasks {
                t.abort();
                let _ = t.await;
            }
            lock(&v.creds).clear();
        }
        let internal = |what: &str, e: std::io::Error| {
            tonic::Status::internal(format!("{what} {}: {e}", target.display()))
        };
        if mount::is_mounted(target).map_err(|e| internal("read mounts for", e))? {
            mount::unmount(target).map_err(|e| internal("unmount", e))?;
        }
        match std::fs::remove_dir(target) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(internal("remove", e));
            }
            _ => {}
        }
        match std::fs::remove_file(self.record_path(volume_id)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(internal("remove record of", e));
            }
            _ => {}
        }
        if v.is_some() {
            tracing::info!(volume = %volume_id, "volume unpublished");
        }
        Ok(())
    }

    /// Stops serving all volumes and keeps them mounted, as before a restart.
    pub async fn close(&self) {
        let volumes: Vec<_> = lock(&self.volumes).values().cloned().collect();
        for v in volumes {
            let tasks = std::mem::take(&mut *lock(&v.tasks));
            for t in tasks {
                t.abort();
                let _ = t.await;
            }
        }
    }

    /// Restores the volumes that kubelet still has mounted, and removes records and mounts that
    /// belong to no running volume.
    fn restore_volumes(self: &Arc<Self>) -> std::io::Result<()> {
        let mounted: BTreeSet<PathBuf> = mount::volumes().unwrap_or_default().into_iter().collect();
        let mut restored = BTreeSet::new();
        for e in std::fs::read_dir(self.cfg.state_dir.join("volumes"))? {
            let path = e?.path();
            if path.extension().is_none_or(|x| x != "json") {
                continue;
            }
            let spec: Option<VolumeSpec> = std::fs::read(&path)
                .ok()
                .and_then(|b| serde_json::from_slice(&b).ok());
            match spec {
                Some(spec) if mounted.contains(&spec.target) => {
                    restored.insert(spec.target.clone());
                    if let Err(e) = self.attach(spec, None) {
                        tracing::error!(record = %path.display(), error = %e, "restore volume");
                    }
                }
                _ => {
                    tracing::info!(record = %path.display(), "remove the record of a volume without mount");
                    std::fs::remove_file(&path)?;
                }
            }
        }
        let pods = self.cfg.kubelet_dir.join("pods");
        for m in mounted
            .difference(&restored)
            .filter(|m| m.starts_with(&pods))
        {
            tracing::warn!(mount = %m.display(), "unmount a volume without record");
            mount::unmount(m)?;
            let _ = std::fs::remove_dir(m);
        }
        Ok(())
    }

    // ---- Issuance ------------------------------------------------------------------------

    async fn issue(
        &self,
        p: &Policy,
        v: &Volume,
        slot: CredentialSlot,
    ) -> Result<Credential, String> {
        // Only a current binding authorizes a new CSR. A removed binding stops renewal, and the
        // volume keeps its credentials until unpublish.
        let binding = p
            .fence
            .with(|_, s| s.bindings.get(&v.spec.pod_uid).cloned());
        let binding = binding.ok_or_else(|| format!("no PodBinding for pod {}", v.spec.pod_uid))?;
        let pqc = *lock(&p.pqc);
        let alg = match slot {
            CredentialSlot::Pqc => pqc.ok_or("no PQC signature algorithm in the directive")?,
            _ => KeyAlg::EcdsaP256,
        };
        let key = SlotKey::generate(alg).map_err(|e| format!("generate key: {e}"))?;
        let dns: &[String] = if slot == CredentialSlot::TelemetryClient {
            &[]
        } else {
            &binding.dns_names
        };
        let csr_pem = key.csr_pem(&binding.spiffe_id, dns)?;
        let started = SystemTime::now();
        let req = IssueRequest {
            request_id: crate::sync::request_id(),
            pod_uid: v.spec.pod_uid.clone(),
            policy_namespace: p.key.namespace.clone(),
            policy_name: p.key.name.clone(),
            slot: slot.into(),
            csr_pem,
        };
        let r = self.uplink.issue(req, self.cfg.issue_timeout).await?;
        if !r.error.is_empty() {
            return Err(format!("operator: {}", r.error));
        }
        if r.pod_uid != v.spec.pod_uid || r.slot() != slot {
            return Err("response for another pod or slot".into());
        }
        if r.certificate_chain_pem.len() > MAX_CHAIN_BYTES
            || r.trust_bundle_pem.len() > MAX_TRUST_BYTES
        {
            return Err("certificate chain or trust bundle too large".into());
        }
        if r.trust_bundle_pem.is_empty() || !key.certifies(&r.certificate_chain_pem) {
            return Err(
                "response does not certify the generated key or has no trust bundle".into(),
            );
        }
        let not_after = r
            .not_after
            .and_then(|t| SystemTime::try_from(t).ok())
            .ok_or("response has no not_after")?;
        let lifetime = not_after
            .duration_since(started)
            .map_err(|_| "certificate is already expired")?;
        Ok(Credential {
            key,
            chain: r.certificate_chain_pem,
            trust: r.trust_bundle_pem,
            renew_at: started + lifetime * 2 / 3,
        })
    }

    // ---- CredentialReload ----------------------------------------------------------------

    fn credential_reload(self: &Arc<Self>, p: &Arc<Policy>) {
        let (generation, volumes) = p.fence.with(|st, s| {
            (
                st.generation,
                s.volumes
                    .values()
                    .filter(|v| v.spec.mode == Mode::Files)
                    .cloned()
                    .collect::<Vec<_>>(),
            )
        });
        for v in volumes {
            let (agent, key) = (self.clone(), p.key.clone());
            lock(&v.tasks).push(tokio::spawn({
                let v = v.clone();
                async move {
                    let report = crate::reload::run(&agent, &v, generation).await;
                    let report = proto::agility::v1::CredentialReload {
                        policy_namespace: key.namespace,
                        policy_name: key.name,
                        generation,
                        pod_uid: v.spec.pod_uid.clone(),
                        rotated_at: report.rotated_at.map(Into::into),
                        opened_at: report.opened_at.map(Into::into),
                    };
                    agent.uplink.send(Msg::CredentialReload(report));
                }
            }));
        }
    }

    /// Issues a new credential for `slot` now and waits until the volume serves it.
    pub async fn rotate(&self, v: &Volume, slot: CredentialSlot) -> Result<(), String> {
        let before = v.credential(slot);
        let mut rx = v.issued.subscribe();
        lock(&v.rotate).insert(slot);
        v.wanted.send_modify(|w| _ = w.insert(slot));
        let wait = async {
            while v.credential(slot).map(|c| Arc::as_ptr(&c)) == before.as_ref().map(Arc::as_ptr) {
                if rx.changed().await.is_err() {
                    break;
                }
            }
            v.settled().await
        };
        tokio::time::timeout(self.cfg.issue_timeout, wait)
            .await
            .unwrap_or_else(|_| Err(lock(&v.last_error).clone()))
            .map_err(|e| format!("rotation: {e}"))
    }
}

/// Loads a directive that the fence did not advance to, when this process serves an older one:
/// the operator sends the current directive again after a restart. A tripped fence
/// keeps every resource on its fallback slot, so this never enables the canary.
fn hydrate(p: &Policy, mut d: StageDirective) {
    p.fence.with(|st, s| {
        if s.directive
            .as_ref()
            .is_none_or(|cur| cur.generation < d.generation)
        {
            s.set_directive(std::mem::take(&mut d));
            render_all(st, s);
        }
    });
    zeroize_stek(&mut d);
}

/// The SDS server of one volume.
async fn serve_sds(
    socket: PathBuf,
    listener: Option<tokio::net::UnixListener>,
    resources: watch::Receiver<sds::Resources>,
) {
    let listener = match listener {
        Some(l) => l,
        None => loop {
            match mount::bind_unix(&socket).await {
                Ok(l) => break l,
                Err(e) => {
                    tracing::error!(socket = %socket.display(), error = %e, retry_in = ?files::RETRY, "bind SDS socket");
                    tokio::time::sleep(files::RETRY).await;
                }
            }
        },
    };
    let incoming = tokio_stream::wrappers::UnixListenerStream::new(listener);
    if let Err(e) = tonic::transport::Server::builder()
        .add_service(sds::Sds::service(resources))
        .serve_with_incoming(incoming)
        .await
    {
        tracing::error!(socket = %socket.display(), error = %e, "SDS server");
    }
}

/// The issuance and renewal loop of one volume.
async fn issuer(
    agent: std::sync::Weak<Agent>,
    p: std::sync::Weak<Policy>,
    v: std::sync::Weak<Volume>,
) {
    let Some(mut wanted) = v.upgrade().map(|v| v.wanted.subscribe()) else {
        return;
    };
    let mut backoff: BTreeMap<CredentialSlot, (Instant, Duration)> = BTreeMap::new();
    loop {
        let (Some(agent), Some(p), Some(v)) = (agent.upgrade(), p.upgrade(), v.upgrade()) else {
            return;
        };
        let slots = wanted.borrow_and_update().clone();
        let mut wake = Instant::now() + Duration::from_secs(3600);
        for slot in slots {
            let now = SystemTime::now();
            let forced = lock(&v.rotate).contains(&slot);
            let due = forced || v.credential(slot).is_none_or(|c| c.renew_at <= now);
            if !due {
                let at = v
                    .credential(slot)
                    .map(|c| c.renew_at.duration_since(now).unwrap_or_default());
                wake = wake.min(Instant::now() + at.unwrap_or_default());
                continue;
            }
            if let Some((next, _)) = backoff
                .get(&slot)
                .filter(|(next, _)| *next > Instant::now())
            {
                wake = wake.min(*next);
                continue;
            }
            match agent.issue(&p, &v, slot).await {
                Ok(c) => {
                    backoff.remove(&slot);
                    lock(&v.rotate).remove(&slot);
                    wake = wake.min(
                        Instant::now()
                            + c.renew_at
                                .duration_since(SystemTime::now())
                                .unwrap_or_default(),
                    );
                    p.fence.with(|st, s| {
                        // A waiter that sees the credential then also sees its payload.
                        let mut creds = lock(&v.creds);
                        creds.insert(slot, Arc::new(c));
                        render(st, s, &v, &creds);
                    });
                    let _ = tokio::time::timeout(agent.cfg.issue_timeout, v.settled()).await;
                    v.issued.send_modify(|n| *n += 1);
                    tracing::info!(volume = %v.spec.volume_id, slot = ?slot, "credential issued");
                }
                Err(e) => {
                    let delay = backoff.get(&slot).map_or(Duration::from_secs(1), |(_, d)| {
                        (*d * 2).min(Duration::from_secs(60))
                    });
                    tracing::warn!(volume = %v.spec.volume_id, slot = ?slot, error = %e, retry_in = ?delay, "issuance failed");
                    *lock(&v.last_error) = e;
                    backoff.insert(slot, (Instant::now() + delay, delay));
                    v.issued.send_modify(|_| {});
                    wake = wake.min(Instant::now() + delay);
                }
            }
        }
        drop((agent, p, v));
        tokio::select! {
            _ = tokio::time::sleep_until(wake.into()) => {}
            changed = wanted.changed() => {
                if changed.is_err() {
                    return;
                }
                backoff.clear();
            }
        }
    }
}

fn base_slots(mode: Mode) -> BTreeSet<CredentialSlot> {
    match mode {
        Mode::Sds => BTreeSet::from([CredentialSlot::Classical, CredentialSlot::TelemetryClient]),
        Mode::Telemetry => BTreeSet::from([CredentialSlot::TelemetryClient]),
        Mode::Files => BTreeSet::from([CredentialSlot::Classical]),
    }
}

/// Slots that a volume must hold before a directive applies. The telemetry client certificate is not
/// one of them, because a rollback must not wait for it.
fn plan_slots(mode: Mode, d: &StageDirective) -> BTreeSet<CredentialSlot> {
    let mut s = base_slots(mode);
    s.remove(&CredentialSlot::TelemetryClient);
    for r in d.sds_plan.iter().flat_map(|p| &p.resources) {
        s.extend(
            [r.slot(), r.fallback_slot()]
                .into_iter()
                .filter(|s| *s != CredentialSlot::Unspecified),
        );
    }
    s
}

/// Checks a directive at the trust boundary. Returns the PQC key type.
fn validate(key: &PolicyKey, d: &StageDirective) -> Result<Option<KeyAlg>, String> {
    let names = [key.resource("baseline"), key.resource("canary")];
    let mut uses_pqc = false;
    for r in d.sds_plan.iter().flat_map(|p| &p.resources) {
        if !names.contains(&r.name) {
            return Err(format!(
                "SDS resource {:?} does not belong to the policy",
                r.name
            ));
        }
        if r.slot() == CredentialSlot::Unspecified
            || r.slot() == CredentialSlot::TelemetryClient
            || r.fallback_slot() == CredentialSlot::TelemetryClient
        {
            return Err(format!("SDS resource {:?} has an invalid slot", r.name));
        }
        uses_pqc |= r.slot() == CredentialSlot::Pqc || r.fallback_slot() == CredentialSlot::Pqc;
    }
    if let Some(ring) = &d.stek_ring
        && (ring.draining.len() > 16
            || ring
                .active
                .iter()
                .chain(&ring.draining)
                .any(|k| k.key.len() != stek::KEY_LEN))
    {
        return Err("STEK ring has keys that are not 80 bytes or too many epochs".into());
    }
    if let Some(f) = &d.fuse {
        let w = f.window.and_then(|w| Duration::try_from(w).ok());
        if w.is_none_or(|w| w.is_zero() || w > Duration::from_secs(3600))
            || f.min_failure_ratio_bps > 10_000
        {
            return Err("fuse parameters out of range".into());
        }
    }
    if d.cohort_hash.is_some_and(|c| c.canary_weight_bps > 10_000) {
        return Err("cohort weight out of range".into());
    }
    let pqc = match d.pqc_signature_algorithm.as_str() {
        "" => None,
        name => Some(
            KeyAlg::pqc(name)
                .ok_or_else(|| format!("unsupported PQC signature algorithm {name:?}"))?,
        ),
    };
    if uses_pqc && pqc.is_none() {
        return Err("the plan serves CREDENTIAL_SLOT_PQC without pqc_signature_algorithm".into());
    }
    Ok(pqc)
}

fn render_all(st: &FenceState, s: &Serving) {
    for v in s.volumes.values() {
        render(st, s, v, &lock(&v.creds));
    }
}

/// What a volume serves for the fence state and the directive. After a trip, every resource
/// serves its fallback slot, so the canary name carries classical material.
///
/// It runs under the fence and on a runtime worker, so it only hands the content over. The SDS
/// streams and the files writer of the volume take the last one.
fn render(
    st: &FenceState,
    s: &Serving,
    v: &Volume,
    creds: &BTreeMap<CredentialSlot, Arc<Credential>>,
) {
    let tripped = st.tripped_at.is_some();
    let key = &v.spec.policy;
    let d = s.directive.as_ref();
    let slot_for = |cohort: &str| {
        let name = key.resource(cohort);
        d.and_then(|d| d.sds_plan.as_ref())
            .and_then(|p| p.resources.iter().find(|r| r.name == name))
            .map(|r| if tripped { r.fallback_slot() } else { r.slot() })
            .filter(|s| *s != CredentialSlot::Unspecified)
            .unwrap_or(CredentialSlot::Classical)
    };
    let trust: String = [CredentialSlot::Classical, CredentialSlot::Pqc]
        .iter()
        .filter_map(|s| creds.get(s).map(|c| c.trust.trim_end().to_owned()))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(|t| t + "\n")
        .collect();
    match (&v.sds, &v.files) {
        (Some(tx), _) => {
            let mut out = BTreeMap::new();
            for cohort in ["baseline", "canary"] {
                if let Some(c) = creds.get(&slot_for(cohort)) {
                    let name = key.resource(cohort);
                    out.insert(
                        name.clone(),
                        sds::tls_certificate(&name, &c.chain, &c.key.private_key_pem()),
                    );
                }
            }
            if !trust.is_empty() {
                let name = key.resource("trust");
                out.insert(name.clone(), sds::validation_context(&name, &trust));
            }
            let stek = ["stek", "stek-canary"].map(|s| key.resource(s));
            if !s.bindings.contains_key(&v.spec.pod_uid) {
                // The author of a pod chooses the policy of the volume, so the name gives no
                // right to the shared keys. A pod that had a binding keeps its last keys: without
                // them, an Envoy that restarts in the pod would wait without an end.
                let old = tx.borrow();
                out.extend(stek.into_iter().filter_map(|n| {
                    let keys = old.secrets.get(&n)?.clone();
                    Some((n, keys))
                }));
            } else if let Some(ring) = d.and_then(|d| d.stek_ring.as_ref()) {
                let keys = stek::keys(ring, &v.spec.pod_uid, SystemTime::now());
                if !keys.is_empty() {
                    let canary: Vec<_> = keys.iter().map(|k| stek::canary_key(k)).collect();
                    let canary: Vec<&[u8]> = canary.iter().map(|k| k.as_slice()).collect();
                    for (name, keys) in stek.into_iter().zip([keys.as_slice(), canary.as_slice()]) {
                        out.insert(name.clone(), sds::session_ticket_keys(&name, keys));
                    }
                }
            }
            if let Some(c) = creds.get(&CredentialSlot::TelemetryClient) {
                out.insert(
                    TELEMETRY_RESOURCE.into(),
                    sds::tls_certificate(TELEMETRY_RESOURCE, &c.chain, &c.key.private_key_pem()),
                );
                // The trust bundle of this slot is the Epitaxy internal CA, for the engine.
                out.insert(
                    TELEMETRY_TRUST_RESOURCE.into(),
                    sds::validation_context(TELEMETRY_TRUST_RESOURCE, &c.trust),
                );
            }
            sds::publish(tx, out);
        }
        (None, None) => {}
        (None, Some(writer)) => {
            let (canary, list) = lock(&v.binding)
                .as_ref()
                .map_or_else(Default::default, |b| {
                    (
                        b.cohort() == TrafficCohort::Canary,
                        b.pqc_credential_list_pem.clone(),
                    )
                });
            let top = slot_for(if canary { "canary" } else { "baseline" });
            let top = creds
                .get(&top)
                .or_else(|| creds.get(&CredentialSlot::Classical));
            let Some(top) = top else { return };
            let (key_mode, crt_mode) = if v.spec.fs_group.is_some() {
                (0o440, 0o444)
            } else {
                (0o444, 0o444)
            };
            let file = |path: String, data: &[u8], mode| files::File {
                path,
                data: Zeroizing::new(data.to_vec()),
                mode,
            };
            let set = |dir: &str, c: &Credential| {
                let mut out = vec![
                    file(format!("{dir}tls.crt"), c.chain.as_bytes(), crt_mode),
                    file(
                        format!("{dir}tls.key"),
                        c.key.private_key_pem().as_bytes(),
                        key_mode,
                    ),
                    file(format!("{dir}ca.crt"), trust.as_bytes(), crt_mode),
                ];
                // The list is for one key: a renewed key serves without it until the next binding.
                if list.len() <= MAX_CHAIN_BYTES && c.key.certifies(&list) {
                    out.push(file(
                        format!("{dir}credentials.pem"),
                        list.as_bytes(),
                        crt_mode,
                    ));
                }
                out
            };
            let mut payload: Vec<files::File> = set("", top);
            for (slot, dir) in [
                (CredentialSlot::Classical, "classical/"),
                (CredentialSlot::Pqc, "pqc/"),
            ] {
                if let Some(c) = creds.get(&slot) {
                    payload.extend(set(dir, c));
                }
            }
            writer.publish(payload);
        }
    }
}
