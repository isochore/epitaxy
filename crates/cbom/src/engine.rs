// SPDX-License-Identifier: Apache-2.0

//! The shared engine state and its loops: slice closing, debounced publication, the summary
//! writer, hydration of a new leader and the sunset and quantum level gauges.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime};

use k8s_openapi::api::apps::v1::ReplicaSet;
use k8s_openapi::api::batch::v1::Job;
use k8s_openapi::api::core::v1::{ConfigMap, Secret};
use kube::api::{Api, ApiResource, DynamicObject, ListParams, Patch, PatchParams};
use kube::core::NamespaceResourceScope;
use proto::agility::v1::CohortSlice;
use serde_json::{Value, json};
use tokio::sync::{broadcast, mpsc, watch};

use crate::cbom::{self, Snapshot};
use crate::metrics::{self, Totals};
use crate::model::{MAX_GAP, Model, Owner, Secs, SunsetRule, WorkloadKey};

/// A published document: (digest, URI, `postureLastSeen` of the status).
type Unrestored = (String, String, Value);
/// The first pod of a workload: (uid, name, owner).
type PodRef = (String, String, Option<Owner>);
use crate::oci::{self, PublicKey, Registry, Repository, Signer};
use crate::slices::{Dedupe, Slices};
use crate::status::{self, WritePolicy};

pub const FIELD_MANAGER: &str = "epitaxy-cbom-engine";
/// The public keys that verify attestations, in `cosign.pub`. During a rotation it has the
/// previous key too.
const PUBLIC_KEYS: &str = "epitaxy-cbom-signing-pub";

pub fn now() -> Secs {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Locks a mutex. A panic in another holder leaves consistent data, because every update is a
/// single map operation.
pub fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

pub struct Config {
    /// The engine namespace: the Lease, the Secrets and the summaries of hosts.
    pub namespace: String,
    pub probe_sa: (String, String),
    pub operator_sa: (String, String),
    pub cluster: String,
    /// Empty: no documents.
    pub oci_repository: String,
    pub registry_ca: Option<Vec<u8>>,
    pub signing_secret: String,
    pub registry_secret: String,
    pub debounce: Secs,
    pub max_delay: Secs,
    pub summary_interval: Secs,
    pub summary_qps: u32,
}

/// The publication debounce of one workload: stable for `--cbom-debounce`, or at the latest
/// `--cbom-max-delay` after the first change.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Debounce {
    pub published: Option<String>,
    /// (digest, first change, last change)
    pending: Option<(String, Secs, Secs)>,
}

impl Debounce {
    pub fn observe(&mut self, digest: &str, now: Secs) {
        if self.published.as_deref() == Some(digest) {
            self.pending = None;
            return;
        }
        match &mut self.pending {
            Some((d, _, last)) if d != digest => {
                *d = digest.to_owned();
                *last = now;
            }
            Some(_) => {}
            None => self.pending = Some((digest.to_owned(), now, now)),
        }
    }

    /// Stable for `debounce`, or pending for `max_delay` since the first change.
    pub fn due(&self, now: Secs, debounce: Secs, max_delay: Secs) -> bool {
        self.pending.as_ref().is_some_and(|(_, first, last)| {
            now.saturating_sub(*last) >= debounce || now.saturating_sub(*first) >= max_delay
        })
    }

    pub fn pending(&self) -> bool {
        self.pending.is_some()
    }

    pub fn done(&mut self, digest: &str) {
        self.published = Some(digest.to_owned());
        if self.pending.as_ref().is_some_and(|(d, ..)| d == digest) {
            self.pending = None;
        }
    }
}

pub fn summary_resource() -> ApiResource {
    ApiResource {
        group: "epitaxy.isochore.github.io".into(),
        version: "v1alpha1".into(),
        api_version: "epitaxy.isochore.github.io/v1alpha1".into(),
        kind: "WorkloadCryptoSummary".into(),
        plural: "workloadcryptosummaries".into(),
    }
}

pub struct Engine {
    pub cfg: Config,
    pub model: Mutex<Model>,
    pub slices: Mutex<Slices>,
    pub dedupe: Mutex<Dedupe>,
    pub feed: broadcast::Sender<Arc<CohortSlice>>,
    /// True on the leader after hydration: it serves the streams and reports Ready.
    pub leading: AtomicBool,
    /// (`latestCbomDigest`, `latestCbomOciUri`) per workload.
    pub published: Mutex<HashMap<WorkloadKey, (String, String)>>,
    /// The key hint of an attestation that each published document is known to have. Only this
    /// process or a verified signature adds an entry, so the engine made these documents.
    attested: Mutex<HashMap<WorkloadKey, String>>,
    debounce: Mutex<HashMap<WorkloadKey, Debounce>>,
    /// Published documents that a new leader could not load yet. Their workloads
    /// are not published, because a new document would lack the ratchet marks of the old one.
    unrestored: Mutex<HashMap<WorkloadKey, Unrestored>>,
    writes: mpsc::Sender<WorkloadKey>,
    writes_rx: Mutex<Option<mpsc::Receiver<WorkloadKey>>>,
}

impl Engine {
    pub fn new(cfg: Config, model: Model) -> Arc<Self> {
        let (writes, rx) = mpsc::channel(4096);
        Arc::new(Self {
            cfg,
            model: Mutex::new(model),
            slices: Mutex::new(Slices::new(now(), 16_384)),
            dedupe: Mutex::new(Dedupe::new(131_072)),
            feed: broadcast::channel(4096).0,
            leading: AtomicBool::new(false),
            unrestored: Mutex::new(HashMap::new()),
            published: Mutex::new(HashMap::new()),
            attested: Mutex::new(HashMap::new()),
            debounce: Mutex::new(HashMap::new()),
            writes,
            writes_rx: Mutex::new(Some(rx)),
        })
    }

    pub fn is_leader(&self) -> bool {
        self.leading.load(Ordering::Acquire)
    }

    /// Becomes the serving leader. Slices start at the next window, because the earlier ones
    /// may hold counts of the previous leader.
    pub fn lead(&self) {
        *lock(&self.slices) = Slices::new(now(), 16_384);
        self.leading.store(true, Ordering::Release);
    }

    /// Closes the cohort windows every 250 ms and sends their slices.
    pub async fn run_slices(self: Arc<Self>, mut shutdown: watch::Receiver<bool>) {
        let mut t = tokio::time::interval(Duration::from_millis(250));
        loop {
            tokio::select! {
                _ = t.tick() => {}
                _ = shutdown.wait_for(|s| *s) => return,
            }
            for s in lock(&self.slices).close(now()) {
                // No watcher is not an error: a missing slice is a gap for the breaker.
                let _ = self.feed.send(Arc::new(s));
            }
        }
    }

    /// Queues a status write when a ratchet mark of the workload rose or a caller without a hybrid
    /// offer is new, so a crash does not lose them.
    pub fn save(&self, m: &mut Model, k: &WorkloadKey) {
        let unsaved = m
            .workloads
            .get_mut(k)
            .is_some_and(|w| std::mem::take(&mut w.unsaved));
        if unsaved {
            // A full queue loses nothing: the list of the writer has every workload.
            let _ = self.writes.try_send(k.clone());
        }
    }

    /// Updates the debounce state from the workloads whose CBOM may have changed, and returns
    /// the workloads that are due. `flush` returns every pending workload, for shutdown. It holds
    /// one snapshot and one document at a time, so its memory does not grow with the cluster.
    fn due(&self, now: Secs, flush: bool) -> Vec<WorkloadKey> {
        let changed: Vec<WorkloadKey> = {
            let mut m = lock(&self.model);
            let all = std::mem::take(&mut m.cluster.changed);
            let namespaces = std::mem::take(&mut m.cluster.changed_namespaces);
            m.workloads
                .iter_mut()
                .filter(|(k, w)| all || w.changed || namespaces.contains(&k.namespace))
                .map(|(k, w)| {
                    w.changed = false;
                    k.clone()
                })
                .collect()
        };
        for k in &changed {
            let s = Snapshot::of(&lock(&self.model), k);
            match cbom::document(&s, now) {
                Ok(doc) => lock(&self.debounce)
                    .entry(k.clone())
                    .or_default()
                    .observe(&doc.digest, now),
                Err(e) => tracing::error!(workload = ?k, error = %e, "synthesize CBOM"),
            }
        }
        let m = lock(&self.model);
        let mut deb = lock(&self.debounce);
        let unrestored = lock(&self.unrestored);
        deb.retain(|k, _| m.workloads.contains_key(k));
        deb.iter()
            .filter(|(k, d)| {
                // Marks that do not fit in the status are durable only in a document.
                let urgent = flush || m.workloads.get(*k).is_some_and(|w| w.marks_overflow);
                (d.due(now, self.cfg.debounce, self.cfg.max_delay) || (d.pending() && urgent))
                    && !unrestored.contains_key(*k)
            })
            .map(|(k, _)| k.clone())
            .collect()
    }

    /// The signer and registry client, read from the only two Secrets that the engine may read.
    /// They are read for each publication round, so a rotated key or credential takes effect at
    /// the next round.
    async fn publisher(&self, kube: &kube::Client) -> Result<(Arc<Signer>, Arc<Registry>), String> {
        let secrets: Api<Secret> = Api::namespaced(kube.clone(), &self.cfg.namespace);
        let data = |s: Option<Secret>, key: &str| {
            s.and_then(|s| s.data)
                .and_then(|d| d.get(key).map(|b| b.0.clone()))
        };
        let signing = secrets
            .get_opt(&self.cfg.signing_secret)
            .await
            .map_err(|e| format!("read Secret {}: {e}", self.cfg.signing_secret))?;
        let key = data(signing, "key.pem")
            .ok_or_else(|| format!("Secret {} has no key.pem", self.cfg.signing_secret))?;
        let signer = Arc::new(Signer::from_pem(&key)?);
        let host = self
            .cfg
            .oci_repository
            .split('/')
            .next()
            .unwrap_or_default();
        let creds = match data(
            secrets
                .get_opt(&self.cfg.registry_secret)
                .await
                .map_err(|e| format!("read Secret {}: {e}", self.cfg.registry_secret))?,
            ".dockerconfigjson",
        ) {
            Some(cfg) => oci::docker_auth(&cfg, host)?,
            None => None,
        };
        let registry = Arc::new(Registry::new(host, self.cfg.registry_ca.as_deref(), creds)?);
        Ok((signer, registry))
    }

    /// The keys that a published document can have an attestation of, the current one first.
    async fn trusted_keys(&self, kube: &kube::Client, signer: &Signer) -> Vec<PublicKey> {
        let maps: Api<ConfigMap> = Api::namespaced(kube.clone(), &self.cfg.namespace);
        let published = maps.get_opt(PUBLIC_KEYS).await;
        let published = published.map_err(|e| e.to_string()).and_then(|m| {
            let pem = m.and_then(|m| m.data?.remove("cosign.pub"));
            PublicKey::from_pem(pem.unwrap_or_default().as_bytes())
        });
        let mut keys = vec![signer.public().clone()];
        match published {
            Ok(k) => keys.extend(k),
            Err(e) => {
                tracing::warn!(error = %e, "read ConfigMap {PUBLIC_KEYS}; trust only the current signing key");
            }
        }
        keys
    }

    fn repository(&self, k: &WorkloadKey) -> Result<Repository, String> {
        Repository::for_workload(
            &self.cfg.oci_repository,
            &self.cfg.cluster,
            &k.namespace,
            &k.kind,
            &k.name,
        )
    }

    /// Whether `uri` names a digest in the repository of the workload.
    fn owns(&self, k: &WorkloadKey, uri: &str) -> bool {
        let Ok(repo) = self.repository(k) else {
            return false;
        };
        uri.strip_prefix(&format!("{}@sha256:", repo.name()))
            .is_some_and(|hex| {
                hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            })
    }

    /// Publishes the due documents, then queues their status writes, so a summary never points
    /// at an artifact that is not complete.
    pub async fn publish_due(&self, kube: &kube::Client, flush: bool) {
        if self.cfg.oci_repository.is_empty() {
            return;
        }
        let t = now();
        let due = self.due(t, flush);
        if due.is_empty() {
            return;
        }
        let (signer, registry) = match self.publisher(kube).await {
            Ok(p) => p,
            Err(e) => {
                metrics::publication("credential_error");
                tracing::error!(error = %e, "cannot publish CBOM documents");
                return;
            }
        };
        for k in &due {
            let s = {
                let mut m = lock(&self.model);
                if let Some(w) = m.workloads.get_mut(k) {
                    w.marks_overflow = false;
                }
                Snapshot::of(&m, k)
            };
            let doc = match cbom::document(&s, t) {
                Ok(d) => d,
                Err(e) => {
                    tracing::error!(workload = ?s.key, error = %e, "synthesize CBOM");
                    continue;
                }
            };
            let repo = match self.repository(k) {
                Ok(r) => r,
                Err(e) => {
                    tracing::error!(workload = ?k, error = %e, "CBOM repository");
                    continue;
                }
            };
            match registry.publish(&repo, &signer, &doc).await {
                Ok((uri, referrers)) => {
                    metrics::publication(if referrers {
                        "referrers_api"
                    } else {
                        "referrers_tag"
                    });
                    tracing::info!(workload = ?k, digest = %doc.digest, %uri, "published CBOM");
                    lock(&self.debounce)
                        .entry(k.clone())
                        .or_default()
                        .done(&doc.digest);
                    if let Some(w) = lock(&self.model).workloads.get_mut(k) {
                        w.marks_published(&s.entries);
                    }
                    lock(&self.published).insert(k.clone(), (doc.digest.clone(), uri));
                    lock(&self.attested).insert(k.clone(), signer.hint().to_owned());
                    let _ = self.writes.try_send(k.clone());
                }
                Err(e) => {
                    metrics::publication("registry_error");
                    if let Some(w) = lock(&self.model).workloads.get_mut(k) {
                        w.marks_overflow |= s.entries.iter().any(|e| e.2.is_some());
                    }
                    tracing::error!(workload = ?k, error = %e, "publish CBOM; retry at the next tick");
                }
            }
        }
    }

    pub async fn run_publisher(
        self: Arc<Self>,
        kube: kube::Client,
        mut shutdown: watch::Receiver<bool>,
    ) {
        if self.cfg.oci_repository.is_empty() {
            return;
        }
        let mut t = tokio::time::interval(PUBLISH_INTERVAL);
        let mut keys = KeyRotation::default();
        loop {
            tokio::select! {
                _ = t.tick() => {}
                _ = shutdown.wait_for(|s| *s) => return,
            }
            self.publish_due(&kube, false).await;
            self.attest_stale(&kube, &mut keys).await;
        }
    }

    /// Attaches an attestation of the current signing key to published documents that have none,
    /// at most [`ATTEST_PER_ROUND`] in one round. The posture and the document stay the same, so
    /// the summary keeps its reference. A document that only a status names gets no signature.
    async fn attest_stale(&self, kube: &kube::Client, keys: &mut KeyRotation) {
        let t = now();
        if t < keys.check_at && self.stale(&keys.hint).is_empty() {
            return;
        }
        let (signer, registry) = match self.publisher(kube).await {
            Ok(p) => p,
            Err(e) => {
                tracing::error!(error = %e, "cannot check the attestations of the CBOM documents");
                return;
            }
        };
        if t >= keys.check_at {
            keys.check_at = t + KEY_CHECK_INTERVAL;
        }
        signer.hint().clone_into(&mut keys.hint);
        keys.retry_at.retain(|_, at| *at > t);
        let mut stale = self.stale(&keys.hint);
        let documents = lock(&self.published).len();
        keys.totals
            .attestations(documents.saturating_sub(stale.len()), stale.len());
        let created = crate::rfc3339(i64::try_from(t).unwrap_or(i64::MAX));
        {
            let made = lock(&self.attested);
            stale.retain(|(k, _)| made.contains_key(k) && !keys.retry_at.contains_key(k));
        }
        for (k, uri) in stale.into_iter().take(ATTEST_PER_ROUND) {
            let api = Api::<DynamicObject>::namespaced_with(
                kube.clone(),
                self.summary_namespace(&k),
                &summary_resource(),
            );
            let result = async {
                let summary = api.get_opt(&k.summary_name()).await;
                if summary
                    .map_err(|e| format!("read the summary: {e}"))?
                    .is_none()
                {
                    return Ok(false); // The workload is gone, so nothing refers to the document.
                }
                let current = std::slice::from_ref(signer.public());
                if registry.attested_by(&uri, current).await?.is_none() {
                    registry.attest_again(&uri, &signer, &created).await?;
                    metrics::publication("attested_again");
                    tracing::info!(workload = ?k, %uri, "attested the CBOM with the current signing key");
                }
                Ok::<_, String>(true)
            };
            match result.await {
                Ok(true) => {
                    lock(&self.attested).insert(k, signer.hint().to_owned());
                }
                Ok(false) => {
                    lock(&self.published).remove(&k);
                    lock(&self.attested).remove(&k);
                }
                Err(e) => {
                    metrics::publication("registry_error");
                    tracing::warn!(workload = ?k, %uri, error = %e, "attest the CBOM with the current signing key");
                    keys.retry_at.insert(k, t + ATTEST_RETRY);
                }
            }
        }
    }

    /// The published documents without a known attestation of the key `hint`.
    fn stale(&self, hint: &str) -> Vec<(WorkloadKey, String)> {
        let attested = lock(&self.attested);
        lock(&self.published)
            .iter()
            .filter(|(k, _)| attested.get(*k).is_none_or(|h| h != hint))
            .map(|(k, (_, uri))| (k.clone(), uri.clone()))
            .collect()
    }

    fn summary_namespace<'a>(&'a self, k: &'a WorkloadKey) -> &'a str {
        if k.kind == "Host" {
            &self.cfg.namespace
        } else {
            &k.namespace
        }
    }

    /// Writes summaries. All writes share the `summary_qps` limit, so the order matters: first the
    /// queue, which has the publications and what a crash must not lose, and then the list of
    /// `order`, which is new every `summary_interval / 6`.
    pub async fn run_writer(
        self: Arc<Self>,
        kube: kube::Client,
        mut shutdown: watch::Receiver<bool>,
    ) {
        let Some(mut rx) = lock(&self.writes_rx).take() else {
            return;
        };
        let mut w = Writer::new(kube, &self.cfg);
        let mut t =
            tokio::time::interval(Duration::from_secs((self.cfg.summary_interval / 6).max(1)));
        let mut gauges_at = 0;
        let mut pass = VecDeque::new();
        loop {
            let k = tokio::select! {
                biased;
                _ = shutdown.wait_for(|s| *s) => break,
                _ = t.tick() => {
                    let n = now();
                    lock(&self.model).expire(n);
                    if n >= gauges_at {
                        self.gauges(&mut w.totals, n);
                        gauges_at = n + self.cfg.summary_interval;
                    }
                    pass = self.order(&mut w.policy);
                    continue;
                }
                Some(k) = rx.recv() => k,
                () = tokio::task::yield_now(), if !pass.is_empty() => {
                    let Some(k) = pass.pop_front() else { continue };
                    k
                }
            };
            self.write(&mut w, &k).await;
        }
        // Shutdown publishes the pending documents first; their statuses follow.
        while let Ok(k) = rx.try_recv() {
            self.write(&mut w, &k).await;
        }
    }

    /// All workloads, the oldest summary first. The workloads of a policy take every second place,
    /// so a rollout has recent data and the other workloads still make progress.
    fn order(&self, policy: &mut WritePolicy) -> VecDeque<WorkloadKey> {
        let m = lock(&self.model);
        policy.forget(|k| m.workloads.contains_key(k));
        let (mut first, mut second): (Vec<_>, Vec<_>) = m
            .workloads
            .keys()
            .map(|k| (policy.written_at(k), k))
            .partition(|(_, k)| m.cluster.workload_policy(k).is_some());
        first.sort_unstable();
        second.sort_unstable();
        let places = |offset: usize| {
            move |(i, (_, k)): (usize, (Secs, &WorkloadKey))| (2 * i + offset, k.clone())
        };
        let first = first.into_iter().enumerate().map(places(0));
        let second = second.into_iter().enumerate().map(places(1));
        let mut all: Vec<_> = first.chain(second).collect();
        all.sort_unstable();
        all.into_iter().map(|(_, k)| k).collect()
    }

    async fn write(&self, w: &mut Writer, k: &WorkloadKey) {
        let n = now();
        let (st, owner) = {
            let m = lock(&self.model);
            if !m.workloads.contains_key(k) {
                return;
            }
            let s = Snapshot::of(&m, k);
            let e = m.evidence(k, n);
            let last = m.workloads.get(k).map_or(0, |w| w.last_handshake);
            let published = lock(&self.published).get(k).cloned();
            let owner = m
                .cluster
                .existing_pod(k)
                .map(|p| (p.uid.clone(), p.name.clone(), p.owner.clone()));
            (status::status(&m, &s, &e, published.as_ref(), last), owner)
        };
        if !w.policy.due(k, &st, n, self.cfg.summary_interval) {
            return;
        }
        w.pace().await;
        match w.apply(k, &st, owner).await {
            Ok(()) => {
                metrics::summary_write("ok");
                w.policy.written(k, &st, n);
            }
            Err(e) => {
                metrics::summary_write("error");
                w.policy.failed(k, n);
                tracing::warn!(workload = ?k, error = %e, "write WorkloadCryptoSummary status");
            }
        }
    }

    /// The gauges `epitaxy.cbom.quantum_vulnerable_assets` and `epitaxy.cbom.sunset_violations`.
    fn gauges(&self, totals: &mut (Totals, Totals), now: Secs) {
        let m = lock(&self.model);
        let mut vulnerable: BTreeMap<Vec<(&'static str, String)>, i64> = BTreeMap::new();
        let mut sunset: BTreeMap<Vec<(&'static str, String)>, i64> = BTreeMap::new();
        for k in m.workloads.keys() {
            let s = Snapshot::of(&m, k);
            let ns = k.namespace.clone();
            let mut add = |asset: &str, role: &str, n: usize| {
                if n > 0 {
                    *vulnerable
                        .entry(vec![
                            ("namespace", ns.clone()),
                            ("asset_type", asset.into()),
                            ("crypto_role", role.into()),
                        ])
                        .or_default() += n as i64;
                }
            };
            let kex: HashSet<_> = s
                .entries
                .iter()
                .filter(|e| e.1.kem_level() == 0)
                .map(|e| (e.1.named_group, e.1.ssh_kex.clone()))
                .collect();
            add("algorithm", "kex", kex.len());
            add(
                "certificate",
                "auth",
                s.certs
                    .iter()
                    .filter(|c| {
                        c.summary
                            .key_algorithm()
                            .is_none_or(|a| a.quantum_level == 0)
                    })
                    .count(),
            );
            add(
                "token",
                "auth",
                s.tokens
                    .iter()
                    .filter(|t| {
                        t.algorithm
                            .as_deref()
                            .and_then(registry::algorithm)
                            .is_none_or(|a| a.quantum_level == 0)
                    })
                    .count(),
            );
            let facts = s.sunset_facts();
            for r in &m.cluster.sunset {
                if sunset_matches(r, &m.cluster.namespace_labels(&k.namespace), &facts, now) {
                    *sunset
                        .entry(vec![
                            ("namespace", ns.clone()),
                            ("rule", r.name.clone()),
                            ("action", r.action.clone()),
                        ])
                        .or_default() += 1;
                }
            }
        }
        let issuers = m
            .cluster
            .issuer_tokens
            .iter()
            .filter(|t| {
                t.algorithm
                    .as_deref()
                    .and_then(registry::algorithm)
                    .is_none_or(|a| a.quantum_level == 0)
            })
            .count();
        if issuers > 0 {
            // External issuers belong to no namespace.
            vulnerable.insert(
                vec![
                    ("namespace", String::new()),
                    ("asset_type", "token".into()),
                    ("crypto_role", "auth".into()),
                ],
                issuers as i64,
            );
        }
        drop(m);
        totals.0.vulnerable(vulnerable);
        totals.1.sunset(sunset);
    }

    /// Restores the model from its two durable copies: the ratchet marks in the status of each
    /// summary, and the published document that the status names. Without the statuses the engine
    /// would overwrite the marks, so a failed list is an error. `run_restore` loads the documents
    /// that the registry did not give in `RESTORE_WAIT`.
    /// `previous` is the time at which the previous leader renewed the Lease the last time.
    pub async fn hydrate(&self, kube: &kube::Client, previous: Secs) -> Result<(), String> {
        let watched = now().saturating_sub(previous) <= MAX_GAP;
        if watched {
            lock(&self.model).cluster.watched = previous;
        }
        let api: Api<DynamicObject> = Api::all_with(kube.clone(), &summary_resource());
        let mut lp = ListParams::default().limit(500);
        loop {
            let list = api
                .list(&lp)
                .await
                .map_err(|e| format!("list WorkloadCryptoSummaries: {e}"))?;
            for o in &list.items {
                self.restore_status(o, watched);
            }
            match list.metadata.continue_.filter(|c| !c.is_empty()) {
                Some(c) => lp = lp.continue_token(&c),
                None => break,
            }
        }
        let documents = lock(&self.unrestored).len();
        match tokio::time::timeout(RESTORE_WAIT, self.restore_documents(kube)).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => tracing::warn!(error = %e, "restore the published CBOM documents"),
            Err(_) => tracing::warn!("the registry is slow; the restore continues later"),
        }
        let missing = lock(&self.unrestored).len();
        tracing::info!(documents, missing, "hydrated the posture model");
        Ok(())
    }

    fn restore_status(&self, o: &DynamicObject, watched: bool) {
        let r = &o.data["spec"]["workloadRef"];
        let (kind, name) = (r["kind"].as_str(), r["name"].as_str());
        let (Some(kind), Some(name)) = (kind, name) else {
            return;
        };
        let ns = o.metadata.namespace.as_deref().unwrap_or_default();
        let key = WorkloadKey::new(if kind == "Host" { "" } else { ns }, kind, name);
        if !crate::model::WORKLOAD_KINDS.contains(&kind)
            || ns != self.summary_namespace(&key)
            || o.metadata.name.as_deref() != Some(&key.summary_name())
        {
            tracing::warn!(namespace = %ns, name = ?o.metadata.name, workload = ?key, "ignore a summary that is not the one of its workload");
            return;
        }
        let st = &o.data["status"];
        let marks = status::pending_marks(st);
        if !marks.is_empty()
            && let Err(e) = lock(&self.model).restore_marks(&key, marks, now())
        {
            tracing::error!(workload = ?key, reason = e, "restore the ratchet marks of the status");
        }
        let destinations = status::peers(&st["topClassicalDestinations"]);
        if !destinations.is_empty()
            && let Err(e) = lock(&self.model).restore_destinations(&key, destinations)
        {
            tracing::error!(workload = ?key, reason = e, "restore the classical destinations of the status");
        }
        if let Some(evidence) = status::evidence(st, watched, now())
            && let Err(e) = lock(&self.model).restore_evidence(&key, evidence)
        {
            tracing::error!(workload = ?key, reason = e, "restore the caller evidence of the status");
        }
        if self.cfg.oci_repository.is_empty() {
            return; // Without a registry nobody can read a document of an earlier configuration.
        }
        let digest = st["latestCbomDigest"].as_str();
        if let (Some(d), Some(u)) = (digest, st["latestCbomOciUri"].as_str()) {
            if !self.owns(&key, u) {
                tracing::warn!(workload = ?key, uri = %u, "the status names a CBOM outside the repository of the workload; publish a new one");
                if let Some(w) = lock(&self.model).workloads.get_mut(&key) {
                    w.changed = true;
                }
                return;
            }
            let published = (d.to_owned(), u.to_owned());
            // The next status write must keep the reference, also when the registry is down now.
            lock(&self.published).insert(key.clone(), published.clone());
            lock(&self.debounce)
                .entry(key.clone())
                .or_default()
                .published = Some(published.0.clone());
            let (digest, uri) = published;
            let last_seen = st["postureLastSeen"].clone();
            lock(&self.unrestored).insert(key, (digest, uri, last_seen));
        }
    }

    /// Loads the documents of `unrestored`, eight at a time. The model decides what the engine
    /// signs next, so a document enters it only with an attestation of the engine.
    async fn restore_documents(&self, kube: &kube::Client) -> Result<(), String> {
        let mut iter = lock(&self.unrestored).clone().into_iter();
        if iter.len() == 0 {
            return Ok(());
        }
        let (signer, registry) = self.publisher(kube).await?;
        let keys: Arc<[PublicKey]> = self.trusted_keys(kube, &signer).await.into();
        let mut set = tokio::task::JoinSet::new();
        loop {
            while set.len() < 8 {
                let Some((key, (digest, uri, last_seen))) = iter.next() else {
                    break;
                };
                let (r, keys) = (registry.clone(), keys.clone());
                set.spawn(async move {
                    let doc = async {
                        let by = r.attested_by(&uri, &keys).await?;
                        let by = by.ok_or("no attestation of a CBOM signing key")?;
                        Ok((by, r.fetch_document(&uri).await?))
                    };
                    let doc: Result<_, String> = doc.await;
                    (key, digest, uri, last_seen, doc)
                });
            }
            let Some(res) = set.join_next().await else {
                return Ok(());
            };
            let (key, digest, uri, last_seen, doc) =
                res.map_err(|e| format!("fetch a CBOM: {e}"))?;
            let result = doc.and_then(|(by, d)| {
                let (w, d, e) = cbom::parse(&d)?;
                if (w.as_str(), &d) != (key.bom_ref().as_str(), &digest) {
                    return Err(format!("document describes {w} with posture {d}"));
                }
                let last_seen = status::last_seen(&last_seen, &e);
                lock(&self.model).restore(&key, e, &last_seen, now())?;
                Ok(by)
            });
            match result {
                Ok(by) => {
                    lock(&self.attested).insert(key.clone(), by);
                    lock(&self.unrestored).remove(&key);
                }
                Err(e) => tracing::warn!(%uri, error = %e, "restore the published CBOM"),
            }
        }
    }

    /// Retries the documents that `hydrate` could not load. After `RESTORE_ATTEMPTS` the engine
    /// publishes new ones: a document that the registry lost must not stop the inventory.
    pub async fn run_restore(
        self: Arc<Self>,
        kube: kube::Client,
        mut shutdown: watch::Receiver<bool>,
    ) {
        for _ in 0..RESTORE_ATTEMPTS {
            if lock(&self.unrestored).is_empty() {
                return;
            }
            tokio::select! {
                _ = tokio::time::sleep(RESTORE_RETRY) => {}
                _ = shutdown.wait_for(|s| *s) => return,
            }
            if let Err(e) = self.restore_documents(&kube).await {
                tracing::warn!(error = %e, "restore the published CBOM documents");
            }
        }
        self.replace_unrestored();
    }

    fn replace_unrestored(&self) {
        let lost = lock(&self.unrestored).clone();
        for (k, (_, uri, _)) in lost {
            tracing::error!(workload = ?k, %uri, "the published CBOM is lost; its ratchet marks start again");
            lock(&self.published).remove(&k);
            lock(&self.debounce).remove(&k);
            if let Some(w) = lock(&self.model).workloads.get_mut(&k) {
                w.changed = true;
            }
            lock(&self.unrestored).remove(&k);
        }
    }
}

const PUBLISH_INTERVAL: Duration = Duration::from_secs(5);
/// After a key rotation or a failover, 10,000 documents take 52 minutes.
const ATTEST_PER_ROUND: usize = 16;
const ATTEST_RETRY: Secs = 600;
const KEY_CHECK_INTERVAL: Secs = 60;

/// The state of the publisher between its rounds.
#[derive(Default)]
struct KeyRotation {
    /// The key hint of the signing key at the last check.
    hint: String,
    check_at: Secs,
    /// Documents that the registry did not let the engine attest.
    retry_at: HashMap<WorkloadKey, Secs>,
    totals: Totals,
}

/// How long a new leader waits for the documents before it serves.
const RESTORE_WAIT: Duration = Duration::from_secs(30);
const RESTORE_RETRY: Duration = Duration::from_secs(30);
const RESTORE_ATTEMPTS: usize = 20;

/// `workload/<namespace>/<kind>/<name>`; a host has an empty namespace.
pub fn parse_workload(r: &str) -> Option<WorkloadKey> {
    let rest = r.strip_prefix("workload/")?;
    let mut it = rest.splitn(3, '/');
    let (ns, kind, name) = (it.next()?, it.next()?, it.next()?);
    crate::model::WORKLOAD_KINDS
        .contains(&kind)
        .then(|| WorkloadKey::new(ns, kind, name))
}

/// A confirmed rule matches a workload after its `notAfter`, or at once without it, when its
/// `namespaceSelector` selects the labels of the workload namespace.
pub fn sunset_matches(
    r: &SunsetRule,
    namespace_labels: &BTreeMap<String, String>,
    facts: &(Vec<(String, Option<u32>)>, BTreeSet<u16>),
    now: Secs,
) -> bool {
    if r.not_after.is_some_and(|t| now < t) {
        return false;
    }
    if r.namespace_selector
        .as_ref()
        .is_some_and(|sel| !sel.matches(namespace_labels))
    {
        return false;
    }
    r.matches.iter().any(|(classes, max_bits, groups)| {
        let class = facts.0.iter().any(|(c, bits)| {
            classes.contains(c)
                && match (max_bits, bits) {
                    (None, _) => true,
                    (Some(max), Some(b)) => b <= max,
                    (Some(_), None) => false,
                }
        });
        class || groups.iter().any(|g| facts.1.contains(g))
    })
}

struct Writer {
    kube: kube::Client,
    namespace: String,
    policy: WritePolicy,
    created: HashSet<WorkloadKey>,
    every: Duration,
    next: Instant,
    totals: (Totals, Totals),
}

impl Writer {
    fn new(kube: kube::Client, cfg: &Config) -> Self {
        Self {
            kube,
            namespace: cfg.namespace.clone(),
            policy: WritePolicy::default(),
            created: HashSet::new(),
            every: Duration::from_secs(1) / cfg.summary_qps.max(1),
            next: Instant::now(),
            totals: Default::default(),
        }
    }

    async fn pace(&mut self) {
        tokio::time::sleep_until(self.next.into()).await;
        self.next = Instant::now() + self.every;
    }

    /// The owner reference of the summary: the workload of the pod (pod uid, pod name, owner), so
    /// garbage collection removes the summary with the workload.
    async fn owner(&self, k: &WorkloadKey, pod: Option<PodRef>) -> Result<Option<Owner>, String> {
        let Some((uid, name, owner)) = pod else {
            return Ok(None);
        };
        match (k.kind.as_str(), owner) {
            ("Pod", _) => Ok(Some(("v1".into(), "Pod".into(), name, uid))),
            ("Deployment", Some((.., name, _))) => self.owner_of::<ReplicaSet>(k, &name).await,
            ("CronJob", Some((.., name, _))) => self.owner_of::<Job>(k, &name).await,
            (_, Some(o)) if o.1 == k.kind => Ok(Some(o)),
            _ => Ok(None),
        }
    }

    /// The owner of the kind of `k` of the object `name`.
    async fn owner_of<K>(&self, k: &WorkloadKey, name: &str) -> Result<Option<Owner>, String>
    where
        K: kube::Resource<DynamicType = (), Scope = NamespaceResourceScope>,
        K: Clone + std::fmt::Debug + serde::de::DeserializeOwned,
    {
        let o = Api::<K>::namespaced(self.kube.clone(), &k.namespace)
            .get(name)
            .await
            .map_err(|e| format!("read the owner {name} of a pod: {e}"))?;
        let owners = o.meta().owner_references.clone().unwrap_or_default();
        Ok(owners
            .into_iter()
            .find(|o| o.kind == k.kind)
            .map(|o| (o.api_version, o.kind, o.name, o.uid)))
    }

    async fn apply(
        &mut self,
        k: &WorkloadKey,
        st: &Value,
        pod: Option<PodRef>,
    ) -> Result<(), String> {
        let ns = if k.kind == "Host" {
            self.namespace.clone()
        } else {
            k.namespace.clone()
        };
        let api: Api<DynamicObject> =
            Api::namespaced_with(self.kube.clone(), &ns, &summary_resource());
        let pp = PatchParams::apply(FIELD_MANAGER).force();
        let name = k.summary_name();
        let alive = pod.is_some() || k.kind == "Host";
        // Without a pod the owner is unknown, and an apply without it would remove the owner
        // reference of the existing object. Then only the status is written.
        if !self.created.contains(k) && alive {
            let owner = self.owner(k, pod).await?;
            api.patch(&name, &pp, &Patch::Apply(status::object(k, &ns, owner)))
                .await
                .map_err(|e| format!("apply {ns}/{name}: {e}"))?;
            self.created.insert(k.clone());
        }
        let body = json!({
            "apiVersion": "epitaxy.isochore.github.io/v1alpha1",
            "kind": "WorkloadCryptoSummary",
            "metadata": {"name": name, "namespace": ns},
            "status": st,
        });
        match api.patch_status(&name, &pp, &Patch::Apply(body)).await {
            Ok(_) => Ok(()),
            Err(e) => {
                let gone = matches!(&e, kube::Error::Api(s) if s.code == 404);
                if gone {
                    // Somebody deleted the summary. The next pass creates it again.
                    self.created.remove(k);
                }
                if gone && !alive {
                    return Ok(()); // The workload is gone, and its summary with it.
                }
                Err(format!("apply status {ns}/{name}: {e}"))
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn debounce_with_a_fake_clock() {
        let mut d = Debounce::default();
        d.observe("a", 0);
        assert!(!d.due(59, 60, 600));
        assert!(d.due(60, 60, 600), "stable for the debounce");
        // A change restarts the debounce but not the maximum delay.
        for t in (30..600).step_by(30) {
            d.observe(&format!("d{t}"), t);
            assert!(!d.due(t + 29, 60, 600), "t={t}");
        }
        assert!(
            d.due(600, 60, 600),
            "published at the latest after the maximum delay"
        );
        d.done("d570");
        assert!(!d.pending());
        d.observe("d570", 601);
        assert!(!d.pending(), "the published digest is not pending");
        d.observe("x", 602);
        d.observe("d570", 603);
        assert!(
            !d.pending(),
            "a return to the published digest needs no publication"
        );
    }

    fn config() -> Config {
        Config {
            namespace: "epitaxy-system".into(),
            probe_sa: Default::default(),
            operator_sa: Default::default(),
            cluster: "c".into(),
            oci_repository: "r.invalid/v".into(),
            registry_ca: None,
            signing_secret: "signing".into(),
            registry_secret: "registry".into(),
            debounce: 60,
            max_delay: 600,
            summary_interval: 60,
            summary_qps: 10,
        }
    }

    fn envoy() -> crate::model::PodInfo {
        crate::model::PodInfo {
            uid: "e1".into(),
            namespace: "edge".into(),
            name: "envoy-1".into(),
            node: "n1".into(),
            ips: vec![],
            labels: BTreeMap::from([("app".into(), "envoy".into())]),
            service_account: "envoy".into(),
            workload: WorkloadKey::new("edge", "Deployment", "envoy"),
            owner: None,
            secrets: vec![],
            sa_token: false,
            mirror: false,
            started: 0,
        }
    }

    pub fn engine() -> Arc<Engine> {
        engine_with(config())
    }

    fn engine_with(cfg: Config) -> Arc<Engine> {
        let mut m = Model::new(crate::model::Limits::default(), "cluster.local");
        m.cluster.upsert_pod(envoy());
        m.cluster.policies.insert(
            ("edge".into(), "p".into()),
            crate::model::Policy {
                namespace: "edge".into(),
                name: "p".into(),
                stage: "HybridEnforced".into(),
                selector: Some(crate::model::Selector {
                    labels: envoy().labels,
                    ..Default::default()
                }),
                ..Default::default()
            },
        );
        Engine::new(cfg, m)
    }

    /// Ingests one record and returns the number of downgrades.
    fn log(e: &Engine, peer: &str, group: &str) -> usize {
        let r = crate::model::AccessLog {
            connection_id: "1".into(),
            downstream_group: Some(group.into()),
            downstream_version: Some("TLSv1.3".into()),
            downstream_peer: Some(peer.into()),
            ..Default::default()
        };
        let mut m = lock(&e.model);
        let n = m.ingest_access_log(&envoy(), &r, None, 100);
        e.save(&mut m, &envoy().workload);
        n.unwrap().0.len()
    }

    /// A classical handshake that the workload of `envoy` accepted.
    fn flow(peer: &str) -> proto::agility::v1::FlowCryptoSummary {
        proto::agility::v1::FlowCryptoSummary {
            workload_namespace: "edge".into(),
            workload_name: "envoy".into(),
            workload_kind: "Deployment".into(),
            peer_identity: peer.into(),
            tls_version: 0x0304,
            cipher_suite: 0x1301,
            named_group: 0x001D,
            transport: proto::agility::v1::Transport::TcpTls as i32,
            role: proto::agility::v1::Role::Server as i32,
            handshake_success_count: 1,
            ..Default::default()
        }
    }

    fn summary(e: &Engine) -> DynamicObject {
        let k = envoy().workload;
        let m = lock(&e.model);
        let s = Snapshot::of(&m, &k);
        let published = lock(&e.published).get(&k).cloned();
        let mut o = status::object(&k, "edge", None);
        o["status"] = status::status(&m, &s, &m.evidence(&k, 100), published.as_ref(), 100);
        serde_json::from_value(o).unwrap()
    }

    #[test]
    fn a_raised_mark_is_durable_before_the_publication() {
        let e = engine();
        let peer = "spiffe://c/ns/a/sa/b";
        assert_eq!(log(&e, peer, "X25519MLKEM768"), 0);
        let mut rx = lock(&e.writes_rx).take().unwrap();
        assert_eq!(
            rx.try_recv().unwrap(),
            envoy().workload,
            "a write is queued at once"
        );
        assert!(
            e.due(100, false).is_empty(),
            "the publication still waits for the debounce"
        );
        log(&e, peer, "X25519MLKEM768");
        assert!(rx.try_recv().is_err(), "an unchanged mark queues no write");

        // The leader crashes here. No document exists; the status is all that is left.
        let next = engine();
        next.restore_status(&summary(&e), true);
        assert_eq!(
            log(&next, peer, "X25519"),
            1,
            "the new leader flags the downgrade"
        );
        assert_eq!(
            summary(&next).data["status"]["pendingRatchetMarks"][0]["kemQuantumLevel"],
            3,
            "the lower handshake does not lower the durable mark"
        );

        // A document that holds the mark takes it over.
        let k = envoy().workload;
        let mut m = lock(&next.model);
        let entries = Snapshot::of(&m, &k).entries;
        m.workloads.get_mut(&k).unwrap().marks_published(&entries);
        assert!(m.workloads[&k].pending_marks.is_empty());
    }

    /// A caller without a hybrid offer that connects once each night must still count after a
    /// change of the leader, and the evidence is complete only while a leader watched.
    #[test]
    fn caller_evidence_survives_a_change_of_the_leader() {
        const HOUR: Secs = 3600;
        let start = now() - 20 * HOUR;
        let k = envoy().workload;
        let ingest = |e: &Engine, peer: &str, offered: u32, at: Secs| {
            let mut f = flow(peer);
            f.offered_groups = vec![offered];
            let mut m = lock(&e.model);
            m.ingest_flow("n1", &f, at).unwrap();
            e.save(&mut m, &k);
        };
        let e = engine();
        ingest(&e, "198.51.100.0/24", 0x11EC, start);
        ingest(&e, "203.0.113.0/24", 0x001D, start + HOUR);
        let mut rx = lock(&e.writes_rx).take().unwrap();
        assert!(rx.try_recv().is_ok() && rx.try_recv().is_ok());
        ingest(&e, "203.0.113.0/24", 0x001D, start + 2 * HOUR);
        assert!(rx.try_recv().is_err(), "a known caller queues no write");

        for (watched, since) in [(true, start), (false, now())] {
            let next = engine();
            next.restore_status(&summary(&e), watched);
            let m = lock(&next.model);
            let evidence = &m.workloads[&k].evidence;
            assert!(evidence.since.abs_diff(since) < 5, "watched {watched}");
            let caller = ("203.0.113.0/24".to_owned(), 0x001D, 0x0304);
            assert_eq!(evidence.callers.top(), [(&caller, (2, start + 2 * HOUR))]);
        }
        lock(&e.model).expire(start + 26 * HOUR);
        assert_eq!(lock(&e.model).workloads[&k].evidence.callers.len(), 1);
        lock(&e.model).expire(start + 26 * HOUR + 1);
        assert!(lock(&e.model).workloads[&k].evidence.callers.is_empty());

        for i in 0..11 {
            ingest(
                &e,
                &format!("203.0.{i}.0/24"),
                0x001D,
                start + 27 * HOUR + i,
            );
        }
        let st = summary(&e).data["status"].take();
        let restored = status::evidence(&st, true, now()).unwrap();
        assert_eq!(
            (restored.callers.len(), restored.omitted),
            (10, start + 27 * HOUR)
        );
    }

    /// The evidence starts again when a node of the workload stops its reports or reports lost
    /// events. A short pause, such as a restart of the probe, does not count.
    #[test]
    fn a_gap_restarts_the_caller_evidence() {
        let k = envoy().workload;
        let start = now() - 7200;
        let e = engine();
        let mut rx = lock(&e.writes_rx).take().unwrap();
        let mut m = lock(&e.model);
        m.cluster.watched = start;
        m.expire(start);
        m.ingest_flow("n1", &flow("198.51.100.0/24"), start)
            .unwrap();
        e.save(&mut m, &k);
        assert!(rx.try_recv().is_ok());
        // Returns the start of the evidence, the silent nodes, and whether a write is due.
        let mut at = |m: &mut Model, t: Secs| {
            m.expire(t);
            e.save(m, &k);
            let v = &m.workloads[&k].evidence;
            (v.since, v.unobserved.clone(), rx.try_recv().is_ok())
        };
        let none = Vec::new;
        let n1 = || vec!["n1".to_owned()];

        let t = start + 60;
        m.covered("n1", start, t, false, t);
        assert_eq!(at(&mut m, t + 120), (start, none(), false), "a short pause");
        m.covered("n1", t + 119, t + 120, false, t + 120);
        assert_eq!(at(&mut m, t + 121), (start, none(), false), "it is over");

        let t = t + 121;
        m.covered("n9", t - 1, t, true, t);
        assert_eq!(at(&mut m, t), (start, none(), false), "another node");
        let restarted = m.covered("n1", t - 1, t, true, t);
        assert!(
            restarted.contains(&k),
            "the caller saves it before the next round"
        );
        assert_eq!(at(&mut m, t), (t, none(), true), "lost events");
        assert_eq!(at(&mut m, t + 10), (t, none(), false), "one time only");

        let silent = t + 121;
        assert_eq!(at(&mut m, silent), (silent, n1(), true), "a silent node");
        assert_eq!(at(&mut m, silent + 600), (silent, n1(), false));
        let st = status::status(&m, &Snapshot::of(&m, &k), &m.evidence(&k, 100), None, 100);
        let restored = status::evidence(&st, true, silent + 700).unwrap();
        assert_eq!(
            (restored.since, restored.gap),
            (silent + 700, silent + 700),
            "a new leader does not know how long the node was silent"
        );

        let back = silent + 900;
        m.covered("n1", back - 1, back, false, back);
        assert_eq!(at(&mut m, back), (back, none(), true), "it reports again");
        let st = status::status(&m, &Snapshot::of(&m, &k), &m.evidence(&k, 100), None, 100);
        let restored = status::evidence(&st, true, back + 5).unwrap();
        assert_eq!((restored.since, restored.gap), (back, back));

        // Batches from the buffer of the probe arrive after an outage of the engine. The missing
        // windows are a gap, also when `expire` never saw the node as silent.
        m.covered("n1", back + 130, back + 131, false, back + 131);
        assert_eq!(at(&mut m, back + 131).0, back + 131, "missing windows");

        let t = back + 131;
        m.covered("n1", t + 70, t + 71, false, t + 71);
        assert_eq!(at(&mut m, t + 71).0, t, "one short pause");
        m.covered("n1", t + 141, t + 142, false, t + 142);
        assert_eq!(at(&mut m, t + 142).0, t + 142, "short pauses add up");
    }

    /// A new leader counts the silence from the last sign of life of the previous one.
    #[test]
    fn a_new_leader_finds_a_silent_node() {
        let k = envoy().workload;
        let e = engine();
        let mut m = lock(&e.model);
        let start = now();
        m.cluster.watched = start - 100;
        m.ingest_flow("n1", &flow("198.51.100.0/24"), start)
            .unwrap();
        m.expire(start + 20);
        assert_eq!(m.workloads[&k].evidence.unobserved, [""; 0]);
        m.expire(start + 21);
        assert_eq!(m.workloads[&k].evidence.unobserved, ["n1"]);
    }

    /// Autoscaling adds a node, and its first pods start shortly before its probe.
    #[test]
    fn a_new_node_is_a_gap_only_when_its_probe_is_late() {
        let k = envoy().workload;
        let start = now();
        for (first, since) in [(120, start), (121, start + 600 + 121)] {
            let e = engine();
            let mut m = lock(&e.model);
            m.ingest_flow("n1", &flow("198.51.100.0/24"), start)
                .unwrap();
            let t = start + 600;
            m.cluster.upsert_pod(crate::model::PodInfo {
                uid: "e2".into(),
                name: "envoy-2".into(),
                node: "n2".into(),
                started: t,
                ..envoy()
            });
            m.covered("n1", start, t + first, false, t + first);
            m.covered("n2", t + first, t + first, false, t + first);
            m.expire(t + first);
            assert_eq!(m.workloads[&k].evidence.since, since, "after {first} s");
        }
    }

    /// The kernel can lose track of a connection. Its caller still counts, unless it is known to
    /// offer a hybrid group.
    #[test]
    fn a_caller_with_an_unknown_outcome_counts() {
        let e = engine();
        let k = envoy().workload;
        let mut m = lock(&e.model);
        for (peer, offered) in [("203.0.113.0/24", 0x001D), ("198.51.100.0/24", 0x11EC)] {
            let mut f = flow(peer);
            f.offered_groups = vec![offered];
            f.handshake_success_count = 0;
            f.outcome_unknown_count = 2;
            m.ingest_flow("n1", &f, 100).unwrap();
        }
        let caller = ("203.0.113.0/24".to_owned(), 0x001D, 0x0304);
        assert_eq!(
            m.workloads[&k].evidence.callers.top(),
            [(&caller, (2, 100))]
        );
    }

    /// A posture ends 24 hours after its last handshake, also when the leader changes often.
    #[test]
    fn a_change_of_the_leader_does_not_extend_a_posture() {
        const HOUR: Secs = 3600;
        let k = envoy().workload;
        let start = 1_797_757_200;
        let mut e = engine();
        {
            let mut f = flow("203.0.113.0/24");
            let mut m = lock(&e.model);
            m.ingest_flow("n1", &f, start).unwrap();
            f.named_group = 0x11EC;
            m.ingest_flow("n1", &f, start + 20 * HOUR).unwrap();
        }
        let first = summary(&e).data["status"]["postureLastSeen"].clone();
        assert_eq!(first["steps"].as_str().unwrap().len(), 2);
        for i in 1..=6 {
            let m = lock(&e.model);
            let doc = cbom::document(&Snapshot::of(&m, &k), start).unwrap();
            drop(m);
            let st = &summary(&e).data["status"]["postureLastSeen"];
            assert_eq!(*st, first, "an idle workload has the same status");
            let entries = cbom::parse(&doc.json).unwrap().2;
            let last_seen = status::last_seen(st, &entries);
            let next = engine();
            let at = start + (20 + i / 2) * HOUR;
            lock(&next.model)
                .restore(&k, entries, &last_seen, at)
                .unwrap();
            lock(&next.model).expire(at);
            e = next;
        }
        let level = |e: &Engine| Snapshot::of(&lock(&e.model), &k).min_kem_level();
        assert_eq!(level(&e), 0);
        lock(&e.model).expire(start + 24 * HOUR + 1);
        assert_eq!(level(&e), 3, "only the old posture ended");
        assert!(status::last_seen(&first, &[]).is_empty(), "other postures");
    }

    /// An API server that accepts each patch and sends the name of each status that it got.
    async fn api_server() -> (kube::Client, mpsc::UnboundedReceiver<String>) {
        use http_body_util::Full;
        use hyper::{Request, Response, body, service::service_fn};
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        let (tx, rx) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok((stream, _)) = l.accept().await {
                let tx = tx.clone();
                let service = service_fn(move |r: Request<body::Incoming>| {
                    if let Some(p) = r.uri().path().strip_suffix("/status") {
                        let _ = tx.send(p.rsplit('/').next().unwrap_or_default().to_owned());
                    }
                    let object = Full::new(body::Bytes::from(r#"{"metadata":{"name":"x"}}"#));
                    std::future::ready(Ok::<_, std::convert::Infallible>(Response::new(object)))
                });
                let stream = hyper_util::rt::TokioIo::new(stream);
                let server = hyper::server::conn::http1::Builder::new();
                tokio::spawn(server.serve_connection(stream, service));
            }
        });
        let config = kube::Config::new(url.parse().unwrap());
        (kube::Client::try_from(config).unwrap(), rx)
    }

    /// 500 statuses are due, which takes 50 seconds at 10 writes per second.
    #[tokio::test]
    async fn urgent_writes_and_policies_do_not_wait_for_a_full_pass() {
        let e = engine();
        for i in 0..500 {
            let mut p = envoy();
            let name = format!("w{i:03}");
            (p.uid, p.name) = (name.clone(), format!("{name}-0"));
            p.workload = WorkloadKey::new("edge", "StatefulSet", &name);
            if i % 200 != 100 {
                p.labels.clear();
            }
            let mut m = lock(&e.model);
            m.workloads.insert(p.workload.clone(), Default::default());
            m.cluster.upsert_pod(p);
        }
        let (kube, mut written) = api_server().await;
        let (stop, shutdown) = watch::channel(false);
        let writer = tokio::spawn(e.clone().run_writer(kube, shutdown));
        let mut first = Vec::new();
        for _ in 0..4 {
            first.push(written.recv().await.unwrap());
        }
        for name in ["statefulset-w100", "statefulset-w300"] {
            assert!(
                first.iter().any(|n| n == name),
                "{name} has a policy: {first:?}"
            );
        }
        let urgent = WorkloadKey::new("edge", "StatefulSet", "w499");
        e.writes.try_send(urgent.clone()).unwrap();
        let next = [written.recv().await.unwrap(), written.recv().await.unwrap()];
        assert!(next.contains(&urgent.summary_name()), "{next:?}");
        stop.send_replace(true);
        writer.await.unwrap();

        // A write that failed is due again, behind the workloads that did not have a turn.
        let mut policy = WritePolicy::default();
        let failed = WorkloadKey::new("edge", "StatefulSet", "w000");
        policy.failed(&failed, 1);
        assert_eq!(e.order(&mut policy).back(), Some(&failed));
        assert!(policy.due(&failed, &json!({}), 1, 60));
    }

    #[test]
    fn marks_that_do_not_fit_in_the_status_are_published_without_debounce() {
        let e = engine();
        for i in 0..16 {
            log(&e, &format!("spiffe://c/ns/a/sa/{i}"), "X25519MLKEM768");
        }
        assert!(e.due(100, false).is_empty());
        log(&e, "spiffe://c/ns/a/sa/16", "X25519MLKEM768");
        assert_eq!(e.due(101, false).len(), 1);
        let st = &summary(&e).data["status"];
        assert_eq!(st["pendingRatchetMarks"].as_array().unwrap().len(), 16);
        assert!(st.to_string().len() <= status::MAX_STATUS_BYTES);
    }

    #[tokio::test]
    async fn a_new_leader_does_not_serve_without_the_statuses() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", closed.local_addr().unwrap());
        drop(closed);
        let kube = kube::Client::try_from(kube::Config::new(url.parse().unwrap())).unwrap();
        assert!(engine().hydrate(&kube, 0).await.is_err());
    }

    /// Without a registry the status is all that a new leader has, and it reads no Secret.
    #[tokio::test(start_paused = true)]
    async fn an_engine_without_a_registry_publishes_nothing() {
        let new = || {
            engine_with(Config {
                oci_repository: String::new(),
                ..config()
            })
        };
        let e = new();
        log(&e, "spiffe://c/ns/a/sa/b", "X25519MLKEM768");
        let mut o = summary(&e);
        o.data["status"]["latestCbomDigest"] = "sha256:aa".into();
        o.data["status"]["latestCbomOciUri"] = "r.invalid/v@sha256:bb".into();
        let next = new();
        next.restore_status(&o, true);
        assert_eq!(log(&next, "spiffe://c/ns/a/sa/b", "X25519"), 1);
        assert!(lock(&next.unrestored).is_empty());
        assert!(summary(&next).data["status"]["latestCbomDigest"].is_null());

        let asked = Arc::new(AtomicBool::new(false));
        let a = asked.clone();
        let api = tower::service_fn(move |_: hyper::Request<kube::client::Body>| {
            a.store(true, Ordering::Relaxed);
            let refused = std::io::Error::other("no API server");
            std::future::ready(Err::<hyper::Response<kube::client::Body>, _>(refused))
        });
        let kube = kube::Client::new(api, "default");
        next.publish_due(&kube, true).await;
        assert!(!asked.load(Ordering::Relaxed));
        let (_stop, shutdown) = watch::channel(false);
        let publisher = next.run_publisher(kube, shutdown);
        let stopped = tokio::time::timeout(PUBLISH_INTERVAL, publisher).await;
        assert!(stopped.is_ok() && !asked.load(Ordering::Relaxed));
    }

    fn reference(repository: &str) -> Value {
        format!("{repository}@sha256:{}", "b".repeat(64)).into()
    }

    /// After a change of `--oci-repository`, the documents go to the new registry although their
    /// postures are the same. A status can also name a repository that the engine never used.
    #[test]
    fn a_reference_outside_the_repository_of_the_workload_gives_a_new_document() {
        let old = engine();
        log(&old, "spiffe://c/ns/a/sa/b", "X25519MLKEM768");
        let k = envoy().workload;
        let digest = cbom::document(&Snapshot::of(&lock(&old.model), &k), 100).unwrap();
        for uri in [
            reference("old.invalid/v/c/edge/deployment-envoy"),
            reference("r.invalid/v/c/edge/deployment-other"),
            reference("r.invalid/v/c/edge/deployment-envoy/x"),
            "r.invalid/v/c/edge/deployment-envoy@sha256:bb".into(),
            "r.invalid/v/c/edge/deployment-envoy:latest".into(),
        ] {
            let mut o = summary(&old);
            o.data["status"]["latestCbomDigest"] = digest.digest.clone().into();
            o.data["status"]["latestCbomOciUri"] = uri.clone();
            let e = engine();
            e.restore_status(&o, true);
            assert!(lock(&e.unrestored).is_empty(), "no request for {uri}");
            assert!(summary(&e).data["status"]["latestCbomOciUri"].is_null());
            assert!(e.due(100, false).is_empty(), "the debounce starts");
            log(&e, "spiffe://c/ns/a/sa/b", "X25519MLKEM768");
            assert!(e.due(101, false).is_empty());
            assert_eq!(e.due(200, false), std::slice::from_ref(&k), "{uri}");
        }
    }

    /// A person who can write summaries in one namespace has no authority over a node.
    #[test]
    fn a_summary_restores_only_its_own_workload() {
        let e = engine();
        log(&e, "spiffe://c/ns/a/sa/b", "X25519MLKEM768");
        let status = summary(&e).data["status"].take();
        let restored = |namespace: &str, name: &str, kind: &str, workload: &str| {
            let k = WorkloadKey::new(namespace, kind, workload);
            let mut o = status::object(&k, namespace, None);
            o["metadata"]["name"] = name.into();
            o["status"] = status.clone();
            let e = engine();
            e.restore_status(&serde_json::from_value(o).unwrap(), true);
            let m = lock(&e.model);
            m.workloads.keys().cloned().collect::<Vec<_>>()
        };
        let host = WorkloadKey::new("", "Host", "n1");
        assert_eq!(restored("epitaxy-system", "host-n1", "Host", "n1"), [host]);
        let api = WorkloadKey::new("shop", "Deployment", "api");
        assert_eq!(
            restored("shop", "deployment-api", "Deployment", "api"),
            [api]
        );
        for (namespace, name, kind, workload) in [
            ("shop", "host-n1", "Host", "n1"),
            ("epitaxy-system", "host-n2", "Host", "n1"),
            ("shop", "deployment-other", "Deployment", "api"),
            ("shop", "secret-api", "Secret", "api"),
        ] {
            let restored = restored(namespace, name, kind, workload);
            assert_eq!(restored, [], "{namespace}/{name} for {kind} {workload}");
        }
    }

    #[test]
    fn a_registry_outage_at_failover_keeps_the_reference_and_holds_the_publication() {
        let e = engine();
        let k = envoy().workload;
        let mut o = summary(&e);
        o.data["status"]["latestCbomDigest"] = "sha256:aa".into();
        o.data["status"]["latestCbomOciUri"] = reference("r.invalid/v/c/edge/deployment-envoy");
        e.restore_status(&o, true);
        // The registry does not answer, so the marks of the document are not in the model.
        assert_eq!(summary(&e).data["status"]["latestCbomDigest"], "sha256:aa");
        log(&e, "spiffe://c/ns/a/sa/b", "X25519");
        assert!(e.due(100, false).is_empty() && e.due(5000, true).is_empty());
        // The document arrives late: it raises the mark and keeps the newer posture.
        let mut p = lock(&e.model).workloads[&k]
            .edges
            .values()
            .next()
            .unwrap()
            .posture
            .clone();
        p.named_group = 0x11EC;
        let mark = crate::model::Mark {
            kem: 3,
            sig: None,
            tls: 0x0304,
        };
        let entry = (Some("spiffe://c/ns/a/sa/b".to_owned()), p, Some(mark));
        lock(&e.model).restore(&k, vec![entry], &[], 200).unwrap();
        lock(&e.unrestored).clear();
        assert_eq!(log(&e, "spiffe://c/ns/a/sa/b", "X25519"), 1);
        assert_eq!(
            lock(&e.model).workloads[&k]
                .edges
                .values()
                .next()
                .unwrap()
                .posture
                .named_group,
            0x001D
        );
        assert_eq!(e.due(5000, false).len(), 1);
    }

    type Objects = Arc<Mutex<BTreeMap<String, Value>>>;

    /// An API server that serves the objects by path.
    fn kube_with(objects: &Objects) -> kube::Client {
        let objects = objects.clone();
        let api = tower::service_fn(move |r: hyper::Request<kube::client::Body>| {
            let found = lock(&objects).get(r.uri().path()).cloned();
            let code = if found.is_some() { 200 } else { 404 };
            let body = found.unwrap_or_else(
                || json!({"kind": "Status", "status": "Failure", "reason": "NotFound", "code": 404}),
            );
            let body = kube::client::Body::from(body.to_string().into_bytes());
            let answer = hyper::Response::builder().status(code).body(body).unwrap();
            std::future::ready(Ok::<_, std::convert::Infallible>(answer))
        });
        kube::Client::new(api, "default")
    }

    /// The signing key and the public keys of the cluster.
    fn set_keys(objects: &Objects, private: &str, public: &[&Signer]) {
        use base64::Engine as _;
        let key = base64::engine::general_purpose::STANDARD.encode(private);
        let core = "/api/v1/namespaces/epitaxy-system";
        let mut objects = lock(objects);
        let secret = json!({"metadata": {"name": "signing"}, "data": {"key.pem": key}});
        objects.insert(format!("{core}/secrets/signing"), secret);
        let pem: String = public.iter().map(|s| s.public_pem()).collect();
        let map = json!({"metadata": {"name": PUBLIC_KEYS}, "data": {"cosign.pub": pem}});
        objects.insert(format!("{core}/configmaps/{PUBLIC_KEYS}"), map);
    }

    /// A status can name a document that somebody else made, with the correct workload and posture
    /// digest. The engine neither signs it nor lets it into the model.
    #[tokio::test]
    async fn only_documents_of_the_engine_are_restored_and_signed_again() {
        let store = crate::oci::tests::FakeRegistry::start().await;
        let new = || {
            engine_with(Config {
                oci_repository: store.host.clone(),
                registry_ca: Some(store.ca.clone().into()),
                ..config()
            })
        };
        let pems = [(); 3].map(|()| crate::oci::tests::signing_key());
        let [first, second, stranger] = pems.each_ref().map(|p| Signer::from_pem(p.as_bytes()));
        let (first, second, stranger) = (first.unwrap(), second.unwrap(), stranger.unwrap());
        let objects = Objects::default();
        let kube = kube_with(&objects);
        set_keys(&objects, &pems[0], &[&first]);
        let k = envoy().workload;
        let peer = "spiffe://c/ns/a/sa/b";
        let path = "/apis/epitaxy.isochore.github.io/v1alpha1/namespaces/edge/workloadcryptosummaries/deployment-envoy";

        let registry = store.client(&store.ca);
        let signed_by = async |uri: &str, s: &Signer| {
            let keys = std::slice::from_ref(s.public());
            registry.attested_by(uri, keys).await.unwrap().is_some()
        };
        let uri = |e: &Engine| lock(&e.published)[&k].1.clone();
        let known = |e: &Engine| lock(&e.attested).get(&k).cloned();
        let e = new();
        log(&e, peer, "X25519MLKEM768");
        e.publish_due(&kube, true).await;
        let own = summary(&e);
        lock(&objects).insert(path.into(), serde_json::to_value(&own).unwrap());

        // The leader changes in the middle of a rotation.
        set_keys(&objects, &pems[1], &[&second, &first]);
        let next = new();
        next.restore_status(&own, true);
        next.restore_documents(&kube).await.unwrap();
        assert_eq!(known(&next).as_deref(), Some(first.hint()));
        assert_eq!(log(&next, peer, "X25519"), 1, "the mark is there");
        let mut keys = KeyRotation::default();
        next.attest_stale(&kube, &mut keys).await;
        assert_eq!(known(&next).as_deref(), Some(second.hint()));
        assert_eq!(uri(&next), uri(&e), "the reference stays");
        assert!(signed_by(&uri(&e), &second).await);

        let mut doc = cbom::document(&Snapshot::of(&lock(&e.model), &k), now()).unwrap();
        let mut json: Value = serde_json::from_slice(&doc.json).unwrap();
        let forged = json!({"type": "library", "name": "forged"});
        json["components"].as_array_mut().unwrap().push(forged);
        doc.json = json.to_string().into();
        let repo = next.repository(&k).unwrap();
        let (forged, _) = registry.publish(&repo, &stranger, &doc).await.unwrap();
        let mut o = own.clone();
        o.data["status"]["latestCbomOciUri"] = forged.clone().into();
        let victim = new();
        victim.restore_status(&o, true);
        victim.restore_documents(&kube).await.unwrap();
        assert!(
            lock(&victim.model)
                .workloads
                .get(&k)
                .is_none_or(|w| w.edges.is_empty())
        );
        // The model has the posture digest of the forged document.
        log(&victim, peer, "X25519MLKEM768");
        for _ in 0..2 {
            let mut keys = KeyRotation::default();
            victim.attest_stale(&kube, &mut keys).await;
            assert!(!signed_by(&forged, &second).await);
            victim.replace_unrestored();
        }
        victim.publish_due(&kube, true).await;
        assert_ne!(uri(&victim), forged);
        assert!(signed_by(&uri(&victim), &second).await);
        assert!(!signed_by(&forged, &second).await);
    }

    #[test]
    fn sunset_rules() {
        let ns = |name: &str, team: &str| {
            BTreeMap::from([
                ("kubernetes.io/metadata.name".to_owned(), name.to_owned()),
                ("team".to_owned(), team.to_owned()),
            ])
        };
        let facts = (
            vec![("ECDSA".to_owned(), None), ("RSA".to_owned(), Some(2048))],
            BTreeSet::from([0x6399u16]),
        );
        let rule = |classes: &[&str], bits, groups: Vec<u16>, not_after| SunsetRule {
            name: "r".into(),
            action: "Warn".into(),
            not_after,
            namespace_selector: None,
            matches: vec![(
                classes.iter().map(|s| s.to_string()).collect(),
                bits,
                groups,
            )],
        };
        assert!(sunset_matches(
            &rule(&["ECDSA"], None, vec![], None),
            &ns("shop", "payments"),
            &facts,
            100
        ));
        assert!(
            !sunset_matches(
                &rule(&["ECDSA"], None, vec![], Some(101)),
                &ns("shop", "payments"),
                &facts,
                100
            ),
            "before notAfter"
        );
        assert!(sunset_matches(
            &rule(&["RSA"], Some(2048), vec![], Some(100)),
            &ns("shop", "payments"),
            &facts,
            100
        ));
        assert!(
            !sunset_matches(
                &rule(&["RSA"], Some(1024), vec![], None),
                &ns("shop", "payments"),
                &facts,
                100
            ),
            "the key is larger"
        );
        assert!(sunset_matches(
            &rule(&[], None, vec![0x6399], None),
            &ns("shop", "payments"),
            &facts,
            100
        ));
        assert!(!sunset_matches(
            &rule(&["MLDSA"], None, vec![0x639A], None),
            &ns("shop", "payments"),
            &facts,
            100
        ));
        let mut r = rule(&["ECDSA"], None, vec![], None);
        r.namespace_selector = Some(crate::model::Selector {
            expressions: vec![(
                "kubernetes.io/metadata.name".into(),
                "NotIn".into(),
                vec!["kube-system".into()],
            )],
            ..Default::default()
        });
        assert!(sunset_matches(&r, &ns("shop", "payments"), &facts, 100));
        assert!(!sunset_matches(
            &r,
            &ns("kube-system", "platform"),
            &facts,
            100
        ));
        // A rule scoped by a team label counts only the namespaces of that team.
        r.namespace_selector = Some(crate::model::Selector {
            labels: BTreeMap::from([("team".into(), "payments".into())]),
            ..Default::default()
        });
        assert!(sunset_matches(&r, &ns("shop", "payments"), &facts, 100));
        assert!(!sunset_matches(&r, &ns("ledger", "finance"), &facts, 100));
    }

    #[test]
    fn workload_refs() {
        assert_eq!(
            parse_workload("workload/shop/Deployment/api"),
            Some(WorkloadKey::new("shop", "Deployment", "api"))
        );
        assert_eq!(
            parse_workload("workload//Host/node-1"),
            Some(WorkloadKey::new("", "Host", "node-1"))
        );
        assert_eq!(parse_workload("workload/shop/Secret/x"), None);
    }
}
