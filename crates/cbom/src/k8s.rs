// SPDX-License-Identifier: Apache-2.0

//! The Kubernetes inputs of the engine, with read-only RBAC: pods,
//! policies, cert-manager and `PodCertificateRequest` certificates (the control-plane discovery tier),
//! `CiliumNode` WireGuard keys, webhook and APIService `caBundle` values and OIDC
//! token discovery, and confirmed `CryptoSunsetRule` objects. Secrets are not
//! read here: a cert-manager request maps to pods through `Certificate.spec.secretName`.

use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use k8s_openapi::api::admissionregistration::v1::{
    MutatingWebhookConfiguration, ValidatingWebhookConfiguration,
};
use k8s_openapi::api::certificates::v1::PodCertificateRequest;
use k8s_openapi::api::core::v1::{Namespace, Pod, Service};
use k8s_openapi::api::networking::v1::ServiceCIDR;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{LabelSelector, ObjectMeta};
use k8s_openapi::kube_aggregator::pkg::apis::apiregistration::v1::APIService;
use kube::api::{Api, ApiResource, DynamicObject};
use kube::runtime::WatchStreamExt;
use kube::runtime::watcher::{self, Event};
use proto::discovery::serves;
use serde::de::DeserializeOwned;
use serde_json::Value;
use tokio::sync::watch;
use tokio_stream::StreamExt;

use crate::engine::{Engine, lock};
use crate::model::{
    CaBundle, IssuedCert, Model, PodInfo, Policy, Secs, Selector, SunsetRule, TokenAlg, WorkloadKey,
};

const MAX_CHAIN_BYTES: usize = 64 << 10;
const MAX_CHAIN_CERTS: usize = 8;

pub enum Change<K> {
    /// A relist begins: the handler forgets the objects of this kind.
    Restart,
    Upsert(K),
    Delete(K),
}

/// Runs a watch until `shutdown` and hands each change to `f`. The watcher relists after
/// errors with backoff, and the relist replaces the earlier state.
pub async fn watch<K>(
    api: Api<K>,
    what: &'static str,
    shutdown: watch::Receiver<bool>,
    mut f: impl FnMut(Change<K>) + Send,
) where
    K: kube::Resource + Clone + DeserializeOwned + std::fmt::Debug + Send + 'static,
{
    events(api, what, shutdown, |ev| match ev {
        Event::Init => f(Change::Restart),
        Event::InitApply(o) | Event::Apply(o) => f(Change::Upsert(o)),
        Event::Delete(o) => f(Change::Delete(o)),
        Event::InitDone => {}
    })
    .await
}

async fn events<K>(
    api: Api<K>,
    what: &'static str,
    mut shutdown: watch::Receiver<bool>,
    mut f: impl FnMut(Event<K>) + Send,
) where
    K: kube::Resource + Clone + DeserializeOwned + std::fmt::Debug + Send + 'static,
{
    let mut s = std::pin::pin!(watcher::watcher(api, watcher::Config::default()).default_backoff());
    loop {
        let ev = tokio::select! {
            ev = s.next() => ev,
            _ = shutdown.wait_for(|s| *s) => return,
        };
        match ev {
            None => return,
            Some(Err(e)) => {
                tracing::warn!(resource = what, error = %e, "watch failed; retry with backoff")
            }
            Some(Ok(ev)) => {
                if matches!(ev, Event::InitDone) {
                    tracing::info!(resource = what, "watch synced");
                }
                f(ev);
            }
        }
    }
}

fn seconds(m: &ObjectMeta) -> u64 {
    m.creation_timestamp
        .as_ref()
        .map_or(0, |t| t.0.as_second().max(0) as u64)
}

pub fn selector(s: &LabelSelector) -> Selector {
    Selector {
        labels: s.match_labels.clone().unwrap_or_default(),
        expressions: s
            .match_expressions
            .iter()
            .flatten()
            .map(|e| {
                (
                    e.key.clone(),
                    e.operator.clone(),
                    e.values.clone().unwrap_or_default(),
                )
            })
            .collect(),
    }
}

fn selector_json(v: &Value) -> Option<Selector> {
    serde_json::from_value::<LabelSelector>(v.clone())
        .ok()
        .filter(|_| v.is_object())
        .map(|s| selector(&s))
}

fn finished(p: &Pod) -> bool {
    matches!(
        p.status.as_ref().and_then(|s| s.phase.as_deref()),
        Some("Succeeded" | "Failed")
    )
}

/// The engine view of a pod.
pub fn pod_info(p: &Pod) -> Option<PodInfo> {
    let m = &p.metadata;
    let spec = p.spec.as_ref()?;
    let (ns, name, uid) = (m.namespace.clone()?, m.name.clone()?, m.uid.clone()?);
    let labels = m.labels.clone().unwrap_or_default();
    let owner = m
        .owner_references
        .iter()
        .flatten()
        .find(|o| o.controller == Some(true))
        .map(|o| {
            (
                o.api_version.clone(),
                o.kind.clone(),
                o.name.clone(),
                o.uid.clone(),
            )
        });
    let (kind, workload) = proto::workload::of_pod(p);
    let workload = WorkloadKey::new(&ns, kind, &workload);
    let mut secrets = Vec::new();
    let mut projected_token = false;
    for v in spec.volumes.iter().flatten() {
        if let Some(s) = v.secret.as_ref().and_then(|s| s.secret_name.clone()) {
            secrets.push(s);
        }
        for src in v.projected.iter().flat_map(|p| p.sources.iter().flatten()) {
            if let Some(s) = &src.secret {
                secrets.push(s.name.clone());
            }
            projected_token |= src.service_account_token.is_some();
        }
    }
    let host_network = spec.host_network == Some(true);
    let ips = p
        .status
        .iter()
        .flat_map(|s| s.pod_ips.iter().flatten())
        .filter(|_| !host_network)
        .filter_map(|i| i.ip.parse().ok())
        .collect();
    Some(PodInfo {
        uid,
        namespace: ns,
        name,
        node: spec.node_name.clone().unwrap_or_default(),
        ips,
        labels,
        service_account: spec
            .service_account_name
            .clone()
            .unwrap_or_else(|| "default".into()),
        workload,
        owner,
        secrets,
        sa_token: projected_token || spec.automount_service_account_token != Some(false),
        mirror: m
            .annotations
            .as_ref()
            .is_some_and(|a| a.contains_key("kubernetes.io/config.mirror")),
        started: p
            .status
            .as_ref()
            .and_then(|s| s.start_time.as_ref())
            .map_or(Secs::MAX, |t| t.0.as_second().max(0) as Secs),
    })
}

fn mark_workload(m: &mut Model, w: &WorkloadKey) {
    if let Some(x) = m.workloads.get_mut(w) {
        x.changed = true;
    }
}

/// A relist keeps the pods until it is complete. Without them, the flows of its time would be lost.
pub async fn pods(e: Arc<Engine>, client: kube::Client, shutdown: watch::Receiver<bool>) {
    let mut listed = HashSet::new();
    let mut node_ips = HashSet::new();
    events(Api::<Pod>::all(client), "pods", shutdown, |ev| {
        let mut m = lock(&e.model);
        match ev {
            Event::Init => {
                listed.clear();
                node_ips.clear();
            }
            Event::InitDone => {
                m.cluster.end_other_pods(&listed, crate::engine::now());
                m.cluster.node_ips = std::mem::take(&mut node_ips);
                listed = HashSet::new();
                m.cluster.synced = true;
            }
            Event::InitApply(p) | Event::Apply(p) => {
                if let Some(info) = pod_info(&p) {
                    let ips = p.status.iter().flat_map(|s| s.host_ips.iter().flatten());
                    let ips = ips.filter_map(|i| i.ip.parse::<IpAddr>().ok());
                    for ip in ips {
                        node_ips.insert(ip);
                        m.cluster.node_ips.insert(ip);
                    }
                    listed.insert(info.uid.clone());
                    let w = info.workload.clone();
                    if finished(&p) {
                        m.cluster.finish_pod(info, crate::engine::now());
                    } else {
                        m.cluster.upsert_pod(info);
                    }
                    mark_workload(&mut m, &w);
                }
            }
            Event::Delete(p) => {
                let uid = p.metadata.uid.unwrap_or_default();
                m.cluster.end_pod(&uid, true, crate::engine::now());
            }
        }
    })
    .await
}

fn dynamic(
    client: &kube::Client,
    group: &str,
    version: &str,
    kind: &str,
    plural: &str,
) -> Api<DynamicObject> {
    let ar = ApiResource {
        group: group.into(),
        version: version.into(),
        api_version: if group.is_empty() {
            version.into()
        } else {
            format!("{group}/{version}")
        },
        kind: kind.into(),
        plural: plural.into(),
    };
    Api::all_with(client.clone(), &ar)
}

fn key(m: &ObjectMeta) -> (String, String) {
    (
        m.namespace.clone().unwrap_or_default(),
        m.name.clone().unwrap_or_default(),
    )
}

pub fn policy(o: &DynamicObject) -> Policy {
    let (ns, name) = key(&o.metadata);
    let spec = &o.data["spec"];
    let st = &o.data["status"];
    let s = |v: &Value| v.as_str().unwrap_or_default().to_owned();
    Policy {
        namespace: ns,
        name,
        created: o
            .metadata
            .creation_timestamp
            .as_ref()
            .map(|t| t.0.to_string())
            .unwrap_or_default(),
        stage: s(&st["currentStage"]),
        generation: st["rolloutGeneration"].as_u64().unwrap_or(0),
        execution_mode: spec["rolloutStrategy"]["executionMode"]
            .as_str()
            .unwrap_or("DownstreamListenerWeighted")
            .to_owned(),
        downgrade_mode: spec["downgradeProtection"]["mode"]
            .as_str()
            .unwrap_or("AuditAndAlert")
            .to_owned(),
        fips_mode: s(&spec["targetProfile"]["fips140ComplianceMode"]),
        selector: selector_json(&st["targetPodSelector"]),
    }
}

pub async fn policies(e: Arc<Engine>, client: kube::Client, shutdown: watch::Receiver<bool>) {
    let api = dynamic(
        &client,
        "epitaxy.isochore.github.io",
        "v1alpha1",
        "CryptoMigrationPolicy",
        "cryptomigrationpolicies",
    );
    watch(api, "cryptomigrationpolicies", shutdown, |c| {
        let mut m = lock(&e.model);
        let p = &mut m.cluster.policies;
        // The operator writes the status often; a CBOM depends only on these fields.
        let facts = |p: &Policy| (p.fips_mode.clone(), p.selector.clone());
        let changed = match c {
            Change::Restart => {
                p.clear();
                true
            }
            Change::Upsert(o) => {
                let new = policy(&o);
                let f = facts(&new);
                p.insert(key(&o.metadata), new)
                    .is_none_or(|old| facts(&old) != f)
            }
            Change::Delete(o) => p.remove(&key(&o.metadata)).is_some(),
        };
        m.cluster.changed |= changed;
    })
    .await
}

/// A PEM chain from the API, bounded.
fn chain(pem: &[u8]) -> Option<crate::model::Chain> {
    if pem.len() > MAX_CHAIN_BYTES {
        return None;
    }
    let certs: Vec<_> = wire::x509::from_pem(pem)
        .into_iter()
        .filter_map(Result::ok)
        .take(MAX_CHAIN_CERTS)
        .collect();
    (!certs.is_empty()).then(|| Arc::new(certs))
}

/// A cert-manager `CertificateRequest` with `status.certificate`.
pub fn certificate_request(o: &DynamicObject) -> Option<IssuedCert> {
    let (ns, _) = key(&o.metadata);
    let mut pem = STANDARD
        .decode(o.data["status"]["certificate"].as_str()?)
        .ok()?;
    // The CA decides the signature algorithm of the leaf, so it joins the chain.
    if let Some(ca) = o.data["status"]["ca"]
        .as_str()
        .and_then(|c| STANDARD.decode(c).ok())
    {
        pem.push(b'\n');
        pem.extend(ca);
    }
    let ann = o.metadata.annotations.clone().unwrap_or_default();
    let pod_uid = ann.get("epitaxy.isochore.github.io/pod-uid").cloned();
    let certificate = o
        .metadata
        .owner_references
        .iter()
        .flatten()
        .find(|r| r.kind == "Certificate")
        .map(|r| r.name.clone())
        .or_else(|| ann.get("cert-manager.io/certificate-name").cloned());
    let group = match (&pod_uid, &certificate) {
        (Some(uid), _) => format!(
            "pod/{uid}/{}",
            ann.get("epitaxy.isochore.github.io/slot")
                .cloned()
                .unwrap_or_default()
        ),
        (None, Some(c)) => format!("certificate/{ns}/{c}"),
        (None, None) => return None,
    };
    let revision = ann
        .get("cert-manager.io/certificate-revision")
        .and_then(|r| r.parse().ok())
        .unwrap_or(0);
    Some(IssuedCert {
        namespace: ns,
        pod_uid,
        certificate,
        group,
        order: (revision, seconds(&o.metadata)),
        chain: chain(&pem)?,
    })
}

fn issued_key(kind: &str, m: &ObjectMeta) -> (String, String, String) {
    let (ns, name) = key(m);
    (ns, name, kind.into())
}

/// Stores or removes the certificate of a request and marks the workloads that can hold it.
fn set_issued(m: &mut Model, k: (String, String, String), new: Option<IssuedCert>) {
    let mut uid = new.as_ref().and_then(|c| c.pod_uid.clone());
    let had = new.is_some();
    let ns = k.0.clone();
    let old = match new {
        Some(c) => m.cluster.issued.insert(k, c),
        None => m.cluster.issued.remove(&k),
    };
    if !had && old.is_none() {
        return;
    }
    uid = uid.or_else(|| old.and_then(|c| c.pod_uid));
    if let Some(w) = uid
        .and_then(|u| m.cluster.pods.get(&u))
        .map(|p| p.workload.clone())
    {
        mark_workload(m, &w);
    }
    m.cluster.changed_namespaces.insert(ns);
}

fn forget_issued(m: &mut Model, kind: &str) {
    m.cluster.issued.retain(|k, _| k.2 != kind);
    m.cluster.changed = true;
}

pub async fn certificate_requests(
    e: Arc<Engine>,
    client: kube::Client,
    shutdown: watch::Receiver<bool>,
) {
    let api = dynamic(
        &client,
        "cert-manager.io",
        "v1",
        "CertificateRequest",
        "certificaterequests",
    );
    watch(api, "certificaterequests", shutdown, |c| {
        let mut m = lock(&e.model);
        match c {
            Change::Restart => forget_issued(&mut m, "cr"),
            Change::Upsert(o) => {
                set_issued(
                    &mut m,
                    issued_key("cr", &o.metadata),
                    certificate_request(&o),
                );
            }
            Change::Delete(o) => set_issued(&mut m, issued_key("cr", &o.metadata), None),
        }
    })
    .await
}

pub async fn certificates(e: Arc<Engine>, client: kube::Client, shutdown: watch::Receiver<bool>) {
    let api = dynamic(
        &client,
        "cert-manager.io",
        "v1",
        "Certificate",
        "certificates",
    );
    watch(api, "certificates", shutdown, |c| {
        let mut m = lock(&e.model);
        let certs = &mut m.cluster.certificates;
        match c {
            Change::Restart => {
                certs.clear();
                m.cluster.changed = true;
            }
            Change::Upsert(o) => {
                if let Some(s) = o.data["spec"]["secretName"].as_str() {
                    let k = key(&o.metadata);
                    if certs.insert(k.clone(), s.to_owned()).as_deref() != Some(s) {
                        m.cluster.changed_namespaces.insert(k.0);
                    }
                }
            }
            Change::Delete(o) => {
                let k = key(&o.metadata);
                certs.remove(&k);
                m.cluster.changed_namespaces.insert(k.0);
            }
        }
    })
    .await
}

pub async fn pod_certificate_requests(
    e: Arc<Engine>,
    client: kube::Client,
    shutdown: watch::Receiver<bool>,
) {
    watch(
        Api::<PodCertificateRequest>::all(client),
        "podcertificaterequests",
        shutdown,
        |c| {
            let mut m = lock(&e.model);
            match c {
                Change::Restart => forget_issued(&mut m, "pcr"),
                Change::Upsert(o) => {
                    let k = issued_key("pcr", &o.metadata);
                    let spec = &o.spec;
                    let issued = o
                        .status
                        .as_ref()
                        .and_then(|s| s.certificate_chain.as_deref())
                        .and_then(|pem| chain(pem.as_bytes()))
                        .map(|chain| IssuedCert {
                            namespace: k.0.clone(),
                            pod_uid: Some(spec.pod_uid.clone()),
                            certificate: None,
                            group: format!("pcr/{}/{}", spec.pod_uid, spec.signer_name),
                            order: (0, seconds(&o.metadata)),
                            chain,
                        });
                    set_issued(&mut m, k, issued);
                }
                Change::Delete(o) => set_issued(&mut m, issued_key("pcr", &o.metadata), None),
            }
        },
    )
    .await
}

pub async fn cilium_nodes(e: Arc<Engine>, client: kube::Client, shutdown: watch::Receiver<bool>) {
    let api = dynamic(&client, "cilium.io", "v2", "CiliumNode", "ciliumnodes");
    watch(api, "ciliumnodes", shutdown, |c| {
        let mut m = lock(&e.model);
        let wg = &mut m.cluster.wireguard_nodes;
        match c {
            Change::Restart => wg.clear(),
            Change::Upsert(o) => {
                let name = o.metadata.name.clone().unwrap_or_default();
                if o.metadata.annotations.as_ref().is_some_and(|a| {
                    a.get("network.cilium.io/wg-pub-key")
                        .is_some_and(|k| !k.is_empty())
                }) {
                    wg.insert(name);
                } else {
                    wg.remove(&name);
                }
            }
            Change::Delete(o) => {
                wg.remove(&o.metadata.name.unwrap_or_default());
            }
        }
    })
    .await
}

/// The ranges of a `ServiceCIDR`.
fn service_ranges(o: &ServiceCIDR) -> Vec<(IpAddr, u8)> {
    let cidrs = o.spec.iter().flat_map(|s| s.cidrs.iter().flatten());
    cidrs
        .filter_map(|c| {
            let (net, bits) = c.split_once('/')?;
            let net: IpAddr = net.parse().ok()?;
            let bits = bits.parse().ok()?;
            (bits <= if net.is_ipv4() { 32 } else { 128 }).then_some((net, bits))
        })
        .collect()
}

pub async fn service_cidrs(e: Arc<Engine>, client: kube::Client, shutdown: watch::Receiver<bool>) {
    watch(
        Api::<ServiceCIDR>::all(client),
        "servicecidrs",
        shutdown,
        |c| {
            let mut m = lock(&e.model);
            let r = &mut m.cluster.service_ranges;
            match c {
                Change::Restart => r.clear(),
                Change::Upsert(o) => {
                    r.insert(
                        o.metadata.name.clone().unwrap_or_default(),
                        service_ranges(&o),
                    );
                }
                Change::Delete(o) => {
                    r.remove(&o.metadata.name.unwrap_or_default());
                }
            }
        },
    )
    .await
}

pub async fn namespaces(e: Arc<Engine>, client: kube::Client, shutdown: watch::Receiver<bool>) {
    watch(Api::<Namespace>::all(client), "namespaces", shutdown, |c| {
        let mut m = lock(&e.model);
        let n = &mut m.cluster.namespaces;
        match c {
            Change::Restart => n.clear(),
            Change::Upsert(o) => {
                n.insert(
                    o.metadata.name.clone().unwrap_or_default(),
                    o.metadata.labels.clone().unwrap_or_default(),
                );
            }
            Change::Delete(o) => {
                n.remove(&o.metadata.name.unwrap_or_default());
            }
        }
    })
    .await
}

pub fn sunset_rule(o: &DynamicObject) -> Option<SunsetRule> {
    let spec = &o.data["spec"];
    if spec["confirmed"] != Value::Bool(true) {
        return None;
    }
    let not_after = match spec["notAfter"].as_str() {
        Some(t) => Some(
            time::OffsetDateTime::parse(t, &time::format_description::well_known::Rfc3339)
                .ok()?
                .unix_timestamp()
                .max(0) as u64,
        ),
        None => None,
    };
    let matches = spec["match"]
        .as_array()?
        .iter()
        .map(|m| {
            let strings = |v: &Value| {
                v.as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|x| x.as_str().map(str::to_owned))
                    .collect()
            };
            let groups = m["groupCodepoints"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|x| x.as_u64().and_then(|g| u16::try_from(g).ok()))
                .collect();
            (
                strings(&m["algorithmClasses"]),
                m["maxKeySizeBits"]
                    .as_u64()
                    .and_then(|b| u32::try_from(b).ok()),
                groups,
            )
        })
        .collect();
    Some(SunsetRule {
        name: o.metadata.name.clone().unwrap_or_default(),
        action: spec["action"].as_str().unwrap_or("Warn").to_owned(),
        not_after,
        namespace_selector: selector_json(&spec["namespaceSelector"]),
        matches,
    })
}

pub async fn sunset_rules(e: Arc<Engine>, client: kube::Client, shutdown: watch::Receiver<bool>) {
    let api = dynamic(
        &client,
        "epitaxy.isochore.github.io",
        "v1alpha1",
        "CryptoSunsetRule",
        "cryptosunsetrules",
    );
    let mut rules: BTreeMap<String, SunsetRule> = BTreeMap::new();
    watch(api, "cryptosunsetrules", shutdown, |c| {
        match c {
            Change::Restart => rules.clear(),
            Change::Upsert(o) => {
                let name = o.metadata.name.clone().unwrap_or_default();
                match sunset_rule(&o) {
                    Some(r) => rules.insert(name, r),
                    None => rules.remove(&name),
                };
            }
            Change::Delete(o) => {
                rules.remove(&o.metadata.name.unwrap_or_default());
            }
        }
        lock(&e.model).cluster.sunset = rules.values().cloned().collect();
    })
    .await
}

/// The `caBundle` of each webhook and APIService, with the selector of the Service it calls.
/// A `caBundle` and the (namespace, name) of the Service it trusts.
type BundleRef = (Option<Vec<u8>>, Option<(String, String)>);

async fn bundles(client: &kube::Client, refs: Vec<BundleRef>) -> Vec<CaBundle> {
    let mut out = Vec::new();
    for (ca, svc) in refs {
        let (Some(ca), Some((ns, name))) = (ca, svc) else {
            continue;
        };
        let Some(chain) = chain(&ca) else { continue };
        let sel = match Api::<Service>::namespaced(client.clone(), &ns)
            .get_opt(&name)
            .await
        {
            Ok(s) => s
                .and_then(|s| s.spec)
                .and_then(|s| s.selector)
                .map(|labels| Selector {
                    labels,
                    ..Selector::default()
                }),
            Err(e) => {
                tracing::warn!(service = %format!("{ns}/{name}"), error = %e, "read the Service of a caBundle");
                None
            }
        };
        out.push(CaBundle {
            namespace: ns,
            selector: sel,
            chain,
        });
    }
    out
}

type Refs = (String, Vec<BundleRef>);

fn map<K>(c: Change<K>, f: impl Fn(K) -> Refs) -> Change<Refs> {
    match c {
        Change::Restart => Change::Restart,
        Change::Upsert(k) => Change::Upsert(f(k)),
        Change::Delete(k) => Change::Delete(f(k)),
    }
}

pub async fn webhooks(e: Arc<Engine>, client: kube::Client, shutdown: watch::Receiver<bool>) {
    // The watch handlers are synchronous; a resolver task reads the Services they name.
    let (tx, mut rx) = tokio::sync::mpsc::channel::<(&'static str, Change<Refs>)>(1024);
    let send = |kind: &'static str| {
        let tx = tx.clone();
        move |c: Change<Refs>| {
            if tx.try_send((kind, c)).is_err() {
                tracing::warn!(kind, "caBundle queue is full; the next relist repairs it");
            }
        }
    };
    let cc = |c: &k8s_openapi::api::admissionregistration::v1::WebhookClientConfig| {
        (
            c.ca_bundle.as_ref().map(|b| b.0.clone()),
            c.service
                .as_ref()
                .map(|s| (s.namespace.clone(), s.name.clone())),
        )
    };
    let v = send("ValidatingWebhookConfiguration");
    let validating = watch(
        Api::<ValidatingWebhookConfiguration>::all(client.clone()),
        "validatingwebhookconfigurations",
        shutdown.clone(),
        move |c| {
            v(map(c, |w| {
                (
                    w.metadata.name.unwrap_or_default(),
                    w.webhooks
                        .iter()
                        .flatten()
                        .map(|h| cc(&h.client_config))
                        .collect(),
                )
            }))
        },
    );
    let m = send("MutatingWebhookConfiguration");
    let mutating = watch(
        Api::<MutatingWebhookConfiguration>::all(client.clone()),
        "mutatingwebhookconfigurations",
        shutdown.clone(),
        move |c| {
            m(map(c, |w| {
                (
                    w.metadata.name.unwrap_or_default(),
                    w.webhooks
                        .iter()
                        .flatten()
                        .map(|h| cc(&h.client_config))
                        .collect(),
                )
            }))
        },
    );
    let a = send("APIService");
    let apiservices = watch(
        Api::<APIService>::all(client.clone()),
        "apiservices",
        shutdown,
        move |c| {
            a(map(c, |a| {
                let spec = a.spec.unwrap_or_default();
                let svc = spec
                    .service
                    .map(|s| (s.namespace.unwrap_or_default(), s.name.unwrap_or_default()));
                (
                    a.metadata.name.unwrap_or_default(),
                    vec![(spec.ca_bundle.map(|b| b.0), svc)],
                )
            }))
        },
    );
    drop(tx);
    let resolve = async {
        while let Some((kind, c)) = rx.recv().await {
            match c {
                Change::Restart => lock(&e.model)
                    .cluster
                    .ca_bundles
                    .retain(|k, _| !k.starts_with(&format!("{kind}/"))),
                Change::Upsert((name, refs)) => {
                    let b = bundles(&client, refs).await;
                    lock(&e.model)
                        .cluster
                        .ca_bundles
                        .insert(format!("{kind}/{name}"), b);
                }
                Change::Delete((name, _)) => {
                    lock(&e.model)
                        .cluster
                        .ca_bundles
                        .remove(&format!("{kind}/{name}"));
                }
            }
            lock(&e.model).cluster.changed = true;
        }
    };
    tokio::join!(validating, mutating, apiservices, resolve);
}

/// The signing algorithms of the keys of a JWKS, with the key deciding the registry algorithm.
pub fn jwks_algs(issuer: &str, jwks: &Value) -> Vec<TokenAlg> {
    let mut out = Vec::new();
    for k in jwks["keys"].as_array().into_iter().flatten().take(64) {
        let s = |f: &str| k[f].as_str().unwrap_or_default();
        let algorithm = match (s("kty"), s("crv")) {
            ("RSA", _) => URL_SAFE_NO_PAD.decode(s("n")).ok().and_then(|n| {
                let n = &n[n.iter().position(|&b| b != 0)?..];
                let bits = (n.len() * 8) as u32 - n[0].leading_zeros();
                registry::rsa(bits).map(|a| a.id.clone())
            }),
            ("EC", "P-256") => Some("ecdsa-p256".into()),
            ("EC", "P-384") => Some("ecdsa-p384".into()),
            ("EC", "P-521") => Some("ecdsa-p521".into()),
            ("OKP", "Ed25519") => Some("ed25519".into()),
            _ => registry::jose(s("alg")).and_then(|j| j.algorithm.clone()),
        };
        let alg = match (s("alg"), s("kty")) {
            ("", "RSA") => "RS256".to_owned(),
            ("", "EC") => format!("ES{}", s("crv").trim_start_matches("P-")),
            (a, _) => a.to_owned(),
        };
        let t = TokenAlg {
            issuer: issuer.into(),
            alg,
            algorithm,
        };
        if !out.contains(&t) {
            out.push(t);
        }
    }
    out
}

/// The JWS `alg` header of a compact JWT.
pub fn token_alg(jwt: &str) -> Option<String> {
    let header = URL_SAFE_NO_PAD.decode(jwt.trim().split('.').next()?).ok()?;
    serde_json::from_slice::<Value>(&header).ok()?["alg"]
        .as_str()
        .map(str::to_owned)
}

/// Token discovery every 10 minutes: the cluster ServiceAccount issuer, the
/// `alg` of the engine's own projected token, and the issuers of `--oidc-issuer`.
pub async fn tokens(
    e: Arc<Engine>,
    client: kube::Client,
    token_file: std::path::PathBuf,
    issuers: Vec<String>,
    mut shutdown: watch::Receiver<bool>,
) {
    let https = crate::oci::https_client(None);
    loop {
        let mut cluster: Vec<TokenAlg> = Vec::new();
        let get = async |path: &str| -> Result<Value, String> {
            let req = hyper::Request::get(path)
                .body(Vec::new())
                .map_err(|e| e.to_string())?;
            let text = client
                .request_text(req)
                .await
                .map_err(|e| format!("GET {path}: {e}"))?;
            serde_json::from_str(&text).map_err(|e| format!("GET {path}: {e}"))
        };
        match get("/.well-known/openid-configuration").await {
            Ok(d) => {
                let issuer = d["issuer"].as_str().unwrap_or_default().to_owned();
                // The kube-apiserver serves the JWKS itself; the URL in the document is external.
                let path = d["jwks_uri"]
                    .as_str()
                    .and_then(|u| u.split_once("://"))
                    .and_then(|(_, r)| r.find('/').map(|i| r[i..].to_owned()))
                    .unwrap_or_else(|| "/openid/v1/jwks".into());
                match get(&path).await {
                    Ok(jwks) => cluster = jwks_algs(&issuer, &jwks),
                    Err(err) => tracing::warn!(error = %err, "read the cluster JWKS"),
                }
                if let Some(alg) = std::fs::read_to_string(&token_file)
                    .ok()
                    .as_deref()
                    .and_then(token_alg)
                    && !cluster.iter().any(|t| t.alg == alg)
                {
                    let algorithm = registry::jose(&alg).and_then(|j| j.algorithm.clone());
                    cluster.push(TokenAlg {
                        issuer,
                        alg,
                        algorithm,
                    });
                }
            }
            Err(err) => tracing::warn!(error = %err, "read the cluster OIDC discovery document"),
        }
        let mut external = Vec::new();
        if let Ok(h) = &https {
            for i in &issuers {
                let d = crate::oci::get_json(
                    h,
                    &format!(
                        "{}/.well-known/openid-configuration",
                        i.trim_end_matches('/')
                    ),
                )
                .await;
                let jwks = match d
                    .as_ref()
                    .ok()
                    .and_then(|d| d["jwks_uri"].as_str())
                    .filter(|u| u.starts_with("https://"))
                {
                    Some(u) => crate::oci::get_json(h, u).await,
                    None => Err(format!("issuer {i} has no https jwks_uri: {:?}", d.err())),
                };
                match jwks {
                    Ok(j) => external.extend(jwks_algs(i, &j)),
                    Err(err) => tracing::warn!(issuer = %i, error = %err, "read the issuer JWKS"),
                }
            }
        }
        {
            let mut m = lock(&e.model);
            if m.cluster.cluster_tokens != cluster {
                m.cluster.cluster_tokens = cluster;
                m.cluster.changed = true;
            }
            let classical: HashSet<String> = external
                .iter()
                .filter(|t| {
                    t.algorithm
                        .as_deref()
                        .and_then(registry::algorithm)
                        .is_none_or(|a| a.quantum_level == 0)
                })
                .map(|t| format!("{} {}", t.issuer, t.alg))
                .collect();
            if !classical.is_empty() {
                tracing::info!(algorithms = ?classical, "external issuers sign with classical algorithms");
            }
            m.cluster.issuer_tokens = external;
        }
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(600)) => {}
            _ = shutdown.wait_for(|s| *s) => return,
        }
    }
}

type Watch = fn(
    Arc<Engine>,
    kube::Client,
    watch::Receiver<bool>,
) -> std::pin::Pin<Box<dyn Future<Output = ()> + Send>>;

const EPITAXY: &str = "epitaxy.isochore.github.io/v1alpha1";
const DISCOVERY_RETRY: Duration = Duration::from_secs(2);

/// Starts the watches of the optional APIs when the API server serves them, and looks again every
/// `every`, so an API installed later is watched without a restart. An inventory-only
/// installation has neither policies nor sunset rules.
pub async fn optional_watches(
    e: Arc<Engine>,
    client: kube::Client,
    every: Duration,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut pending: Vec<(&str, &str, Watch)> = vec![
        (EPITAXY, "cryptomigrationpolicies", |e, c, s| {
            Box::pin(policies(e, c, s))
        }),
        (EPITAXY, "cryptosunsetrules", |e, c, s| {
            Box::pin(sunset_rules(e, c, s))
        }),
        ("cert-manager.io/v1", "certificaterequests", |e, c, s| {
            Box::pin(certificate_requests(e, c, s))
        }),
        ("cert-manager.io/v1", "certificates", |e, c, s| {
            Box::pin(certificates(e, c, s))
        }),
        (
            "certificates.k8s.io/v1",
            "podcertificaterequests",
            |e, c, s| Box::pin(pod_certificate_requests(e, c, s)),
        ),
        ("cilium.io/v2", "ciliumnodes", |e, c, s| {
            Box::pin(cilium_nodes(e, c, s))
        }),
    ];
    let mut tasks = tokio::task::JoinSet::new();
    loop {
        let mut still = Vec::new();
        let mut wait = every;
        for (gv, plural, start) in pending {
            let api = format!("{gv}/{plural}");
            match serves(&client, gv, plural).await {
                Ok(true) => {
                    tracing::info!(api, "the API is served; start its watch");
                    tasks.spawn(start(e.clone(), client.clone(), shutdown.clone()));
                    continue;
                }
                Ok(false) => {}
                // The summaries are in this group, so it is always there.
                Err(kube::Error::Api(s)) if s.code == 404 && gv != EPITAXY => {}
                Err(e) => {
                    tracing::warn!(api, error = %e, "API discovery");
                    wait = every.min(DISCOVERY_RETRY);
                }
            }
            still.push((gv, plural, start));
        }
        pending = still;
        tokio::select! {
            _ = tokio::time::sleep(wait) => {}
            _ = shutdown.wait_for(|s| *s) => break,
            Some(r) = tasks.join_next() => {
                tracing::error!(result = ?r, "a watch stopped");
                return;
            }
        }
    }
    while tasks.join_next().await.is_some() {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workloads_of_pods() {
        let pod = |owner: Option<(&str, &str)>, hash: Option<&str>| -> Pod {
            serde_json::from_value(serde_json::json!({
                "metadata": {
                    "namespace": "shop", "name": "api-7d9f-abcde", "uid": "u1",
                    "labels": hash.map(|h| serde_json::json!({"pod-template-hash": h})).unwrap_or(serde_json::json!({})),
                    "ownerReferences": owner.map(|(k, n)| serde_json::json!([{"apiVersion": "apps/v1", "kind": k, "name": n, "uid": "o1", "controller": true}])).unwrap_or(serde_json::json!([])),
                },
                "spec": {"nodeName": "n1", "containers": [], "volumes": [{"name": "tls", "secret": {"secretName": "api-tls"}}], "automountServiceAccountToken": false},
                "status": {"podIPs": [{"ip": "10.0.0.5"}]},
            }))
            .unwrap()
        };
        let p = pod_info(&pod(Some(("ReplicaSet", "api-7d9f")), Some("7d9f"))).unwrap();
        assert_eq!(p.workload, WorkloadKey::new("shop", "Deployment", "api"));
        assert_eq!(
            (p.secrets.clone(), p.sa_token, p.service_account.as_str()),
            (vec!["api-tls".to_owned()], false, "default")
        );
        assert_eq!(
            pod_info(&pod(Some(("StatefulSet", "db")), None))
                .unwrap()
                .workload,
            WorkloadKey::new("shop", "StatefulSet", "db")
        );
        assert_eq!(pod_info(&pod(None, None)).unwrap().workload.kind, "Pod");
        assert_eq!(
            pod_info(&pod(Some(("ReplicaSet", "other")), Some("7d9f")))
                .unwrap()
                .workload
                .kind,
            "Pod"
        );
        let mut mirror = pod(None, None);
        assert!(!pod_info(&mirror).unwrap().mirror);
        mirror.metadata.annotations = Some(std::collections::BTreeMap::from([(
            "kubernetes.io/config.mirror".into(),
            "0".into(),
        )]));
        assert!(pod_info(&mirror).unwrap().mirror);
    }

    #[test]
    fn certificate_request_mapping() {
        let o: DynamicObject = serde_json::from_value(serde_json::json!({
            "apiVersion": "cert-manager.io/v1", "kind": "CertificateRequest",
            "metadata": {"namespace": "shop", "name": "api-1", "annotations": {"cert-manager.io/certificate-revision": "3"},
                "ownerReferences": [{"apiVersion": "cert-manager.io/v1", "kind": "Certificate", "name": "api", "uid": "c1"}]},
            "status": {"certificate": STANDARD.encode(std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/../wire/testdata/certs/ecdsa-chain.pem")).unwrap())},
        }))
        .unwrap();
        let c = certificate_request(&o).unwrap();
        assert_eq!(
            (
                c.certificate.as_deref(),
                c.group.as_str(),
                c.order.0,
                c.chain.len()
            ),
            (Some("api"), "certificate/shop/api", 3, 3)
        );
    }

    #[test]
    fn token_algorithms() {
        // A 2048-bit modulus: 256 bytes with the top bit set.
        let n = URL_SAFE_NO_PAD.encode([0xc0u8; 256]);
        let jwks = serde_json::json!({"keys": [{"kty": "RSA", "alg": "RS256", "n": n, "e": "AQAB"}, {"kty": "EC", "crv": "P-256"}, {"kty": "AKP", "alg": "ML-DSA-65"}]});
        let algs = jwks_algs("https://kubernetes.default.svc", &jwks);
        let got: Vec<_> = algs
            .iter()
            .map(|t| (t.alg.as_str(), t.algorithm.as_deref()))
            .collect();
        assert_eq!(
            got,
            [
                ("RS256", Some("rsa-2048")),
                ("ES256", Some("ecdsa-p256")),
                ("ML-DSA-65", Some("ml-dsa-65"))
            ]
        );
        let jwt = format!(
            "{}.e30.sig",
            URL_SAFE_NO_PAD.encode(br#"{"alg":"ES256","kid":"k"}"#)
        );
        assert_eq!(token_alg(&jwt).as_deref(), Some("ES256"));
        assert_eq!(token_alg("garbage"), None);
    }

    #[test]
    fn sunset_rule_parse() {
        let o: DynamicObject = serde_json::from_value(serde_json::json!({
            "apiVersion": "epitaxy.isochore.github.io/v1alpha1", "kind": "CryptoSunsetRule", "metadata": {"name": "drafts"},
            "spec": {"confirmed": true, "action": "Deny", "source": "x", "match": [{"groupCodepoints": [25497, 25498]}]},
        }))
        .unwrap();
        let r = sunset_rule(&o).unwrap();
        assert_eq!(
            (r.not_after, r.matches[0].2.clone()),
            (None, vec![0x6399, 0x639A])
        );
        let mut o = o;
        o.data["spec"]["confirmed"] = false.into();
        assert!(sunset_rule(&o).is_none(), "an unconfirmed rule is ignored");
    }

    /// Policies and sunset rules appear at the switch from an inventory-only installation. An
    /// error is not an absence: the engine looks again soon.
    #[tokio::test(start_paused = true)]
    async fn optional_types_are_watched_when_they_appear() {
        let started = tokio::time::Instant::now();
        let listed = Arc::new(std::sync::Mutex::new(BTreeMap::new()));
        let seen = listed.clone();
        let api = tower::service_fn(move |r: hyper::Request<kube::client::Body>| {
            let (path, age) = (r.uri().path().to_owned(), started.elapsed().as_secs());
            let types = |names: &[&str]| {
                let resources: Vec<_> = names
                    .iter()
                    .map(|n| serde_json::json!({"name": n, "singularName": "", "namespaced": true, "kind": "X", "verbs": []}))
                    .collect();
                serde_json::json!({"kind": "APIResourceList", "groupVersion": "g/v1", "resources": resources})
            };
            let (code, body) = match path.as_str() {
                "/apis/epitaxy.isochore.github.io/v1alpha1" if age < 1 => (503, Value::Null),
                "/apis/epitaxy.isochore.github.io/v1alpha1" if age < 40 => (
                    200,
                    types(&["workloadcryptosummaries", "cryptosunsetrules"]),
                ),
                "/apis/epitaxy.isochore.github.io/v1alpha1" => {
                    (200, types(&["cryptomigrationpolicies"]))
                }
                _ => {
                    if let Some((_, plural)) = path.rsplit_once("/v1alpha1/") {
                        lock(&seen).entry(plural.to_owned()).or_insert(age);
                    }
                    (404, Value::Null)
                }
            };
            let mut body = body;
            if body.is_null() {
                body = serde_json::json!({"kind": "Status", "status": "Failure", "code": code});
            }
            let body = kube::client::Body::from(body.to_string().into_bytes());
            let answer = hyper::Response::builder().status(code).body(body).unwrap();
            std::future::ready(Ok::<_, std::convert::Infallible>(answer))
        });
        let engine = crate::engine::tests::engine();
        let (_stop, shutdown) = watch::channel(false);
        let every = Duration::from_secs(30);
        tokio::spawn(optional_watches(
            engine,
            kube::Client::new(api, "default"),
            every,
            shutdown,
        ));
        tokio::time::sleep(every * 3).await;
        let listed = lock(&listed).clone();
        assert_eq!(listed["cryptosunsetrules"], 2, "after the error");
        assert_eq!(listed["cryptomigrationpolicies"], 62, "after two intervals");
    }
}
