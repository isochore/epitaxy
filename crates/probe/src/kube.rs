// SPDX-License-Identifier: Apache-2.0

//! The watches of the probe: pods with `spec.nodeName=<node>`, and
//! `cryptomigrationpolicies`. Both feed the shared [`Cluster`]. The probe has no RBAC
//! for other objects, so the workload of a pod comes from its owner reference.

use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use k8s_openapi::api::core::v1::Pod as KPod;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{Condition, LabelSelector};
use kube::api::{Api, ApiResource, GroupVersionKind};
use kube::core::object::Object;
use kube::runtime::WatchStreamExt;
use kube::runtime::watcher::{self, Event};
use proto::discovery::serves;
use serde::Deserialize;
use tokio_stream::StreamExt;

use crate::cluster::{Cluster, DEFAULT_ALERT_CAP, DEFAULT_HANDSHAKE_CAP, Pod, Policy};

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicySpec {
    #[serde(default)]
    pub target_profile: TargetProfile,
    #[serde(default)]
    pub rollout_strategy: RolloutStrategy,
    #[serde(default)]
    pub downgrade_protection: DowngradeProtection,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TargetProfile {
    pub min_key_exchange_quantum_level: Option<i32>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RolloutStrategy {
    pub execution_mode: Option<String>,
    pub caller_prefix_handshake_cap: Option<u32>,
    pub caller_prefix_alert_cap: Option<u32>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DowngradeProtection {
    pub mode: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyStatus {
    pub current_stage: Option<String>,
    pub rollout_generation: Option<u64>,
    pub cohort_hash: Option<CohortHash>,
    pub target_pod_selector: Option<LabelSelector>,
    #[serde(default)]
    pub conditions: Vec<Condition>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CohortHash {
    pub seed: String,
    pub weight_bps: u32,
}

pub type CryptoMigrationPolicy = Object<PolicySpec, PolicyStatus>;

pub fn policy_resource() -> ApiResource {
    ApiResource::from_gvk_with_plural(
        &GroupVersionKind::gvk(
            "epitaxy.isochore.github.io",
            "v1alpha1",
            "CryptoMigrationPolicy",
        ),
        "cryptomigrationpolicies",
    )
}

/// The probe view of a policy. The defaults are those of the CRD.
pub fn policy(p: &CryptoMigrationPolicy) -> Option<Policy> {
    let m = &p.metadata;
    if m.deletion_timestamp.is_some() {
        return None;
    }
    let st = p.status.clone().unwrap_or_default();
    let rs = &p.spec.rollout_strategy;
    let (seed, weight_bps) = st
        .cohort_hash
        .as_ref()
        .and_then(|h| {
            u64::from_str_radix(&h.seed, 16)
                .ok()
                .map(|s| (s, h.weight_bps.min(10_000)))
        })
        .unwrap_or((0, 0));
    // After a change of the mode, the proxies refuse classical clients until they have the new configuration.
    let programmed = st.conditions.iter().any(|c| {
        c.type_ == "DataPlaneProgrammed"
            && c.status == "True"
            && c.observed_generation == m.generation
    });
    Some(Policy {
        namespace: m.namespace.clone()?,
        name: m.name.clone()?,
        created: m
            .creation_timestamp
            .as_ref()
            .map(|t| t.0.to_string())
            .unwrap_or_default(),
        downstream: rs
            .execution_mode
            .as_deref()
            .unwrap_or("DownstreamListenerWeighted")
            == "DownstreamListenerWeighted",
        selector: st.target_pod_selector,
        stage: st.current_stage.unwrap_or_default(),
        rollout_generation: st.rollout_generation.unwrap_or(0),
        seed,
        weight_bps,
        socket_reset: p.spec.downgrade_protection.mode.as_deref() == Some("SocketReset"),
        may_reject: !programmed
            || p.spec.downgrade_protection.mode.as_deref() == Some("ProxyReject"),
        min_kem_level: p
            .spec
            .target_profile
            .min_key_exchange_quantum_level
            .unwrap_or(3),
        handshake_cap: rs
            .caller_prefix_handshake_cap
            .unwrap_or(DEFAULT_HANDSHAKE_CAP)
            .max(1),
        alert_cap: rs
            .caller_prefix_alert_cap
            .unwrap_or(DEFAULT_ALERT_CAP)
            .max(1),
    })
}

/// The probe view of a pod. `None` for a finished pod, because its address can belong to a new pod.
pub fn pod(p: &KPod) -> Option<Pod> {
    let m = &p.metadata;
    let spec = p.spec.as_ref()?;
    let status = p.status.as_ref();
    if matches!(
        status.and_then(|s| s.phase.as_deref()),
        Some("Succeeded" | "Failed")
    ) {
        return None;
    }
    let name = m.name.clone()?;
    let labels = m.labels.clone().unwrap_or_default();
    let ips = if spec.host_network == Some(true) {
        Vec::new()
    } else {
        status
            .and_then(|s| s.pod_ips.as_ref())
            .into_iter()
            .flatten()
            .filter_map(|ip| ip.ip.parse().ok())
            .collect()
    };
    let (workload_kind, workload_name) = proto::workload::of_pod(p);
    Some(Pod {
        uid: m.uid.clone()?,
        namespace: m.namespace.clone()?,
        name,
        labels,
        annotations: m.annotations.clone().unwrap_or_default(),
        ips,
        cert_mounts: cert_mounts(p),
        workload_kind,
        workload_name,
    })
}

/// The mount paths of Secret, CSI and emptyDir volumes, and of projected volumes with a Secret or
/// a pod certificate, for each container that the status names. The volume of a ServiceAccount
/// token is not one of them.
fn cert_mounts(p: &KPod) -> Vec<(String, Vec<String>)> {
    let (Some(spec), Some(status)) = (p.spec.as_ref(), p.status.as_ref()) else {
        return Vec::new();
    };
    let volumes: std::collections::HashSet<&str> = spec
        .volumes
        .iter()
        .flatten()
        .filter(|v| {
            let projected = v
                .projected
                .iter()
                .filter_map(|p| p.sources.as_ref())
                .flatten();
            v.secret.is_some()
                || v.csi.is_some()
                || v.empty_dir.is_some()
                || projected
                    .into_iter()
                    .any(|s| s.secret.is_some() || s.pod_certificate.is_some())
        })
        .map(|v| v.name.as_str())
        .collect();
    let statuses = [&status.container_statuses, &status.init_container_statuses];
    let containers = spec
        .containers
        .iter()
        .chain(spec.init_containers.iter().flatten());
    containers
        .filter_map(|c| {
            let s = statuses
                .into_iter()
                .flatten()
                .flatten()
                .find(|s| s.name == c.name)?;
            // <runtime>://<id>
            let (_, id) = s.container_id.as_deref()?.split_once("://")?;
            let mounts = c.volume_mounts.iter().flatten();
            let mounts = mounts
                .filter(|m| volumes.contains(m.name.as_str()))
                .map(|m| m.mount_path.clone())
                .collect();
            Some((id.to_owned(), mounts))
        })
        .collect()
}

fn write(cluster: &RwLock<Cluster>) -> std::sync::RwLockWriteGuard<'_, Cluster> {
    cluster.write().unwrap_or_else(|e| e.into_inner())
}

/// Watches the pods of `node`. `synced` turns true after the first complete list.
/// Errors are logged, and the watch retries with a backoff.
pub async fn watch_pods(
    client: kube::Client,
    node: String,
    cluster: Arc<RwLock<Cluster>>,
    synced: tokio::sync::watch::Sender<bool>,
) {
    let api: Api<KPod> = Api::all(client);
    let cfg = watcher::Config::default().fields(&format!("spec.nodeName={node}"));
    let mut init = Vec::new();
    let mut s = std::pin::pin!(watcher::watcher(api, cfg).default_backoff());
    while let Some(ev) = s.next().await {
        let ev = match ev {
            Ok(ev) => ev,
            Err(e) => {
                tracing::warn!(error = %e, "pod watch");
                continue;
            }
        };
        if pod_event(&mut write(&cluster), &mut init, ev, Instant::now()) {
            synced.send_replace(true);
        }
    }
}

/// Applies one event of the pod watch. Returns true at the end of a complete list.
fn pod_event(cluster: &mut Cluster, init: &mut Vec<Pod>, ev: Event<KPod>, now: Instant) -> bool {
    match ev {
        Event::Init => init.clear(),
        Event::InitApply(p) => init.extend(pod(&p)),
        Event::InitDone => {
            cluster.set_pods(std::mem::take(init), now);
            return true;
        }
        Event::Apply(p) => match pod(&p) {
            Some(p) => cluster.put_pod(p),
            None => cluster.retire_pod(p.metadata.uid.as_deref().unwrap_or_default(), now),
        },
        Event::Delete(p) => {
            cluster.retire_pod(p.metadata.uid.as_deref().unwrap_or_default(), now);
        }
    }
    false
}

/// How often the probe looks for the policy API while the cluster does not serve it.
const DISCOVERY_INTERVAL: Duration = Duration::from_secs(30);
const DISCOVERY_RETRY: Duration = Duration::from_secs(2);

/// Watches all `CryptoMigrationPolicy` objects, as [`watch_pods`] does. An inventory-only
/// installation does not have the type, and then the probe has the complete list: no policy.
/// An error of the discovery says nothing about the policies, so `synced` stays false.
pub async fn watch_policies(
    client: kube::Client,
    cluster: Arc<RwLock<Cluster>>,
    synced: tokio::sync::watch::Sender<bool>,
) {
    let resource = policy_resource();
    loop {
        match serves(&client, &resource.api_version, &resource.plural).await {
            Ok(true) => break,
            Ok(false) => {
                if !*synced.borrow() {
                    tracing::info!("the cluster has no CryptoMigrationPolicy type; no policies");
                    write(&cluster).set_policies(Vec::new());
                    synced.send_replace(true);
                }
                tokio::time::sleep(DISCOVERY_INTERVAL).await;
            }
            Err(e) => {
                tracing::warn!(error = %e, "policy discovery");
                tokio::time::sleep(DISCOVERY_RETRY).await;
            }
        }
    }
    let api: Api<CryptoMigrationPolicy> = Api::all_with(client, &resource);
    let mut init = Vec::new();
    let mut s = std::pin::pin!(watcher::watcher(api, watcher::Config::default()).default_backoff());
    while let Some(ev) = s.next().await {
        let ev = match ev {
            Ok(ev) => ev,
            Err(e) => {
                tracing::warn!(error = %e, "policy watch");
                continue;
            }
        };
        match ev {
            Event::Init => init.clear(),
            Event::InitApply(p) => init.extend(policy(&p)),
            Event::InitDone => {
                write(&cluster).set_policies(std::mem::take(&mut init));
                synced.send_replace(true);
            }
            Event::Apply(p) => match policy(&p) {
                Some(p) => write(&cluster).put_policy(p),
                None => {
                    if let (Some(ns), Some(n)) = (&p.metadata.namespace, &p.metadata.name) {
                        write(&cluster).remove_policy(ns, n);
                    }
                }
            },
            Event::Delete(p) => {
                if let (Some(ns), Some(n)) = (&p.metadata.namespace, &p.metadata.name) {
                    write(&cluster).remove_policy(ns, n);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cluster::MIRROR;
    use serde_json::json;

    #[test]
    fn pods_map_owner_ips_and_phase() {
        let p: KPod = serde_json::from_value(json!({
            "metadata": {"name": "web-7d9f-abcde", "namespace": "shop", "uid": "u1",
                "labels": {"app": "web", "pod-template-hash": "7d9f"},
                "ownerReferences": [{"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": "web-7d9f", "uid": "r", "controller": true}]},
            "spec": {"containers": [], "nodeName": "n"},
            "status": {"phase": "Running", "podIPs": [{"ip": "10.0.0.5"}, {"ip": "fd00::5"}]}
        }))
        .unwrap();
        let got = pod(&p).unwrap();
        assert_eq!(
            (got.workload_kind, got.workload_name.as_str()),
            ("Deployment", "web")
        );
        assert_eq!(
            got.ips,
            [
                "10.0.0.5".parse::<std::net::IpAddr>().unwrap(),
                "fd00::5".parse().unwrap()
            ]
        );

        let mut q = p.clone();
        q.spec.as_mut().unwrap().host_network = Some(true);
        assert!(
            pod(&q).unwrap().ips.is_empty(),
            "host network pods own no address"
        );
        q.status.as_mut().unwrap().phase = Some("Succeeded".into());
        assert!(pod(&q).is_none());

        let ss: KPod = serde_json::from_value(json!({
            "metadata": {"name": "db-0", "namespace": "shop", "uid": "u2",
                "ownerReferences": [{"apiVersion": "apps/v1", "kind": "StatefulSet", "name": "db", "uid": "s", "controller": true}]},
            "spec": {"containers": []}
        }))
        .unwrap();
        assert_eq!(
            pod(&ss).map(|p| (p.workload_kind, p.workload_name)),
            Some(("StatefulSet", "db".into()))
        );
        let bare: KPod = serde_json::from_value(json!({
            "metadata": {"name": "x", "namespace": "shop", "uid": "u3"}, "spec": {"containers": []}
        }))
        .unwrap();
        assert_eq!(pod(&bare).map(|p| p.workload_kind), Some("Pod"));
    }

    const HASH: &str = "0123456789abcdef0123456789abcdef";

    fn mirror(ns: &str, name: &str, container: Option<&str>) -> KPod {
        let status = container.map(|id| {
            json!({"containerStatuses": [
                {"name": "c", "containerID": format!("containerd://{id}"), "image": "", "imageID": "",
                 "ready": true, "restartCount": 0}]})
        });
        serde_json::from_value(json!({
            "metadata": {"name": name, "namespace": ns, "uid": format!("{ns}-{name}"),
                "annotations": {MIRROR: HASH},
                "labels": {crate::cluster::RATCHET_STRICT: "true"},
                "ownerReferences": [{"apiVersion": "v1", "kind": "Node", "name": "n", "uid": "n", "controller": true}]},
            "spec": {"containers": [{"name": "c"}], "hostNetwork": true, "nodeName": "n"},
            "status": status
        }))
        .unwrap()
    }

    /// Everyone can create a pod with the mirror annotation of a static pod.
    #[test]
    fn a_forged_mirror_pod_never_takes_the_place_of_a_static_pod() {
        let t0 = Instant::now();
        let real = || mirror("kube-system", "kube-apiserver-n", None);
        let fake = || mirror("attacker", "fake", None);
        let mut finished = fake();
        finished.status = serde_json::from_value(json!({"phase": "Failed"})).unwrap();
        let relist = |pods: Vec<KPod>| -> Vec<Event<KPod>> {
            let list = pods.into_iter().map(Event::InitApply);
            [Event::Init]
                .into_iter()
                .chain(list)
                .chain([Event::InitDone])
                .collect()
        };
        let join = |a: Vec<Event<KPod>>, b: Vec<Event<KPod>>| a.into_iter().chain(b).collect();
        let cases: Vec<(&str, Vec<Event<KPod>>)> = vec![
            (
                "fake last",
                vec![Event::Apply(real()), Event::Apply(fake())],
            ),
            (
                "fake first",
                vec![Event::Apply(fake()), Event::Apply(real())],
            ),
            (
                "fake updated",
                vec![
                    Event::Apply(fake()),
                    Event::Apply(real()),
                    Event::Apply(fake()),
                ],
            ),
            (
                "fake deleted",
                vec![
                    Event::Apply(real()),
                    Event::Apply(fake()),
                    Event::Delete(fake()),
                ],
            ),
            (
                "fake finished",
                vec![Event::Apply(real()), Event::Apply(finished)],
            ),
            ("listed", relist(vec![real(), fake()])),
            (
                "relist without the fake",
                join(relist(vec![real(), fake()]), relist(vec![real()])),
            ),
        ];
        for (name, events) in cases {
            let mut c = Cluster::new("n".into(), &[], "eg");
            let mut init = Vec::new();
            for ev in events {
                pod_event(&mut c, &mut init, ev, t0);
            }
            for at in [t0, t0 + crate::cluster::POD_GRACE] {
                c.expire(at);
                let p = c
                    .pod(HASH)
                    .unwrap_or_else(|| panic!("{name}: no static pod"));
                assert_eq!(p.namespace, "kube-system", "{name}");
                assert_eq!(c.floor(p), None, "{name}");
            }
        }
    }

    #[test]
    fn a_static_pod_outside_the_protected_namespaces_needs_a_clear_claim() {
        let t0 = Instant::now();
        let mut c = Cluster::new("n".into(), &[], "eg");
        let name = |c: &Cluster| c.pod(HASH).map(|p| p.name.clone());
        let apply = |c: &mut Cluster, ev| pod_event(c, &mut Vec::new(), ev, t0);
        apply(&mut c, Event::Apply(mirror("edge", "lb-n", None)));
        assert_eq!(name(&c).as_deref(), Some("lb-n"));
        assert_eq!(
            c.floor(c.pod(HASH).unwrap()),
            None,
            "no floor for a mirror pod"
        );
        apply(&mut c, Event::Apply(mirror("attacker", "fake", None)));
        assert_eq!(name(&c), None, "either can be the static pod");
        apply(&mut c, Event::Apply(mirror("edge", "lb-n", Some("c1"))));
        assert_eq!(
            name(&c).as_deref(),
            Some("lb-n"),
            "the kubelet reports its containers"
        );
        apply(&mut c, Event::Apply(mirror("attacker", "fake", Some("c1"))));
        assert_eq!(name(&c), None);
        apply(&mut c, Event::Delete(mirror("attacker", "fake", None)));
        c.expire(t0 + crate::cluster::POD_GRACE);
        assert_eq!(name(&c).as_deref(), Some("lb-n"));

        // The annotation cannot name an ordinary pod.
        let mut other = mirror("attacker", "other", None);
        let uid = "7b2a44a5-0c1e-4c0e-9d1f-3f0f5e2f9a10";
        let annotations = other.metadata.annotations.as_mut().unwrap();
        annotations.insert(MIRROR.into(), uid.into());
        apply(&mut c, Event::Apply(other));
        assert_eq!(c.pod(uid), None);

        // The kubelet makes a deleted mirror pod again, with the same hash and a new UID.
        apply(&mut c, Event::Delete(mirror("edge", "lb-n", Some("c1"))));
        let mut again = mirror("edge", "lb-n", None);
        again.metadata.uid = Some("new".into());
        apply(&mut c, Event::Apply(again));
        assert_eq!(name(&c).as_deref(), Some("lb-n"));
        c.expire(t0 + crate::cluster::POD_GRACE);
        assert_eq!(name(&c).as_deref(), Some("lb-n"));
    }

    #[test]
    fn policies_map_status_and_defaults() {
        let p: CryptoMigrationPolicy = serde_json::from_value(json!({
            "apiVersion": "epitaxy.isochore.github.io/v1alpha1", "kind": "CryptoMigrationPolicy",
            "metadata": {"name": "web-pqc", "namespace": "shop", "creationTimestamp": "2026-01-02T03:04:05Z"},
            "spec": {"targetProfile": {"targetSignatureAlgorithm": "ML-DSA-65"},
                     "rolloutStrategy": {"executionMode": "ReplicaCanary", "callerPrefixHandshakeCap": 20},
                     "downgradeProtection": {"mode": "SocketReset"}},
            "status": {"currentStage": "HybridEnforced", "rolloutGeneration": 12,
                       "cohortHash": {"seed": "00000000000004d2", "weightBps": 10000},
                       "targetPodSelector": {"matchLabels": {"app": "web"}}}
        }))
        .unwrap();
        let got = policy(&p).unwrap();
        assert!(!got.downstream && got.socket_reset);
        assert_eq!(
            (got.seed, got.weight_bps, got.rollout_generation),
            (1234, 10_000, 12)
        );
        assert_eq!(
            (got.handshake_cap, got.alert_cap, got.min_kem_level),
            (20, DEFAULT_ALERT_CAP, 3)
        );
        assert_eq!(got.stage, "HybridEnforced");

        // The proxies can refuse classical clients until they have the configuration of the last change.
        for (mode, status, observed, may_reject) in [
            ("ProxyReject", "True", 2, true),
            ("AuditAndAlert", "True", 2, false),
            ("AuditAndAlert", "True", 1, true),
            ("AuditAndAlert", "False", 2, true),
        ] {
            let mut q = p.clone();
            q.metadata.generation = Some(2);
            q.spec.downgrade_protection.mode = Some(mode.into());
            q.status.as_mut().unwrap().conditions = serde_json::from_value(json!([{
                "type": "DataPlaneProgrammed", "status": status, "observedGeneration": observed,
                "reason": "r", "message": "", "lastTransitionTime": "2026-01-02T03:04:05Z"
            }]))
            .unwrap();
            assert_eq!(
                policy(&q).unwrap().rejects_classical(),
                may_reject,
                "{mode} {status} {observed}"
            );
        }

        let fresh: CryptoMigrationPolicy = serde_json::from_value(json!({
            "apiVersion": "epitaxy.isochore.github.io/v1alpha1", "kind": "CryptoMigrationPolicy",
            "metadata": {"name": "gw", "namespace": "shop"}, "spec": {"targetProfile": {}}
        }))
        .unwrap();
        let got = policy(&fresh).unwrap();
        assert!(got.downstream && !got.socket_reset && got.selector.is_none());
        assert_eq!((got.seed, got.weight_bps), (0, 0));
    }

    #[test]
    fn only_volumes_that_can_hold_a_pod_certificate_are_scanned() {
        let p: KPod = serde_json::from_value(serde_json::json!({
            "metadata": {"name": "p", "namespace": "n", "uid": "u"},
            "spec": {
                "containers": [
                    {"name": "a", "volumeMounts": [
                        {"name": "tls", "mountPath": "/tls"}, {"name": "tmp", "mountPath": "/tmp"},
                        {"name": "csi", "mountPath": "/csi"}, {"name": "pcr", "mountPath": "/pcr"},
                        {"name": "sa", "mountPath": "/var/run/secrets/kubernetes.io/serviceaccount"},
                        {"name": "conf", "mountPath": "/conf"}, {"name": "host", "mountPath": "/host"},
                        {"name": "data", "mountPath": "/data"}]},
                    {"name": "waiting", "volumeMounts": [{"name": "tls", "mountPath": "/tls"}]}],
                "initContainers": [{"name": "sidecar", "volumeMounts": [{"name": "tls", "mountPath": "/s"}]}],
                "volumes": [
                    {"name": "tls", "secret": {"secretName": "x"}}, {"name": "tmp", "emptyDir": {}},
                    {"name": "csi", "csi": {"driver": "csi.epitaxy.isochore.github.io"}},
                    {"name": "pcr", "projected": {"sources": [{"podCertificate": {"signerName": "s", "keyType": "ED25519"}}]}},
                    {"name": "sa", "projected": {"sources": [
                        {"serviceAccountToken": {"path": "token"}}, {"configMap": {"name": "kube-root-ca.crt"}}]}},
                    {"name": "conf", "configMap": {"name": "c"}}, {"name": "host", "hostPath": {"path": "/"}},
                    {"name": "data", "persistentVolumeClaim": {"claimName": "d"}}]},
            "status": {
                "containerStatuses": [
                    {"name": "a", "containerID": "containerd://c1", "image": "", "imageID": "", "ready": true, "restartCount": 0},
                    {"name": "waiting", "image": "", "imageID": "", "ready": false, "restartCount": 0}],
                "initContainerStatuses": [
                    {"name": "sidecar", "containerID": "containerd://c2", "image": "", "imageID": "", "ready": true, "restartCount": 0}]}
        }))
        .unwrap();
        let paths = |l: &[&str]| -> Vec<String> { l.iter().map(|s| (*s).into()).collect() };
        assert_eq!(
            pod(&p).unwrap().cert_mounts,
            [
                ("c1".to_owned(), paths(&["/tls", "/tmp", "/csi", "/pcr"])),
                ("c2".to_owned(), paths(&["/s"])),
            ]
        );
    }

    /// The kernel guard starts after the first complete list, so "no policies" must come only from
    /// a cluster without the type, and never from an API server that fails or starts.
    #[tokio::test(start_paused = true)]
    async fn only_a_missing_type_counts_as_no_policies() {
        let types = |plural: &str| {
            json!({"kind": "APIResourceList", "apiVersion": "v1", "groupVersion": "epitaxy.isochore.github.io/v1alpha1",
                "resources": [{"name": plural, "singularName": "", "namespaced": true, "kind": "X", "verbs": ["list", "watch"]}]})
        };
        let failure = |code: u16| json!({"kind": "Status", "apiVersion": "v1", "status": "Failure", "code": code});
        let discovery = Arc::new(std::sync::Mutex::new(vec![
            (200, types("cryptomigrationpolicies")),
            (200, types("workloadcryptosummaries")),
            (200, types("workloadcryptosummaries")),
            (404, failure(404)),
            (503, failure(503)),
        ]));
        let left = discovery.clone();
        let api = tower::service_fn(move |r: hyper::Request<kube::client::Body>| {
            let answer = if r.uri().path().ends_with("/v1alpha1") {
                left.lock().unwrap().pop()
            } else if r.uri().query().unwrap_or_default().contains("watch=true") {
                None
            } else {
                Some((
                    200,
                    json!({"kind": "CryptoMigrationPolicyList", "apiVersion": "epitaxy.isochore.github.io/v1alpha1",
                    "metadata": {"resourceVersion": "1"},
                    "items": [{"metadata": {"name": "web", "namespace": "shop"}, "spec": {}}]}),
                ))
            };
            async move {
                let Some((code, body)) = answer else {
                    return std::future::pending().await;
                };
                let body = kube::client::Body::from(body.to_string().into_bytes());
                let answer = hyper::Response::builder().status(code).body(body);
                Ok::<_, std::convert::Infallible>(answer.unwrap())
            }
        });
        let cluster = Arc::new(RwLock::new(Cluster::new("n".into(), &[], "eg")));
        write(&cluster).set_pods(Vec::new(), Instant::now());
        let (tx, mut synced) = tokio::sync::watch::channel(false);
        let client = kube::Client::new(api, "default");
        tokio::spawn(watch_policies(client, cluster.clone(), tx));

        tokio::time::sleep(DISCOVERY_RETRY / 2).await;
        assert!(!*synced.borrow() && !write(&cluster).synced(), "503");
        tokio::time::sleep(DISCOVERY_RETRY).await;
        assert!(!*synced.borrow() && !write(&cluster).synced(), "404");
        synced.wait_for(|s| *s).await.unwrap();
        assert!(write(&cluster).synced() && write(&cluster).policy("shop", "web").is_none());

        tokio::time::sleep(DISCOVERY_INTERVAL * 3).await;
        assert!(discovery.lock().unwrap().is_empty());
        assert!(
            write(&cluster).policy("shop", "web").is_some(),
            "the type appeared later"
        );
    }
}
