// SPDX-License-Identifier: Apache-2.0

//! The watches of the probe: pods with `spec.nodeName=<node>`, and
//! `cryptomigrationpolicies`. Both feed the shared [`Cluster`]. The probe has no RBAC
//! for other objects, so the workload of a pod comes from its owner reference: a ReplicaSet
//! name minus the `pod-template-hash` label is the Deployment.

use std::sync::{Arc, RwLock};
use std::time::Instant;

use k8s_openapi::api::core::v1::Pod as KPod;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{Condition, LabelSelector};
use kube::api::{Api, ApiResource, GroupVersionKind};
use kube::core::object::Object;
use kube::runtime::WatchStreamExt;
use kube::runtime::watcher::{self, Event};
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
        &GroupVersionKind::gvk("valence.io", "v1alpha1", "CryptoMigrationPolicy"),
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
    let owner = m
        .owner_references
        .as_deref()
        .unwrap_or_default()
        .iter()
        .find(|o| o.controller == Some(true));
    let (kind, workload): (&'static str, String) = match owner {
        Some(o) if o.kind == "ReplicaSet" => match labels.get("pod-template-hash") {
            Some(h) if o.name.ends_with(&format!("-{h}")) => (
                "Deployment",
                o.name[..o.name.len() - h.len() - 1].to_owned(),
            ),
            _ => ("Pod", name.clone()),
        },
        Some(o) if o.kind == "StatefulSet" => ("StatefulSet", o.name.clone()),
        Some(o) if o.kind == "DaemonSet" => ("DaemonSet", o.name.clone()),
        Some(o) if o.kind == "Job" => ("Job", o.name.clone()),
        _ => ("Pod", name.clone()),
    };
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
    Some(Pod {
        uid: cgroup_uid(p)?,
        namespace: m.namespace.clone()?,
        name,
        labels,
        annotations: m.annotations.clone().unwrap_or_default(),
        ips,
        cert_mounts: cert_mounts(p),
        workload_kind: kind,
        workload_name: workload,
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

/// The UID in the cgroup path of a pod. For a static pod the kubelet uses the hash of its
/// manifest, which the mirror pod carries in an annotation.
pub fn cgroup_uid(p: &KPod) -> Option<String> {
    let m = &p.metadata;
    m.annotations
        .as_ref()
        .and_then(|a| a.get("kubernetes.io/config.mirror").cloned())
        .or_else(|| m.uid.clone())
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
        match ev {
            Event::Init => init.clear(),
            Event::InitApply(p) => init.extend(pod(&p)),
            Event::InitDone => {
                write(&cluster).set_pods(std::mem::take(&mut init), Instant::now());
                synced.send_replace(true);
            }
            Event::Apply(p) => match (pod(&p), cgroup_uid(&p)) {
                (Some(p), _) => write(&cluster).put_pod(p),
                (None, Some(uid)) => write(&cluster).retire_pod(&uid, Instant::now()),
                (None, None) => {}
            },
            Event::Delete(p) => {
                if let Some(uid) = cgroup_uid(&p) {
                    write(&cluster).retire_pod(&uid, Instant::now());
                }
            }
        }
    }
}

/// Watches all `CryptoMigrationPolicy` objects, as [`watch_pods`] does.
pub async fn watch_policies(
    client: kube::Client,
    cluster: Arc<RwLock<Cluster>>,
    synced: tokio::sync::watch::Sender<bool>,
) {
    let api: Api<CryptoMigrationPolicy> = Api::all_with(client, &policy_resource());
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
        let mirror: KPod = serde_json::from_value(json!({
            "metadata": {"name": "kube-apiserver-n", "namespace": "kube-system", "uid": "api-uid",
                "annotations": {"kubernetes.io/config.mirror": "0123456789abcdef0123456789abcdef"}},
            "spec": {"containers": [], "hostNetwork": true}
        }))
        .unwrap();
        assert_eq!(
            pod(&mirror).map(|p| p.uid),
            Some("0123456789abcdef0123456789abcdef".into()),
            "static pod"
        );
    }

    #[test]
    fn policies_map_status_and_defaults() {
        let p: CryptoMigrationPolicy = serde_json::from_value(json!({
            "apiVersion": "valence.io/v1alpha1", "kind": "CryptoMigrationPolicy",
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
            "apiVersion": "valence.io/v1alpha1", "kind": "CryptoMigrationPolicy",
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
                    {"name": "csi", "csi": {"driver": "csi.valence.io"}},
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
}
