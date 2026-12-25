// SPDX-License-Identifier: Apache-2.0

//! The pods of this node and the policies, and the rules that use them: attribution,
//! policy and cohort, and the kernel guard floor.

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use k8s_openapi::apimachinery::pkg::apis::meta::v1::LabelSelector;
use proto::agility::v1::{Role, TrafficCohort, Tunnel};
use xxhash_rust::xxh64::xxh64;

use crate::cgroup::Owner;

pub const COHORT_LABEL: &str = "epitaxy.isochore.github.io/cohort";
pub const RATCHET_STRICT: &str = "epitaxy.isochore.github.io/ratchet-strict";
/// The pod webhook sets it on every pod that it configured.
pub const INJECTED: &str = "epitaxy.isochore.github.io/injected";
pub const HBONE_PORT: u16 = 15008;
/// Modulo of the Envoy `consistent_hashing` matcher. `weightBps` uses the same scale.
pub const COHORT_MODULO: u64 = 10_000;
/// Namespaces that never get a guard floor: a blocked control plane locks the cluster out.
pub const PROTECTED_NAMESPACES: [&str; 10] = [
    "kube-system",
    "kube-public",
    "kube-node-lease",
    "epitaxy-system",
    "cert-manager",
    "spire-system",
    "spire",
    "istio-system",
    "envoy-gateway-system",
    "gke-managed-system",
];
/// The kubelet sets it on the API object of a static pod.
pub const MIRROR: &str = "kubernetes.io/config.mirror";
/// Istio Ambient runs ztunnel as pods with this label in this namespace.
pub const ZTUNNEL: (&str, &str, &str) = ("istio-system", "app", "ztunnel");
/// The stages after `HybridEnforced` in which every cohort runs the hybrid groups.
pub const ENFORCED_STAGES: [&str; 4] = [
    "HybridEnforced",
    "TrustSync",
    "PurePQCCanary",
    "PurePQCEnforced",
];
/// A finished or deleted pod keeps its identity this long. The outcome of its last connection
/// arrives after the pod watch reports the end of a short-lived pod.
pub const POD_GRACE: Duration = Duration::from_secs(60);
pub const DEFAULT_HANDSHAKE_CAP: u32 = 50;
pub const DEFAULT_ALERT_CAP: u32 = 5;
/// The guard floor: TLS 1.3 and a hybrid or pure ML-KEM group.
pub const STRICT_FLOOR: Floor = Floor {
    min_tls_version: 0x0304,
    min_class: 2,
    kem_level: 3,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Floor {
    pub min_tls_version: u16,
    pub min_class: u8,
    /// The KEM level that the floor protects, for the downgrade event.
    pub kem_level: u8,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Pod {
    /// The UID of the API object.
    pub uid: String,
    pub namespace: String,
    pub name: String,
    pub labels: BTreeMap<String, String>,
    pub annotations: BTreeMap<String, String>,
    /// Pod IPs. Empty for host network pods, which share the node addresses.
    pub ips: Vec<IpAddr>,
    /// The mount paths of the volumes that can hold a certificate, by container id. Deep
    /// discovery scans them.
    pub cert_mounts: Vec<(String, Vec<String>)>,
    pub workload_kind: &'static str,
    pub workload_name: String,
}

impl Pod {
    /// The hash of its manifest, which the kubelet uses as the UID in the cgroup path of a static
    /// pod. Everyone can set this annotation. The UIDs of the API server have dashes and a hash has
    /// none, so it cannot name an ordinary pod, but it can name the static pod of another person.
    fn mirror_hash(&self) -> Option<&str> {
        let hash = self.annotations.get(MIRROR)?;
        (!hash.contains('-')).then_some(hash)
    }

    fn is_ztunnel(&self) -> bool {
        self.namespace == ZTUNNEL.0
            && self.labels.get(ZTUNNEL.1).map(String::as_str) == Some(ZTUNNEL.2)
    }

    fn is_canary(&self) -> bool {
        self.labels.get(COHORT_LABEL).map(String::as_str) == Some("canary")
    }

    /// Whether the pod has the hybrid groups of its policy. A pod from before the enforcement
    /// restart, or one that the webhook missed, still negotiates classical groups.
    fn is_hybrid_configured(&self) -> bool {
        self.is_canary() && self.annotations.contains_key(INJECTED)
    }

    fn strict_label(&self) -> bool {
        self.labels.get(RATCHET_STRICT).map(String::as_str) == Some("true")
            || self.annotations.get(RATCHET_STRICT).map(String::as_str) == Some("true")
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Policy {
    pub namespace: String,
    pub name: String,
    /// RFC 3339 creation time. The oldest of several matching policies wins; the operator gives
    /// the newer ones the condition `Conflict`.
    pub created: String,
    pub downstream: bool,
    pub selector: Option<LabelSelector>,
    pub stage: String,
    pub rollout_generation: u64,
    pub seed: u64,
    pub weight_bps: u32,
    pub socket_reset: bool,
    /// The mode is `ProxyReject`, or was until a change that the data plane does not have yet.
    pub may_reject: bool,
    pub min_kem_level: i32,
    pub handshake_cap: u32,
    pub alert_cap: u32,
}

impl Policy {
    /// The rule of `internal/agentsync.Matches`: the selector applies in the policy namespace, and
    /// for `DownstreamListenerWeighted` also in the namespace of Envoy Gateway. A mirror pod never
    /// matches, and an empty selector selects nothing.
    pub fn selects(&self, pod: &Pod, envoy_gateway_namespace: &str) -> bool {
        !pod.annotations.contains_key(MIRROR)
            && (self.namespace == pod.namespace
                || self.downstream && pod.namespace == envoy_gateway_namespace)
            && self
                .selector
                .as_ref()
                .is_some_and(|s| selector_matches(s, &pod.labels))
    }

    /// The proxies of the policy can offer only post-quantum groups.
    pub fn rejects_classical(&self) -> bool {
        self.may_reject && ENFORCED_STAGES.contains(&self.stage.as_str())
    }

    fn floor(&self) -> Option<Floor> {
        (self.socket_reset && ENFORCED_STAGES.contains(&self.stage.as_str())).then_some(Floor {
            min_tls_version: STRICT_FLOOR.min_tls_version,
            min_class: if self.min_kem_level > 0 {
                STRICT_FLOOR.min_class
            } else {
                0
            },
            kem_level: u8::try_from(self.min_kem_level).unwrap_or(0),
        })
    }
}

/// `metav1.LabelSelector` semantics. An empty or invalid selector matches nothing.
pub fn selector_matches(s: &LabelSelector, labels: &BTreeMap<String, String>) -> bool {
    let exprs = s.match_expressions.as_deref().unwrap_or_default();
    let ml = s.match_labels.as_ref();
    if exprs.is_empty() && ml.is_none_or(BTreeMap::is_empty) {
        return false;
    }
    ml.is_none_or(|m| m.iter().all(|(k, v)| labels.get(k) == Some(v)))
        && exprs.iter().all(|e| {
            let values = e.values.as_deref().unwrap_or_default();
            let v = labels.get(&e.key);
            match e.operator.as_str() {
                "In" => !values.is_empty() && v.is_some_and(|v| values.contains(v)),
                "NotIn" => !values.is_empty() && v.is_none_or(|v| !values.contains(v)),
                "Exists" => values.is_empty() && v.is_some(),
                "DoesNotExist" => values.is_empty() && v.is_none(),
                _ => false,
            }
        })
}

/// The text that Envoy `SourceIPInput` hashes, which is the Go `netip.Addr.String` form. This
/// function does not unmap an IPv4-mapped address; the addresses of the sensor never are mapped.
pub fn ip_text(ip: IpAddr) -> String {
    ip.to_string()
}

/// Canary when `XXH64(ip_text, seed) % 10000 >= 10000 - weightBps`.
pub fn hash_canary(ip: IpAddr, seed: u64, weight_bps: u32) -> bool {
    xxh64(ip_text(ip).as_bytes(), seed) % COHORT_MODULO
        >= COHORT_MODULO.saturating_sub(weight_bps.into())
}

/// The /24 or /48 prefix of an address after IPv4-mapped addresses are unmapped.
pub fn prefix_text(ip: IpAddr) -> String {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}.0/24", o[0], o[1], o[2])
        }
        IpAddr::V6(v6) => {
            let mut o = v6.octets();
            o[6..].fill(0);
            format!("{}/48", std::net::Ipv6Addr::from(o))
        }
    }
}

/// Who owns the local end of a connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Local<'a> {
    pub pod: Option<&'a Pod>,
    pub namespace: String,
    pub kind: &'static str,
    pub name: String,
    pub tunnel: Tunnel,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Attribution<'a> {
    Local(Local<'a>),
    /// The cgroup is unknown, or the pod watch has not delivered its pod.
    PodUnknown,
    /// ztunnel relays the connection of a pod. The probe sees the same handshake at the pod.
    Relayed,
}

/// The policy view of one connection.
#[derive(Debug, Clone, PartialEq)]
pub struct PolicyView<'a> {
    pub policy: Option<&'a Policy>,
    pub cohort: TrafficCohort,
}

#[derive(Debug, Default)]
pub struct Cluster {
    pub node: String,
    /// By the UID of the API object.
    pods: HashMap<String, Pod>,
    /// The pods that claim each manifest hash.
    mirrors: HashMap<String, HashSet<String>>,
    by_ip: HashMap<IpAddr, String>,
    /// Pods in their grace period and its end.
    retired: HashMap<String, Instant>,
    pods_synced: bool,
    policies_synced: bool,
    policies: BTreeMap<(String, String), Policy>,
    protected: HashSet<String>,
    envoy_gateway_namespace: String,
    /// Changes with every pod or policy change.
    pub generation: u64,
}

impl Cluster {
    /// The namespace of Envoy Gateway is protected too.
    pub fn new(node: String, extra_protected: &[String], envoy_gateway_namespace: &str) -> Self {
        Self {
            node,
            protected: PROTECTED_NAMESPACES
                .iter()
                .map(|s| (*s).to_owned())
                .chain(extra_protected.iter().cloned())
                .chain([envoy_gateway_namespace.to_owned()])
                .collect(),
            envoy_gateway_namespace: envoy_gateway_namespace.to_owned(),
            ..Default::default()
        }
    }

    /// The pod with this UID in its cgroup path. Several pods can claim the hash of a static pod.
    /// A protected namespace is the best proof. The next is a status with containers, which only
    /// the kubelet writes, and only for its own mirror pods. Without one best claim, the static pod
    /// is unknown.
    pub fn pod(&self, cgroup_uid: &str) -> Option<&Pod> {
        if let Some(p) = self.pods.get(cgroup_uid) {
            return Some(p);
        }
        let claims = self.mirrors.get(cgroup_uid)?.iter();
        let rank = |p: &Pod| {
            let protected = self.protected.contains(&p.namespace);
            (protected, !p.cert_mounts.is_empty())
        };
        let mut best = None;
        let mut unique = false;
        for p in claims.filter_map(|uid| self.pods.get(uid)) {
            match best.map_or(Ordering::Greater, |b| rank(p).cmp(&rank(b))) {
                Ordering::Greater => (best, unique) = (Some(p), true),
                Ordering::Equal => unique = false,
                Ordering::Less => {}
            }
        }
        best.filter(|_| unique)
    }

    pub fn pods(&self) -> impl Iterator<Item = &Pod> {
        self.pods.values()
    }

    /// Both watches delivered a complete list. Before that, a missing pod or policy means nothing.
    pub fn synced(&self) -> bool {
        self.pods_synced && self.policies_synced
    }

    pub fn put_pod(&mut self, pod: Pod) {
        self.drop_pod(&pod.uid);
        if let Some(hash) = pod.mirror_hash() {
            // The kubelet makes a deleted mirror pod again, with a new UID.
            let old = self.mirrors.get(hash).into_iter().flatten();
            let old = old.filter(|uid| {
                self.pods
                    .get(*uid)
                    .is_some_and(|p| (&p.namespace, &p.name) == (&pod.namespace, &pod.name))
            });
            for uid in old.cloned().collect::<Vec<_>>() {
                self.drop_pod(&uid);
            }
            let claims = self.mirrors.entry(hash.to_owned()).or_default();
            claims.insert(pod.uid.clone());
        }
        for ip in &pod.ips {
            self.by_ip.insert(*ip, pod.uid.clone());
        }
        self.pods.insert(pod.uid.clone(), pod);
        self.generation += 1;
    }

    /// Starts the grace period of a finished or deleted pod. A new pod with the same address
    /// takes the address at once.
    pub fn retire_pod(&mut self, uid: &str, now: Instant) {
        if self.pods.contains_key(uid) {
            self.retired
                .entry(uid.to_owned())
                .or_insert(now + POD_GRACE);
        }
    }

    /// Drops the pods whose grace period is over.
    pub fn expire(&mut self, now: Instant) {
        let over: Vec<String> = self
            .retired
            .iter()
            .filter(|(_, end)| **end <= now)
            .map(|(u, _)| u.clone())
            .collect();
        for uid in over {
            self.drop_pod(&uid);
        }
    }

    pub fn has_retired(&self) -> bool {
        !self.retired.is_empty()
    }

    fn drop_pod(&mut self, uid: &str) {
        self.retired.remove(uid);
        if let Some(old) = self.pods.remove(uid) {
            for ip in &old.ips {
                if self.by_ip.get(ip).map(String::as_str) == Some(uid) {
                    self.by_ip.remove(ip);
                }
            }
            if let Some(hash) = old.mirror_hash()
                && let Some(claims) = self.mirrors.get_mut(hash)
            {
                claims.remove(uid);
                if claims.is_empty() {
                    self.mirrors.remove(hash);
                }
            }
            self.generation += 1;
        }
    }

    /// Applies a complete list of the pods.
    pub fn set_pods(&mut self, pods: Vec<Pod>, now: Instant) {
        let listed: HashSet<&str> = pods.iter().map(|p| p.uid.as_str()).collect();
        let missing: Vec<String> = self
            .pods
            .keys()
            .filter(|u| !listed.contains(u.as_str()))
            .cloned()
            .collect();
        for uid in missing {
            self.retire_pod(&uid, now);
        }
        for p in pods {
            self.put_pod(p);
        }
        self.pods_synced = true;
        self.generation += 1;
    }

    pub fn put_policy(&mut self, p: Policy) {
        self.policies
            .insert((p.namespace.clone(), p.name.clone()), p);
        self.generation += 1;
    }

    pub fn remove_policy(&mut self, namespace: &str, name: &str) {
        self.policies
            .remove(&(namespace.to_owned(), name.to_owned()));
        self.generation += 1;
    }

    pub fn set_policies(&mut self, ps: Vec<Policy>) {
        self.policies.clear();
        for p in ps {
            self.put_policy(p);
        }
        self.policies_synced = true;
        self.generation += 1;
    }

    pub fn policy(&self, namespace: &str, name: &str) -> Option<&Policy> {
        self.policies.get(&(namespace.to_owned(), name.to_owned()))
    }

    /// The local owner of a socket in cgroup `owner` with addresses `local` and `remote`.
    pub fn attribute(
        &self,
        owner: &Owner,
        local: SocketAddr,
        remote: SocketAddr,
    ) -> Attribution<'_> {
        let owner = match owner {
            Owner::Pod(o) => o,
            Owner::Unknown => return Attribution::PodUnknown,
            Owner::Host => {
                return Attribution::Local(Local {
                    pod: None,
                    namespace: String::new(),
                    kind: "Host",
                    name: self.node.clone(),
                    tunnel: Tunnel::None,
                });
            }
        };
        let Some(mut pod) = self.pod(&owner.pod_uid) else {
            return Attribution::PodUnknown;
        };
        let mut tunnel = Tunnel::None;
        let ip = local.ip().to_canonical();
        // ztunnel opens its sockets for a pod in the network namespace of that pod.
        if pod.is_ztunnel() && !pod.ips.is_empty() && !pod.ips.contains(&ip) {
            if local.port() != HBONE_PORT && remote.port() != HBONE_PORT {
                return Attribution::Relayed;
            }
            let Some(inner) = self.by_ip.get(&ip).and_then(|uid| self.pods.get(uid)) else {
                return Attribution::PodUnknown;
            };
            pod = inner;
            tunnel = Tunnel::Hbone;
        }
        Attribution::Local(Local {
            pod: Some(pod),
            namespace: pod.namespace.clone(),
            kind: pod.workload_kind,
            name: pod.workload_name.clone(),
            tunnel,
        })
    }

    /// `<namespace>/<pod>` for a pod of this node, else the /24 or /48 prefix and the address.
    pub fn peer(&self, remote: IpAddr) -> (String, Option<IpAddr>) {
        let remote = remote.to_canonical();
        self.by_ip
            .get(&remote)
            .and_then(|uid| self.pods.get(uid))
            .map_or_else(
                || (prefix_text(remote), Some(remote)),
                |p| (format!("{}/{}", p.namespace, p.name), None),
            )
    }

    /// The policy that selects `pod`. When several select it, the oldest is the one
    /// without the `Conflict` condition.
    pub fn policy_for(&self, pod: &Pod) -> Option<&Policy> {
        self.policies
            .values()
            .filter(|p| p.selects(pod, &self.envoy_gateway_namespace))
            .min_by_key(|p| (&p.created, format!("{}/{}", p.namespace, p.name)))
    }

    /// The policy and cohort of a connection.
    pub fn view(&self, pod: Option<&Pod>, role: Role, remote: IpAddr) -> PolicyView<'_> {
        let Some((pod, policy)) = pod.and_then(|p| self.policy_for(p).map(|q| (p, q))) else {
            return PolicyView {
                policy: None,
                cohort: TrafficCohort::Unspecified,
            };
        };
        let cohort = if policy.downstream {
            // The listener splits downstream connections only; upstream connections of the
            // Envoy pod have no cohort.
            match role {
                Role::Server if hash_canary(remote, policy.seed, policy.weight_bps) => {
                    TrafficCohort::Canary
                }
                Role::Server => TrafficCohort::Baseline,
                _ => TrafficCohort::Unspecified,
            }
        } else if pod.is_canary() {
            TrafficCohort::Canary
        } else {
            TrafficCohort::Baseline
        };
        PolicyView {
            policy: Some(policy),
            cohort,
        }
    }

    /// The kernel guard floor of a pod, or `None`. Pods of protected namespaces and static pods
    /// never get one: a mirror pod does not prove whose cgroup it names. A policy guards a pod only
    /// when the pod has the hybrid groups, because the guard would block every connection of a pod
    /// without them. Envoy gets its groups through xDS and not through the webhook.
    pub fn floor(&self, pod: &Pod) -> Option<Floor> {
        if self.protected.contains(&pod.namespace) || pod.annotations.contains_key(MIRROR) {
            return None;
        }
        let policy = self
            .policy_for(pod)
            .filter(|p| p.downstream || pod.is_hybrid_configured())
            .and_then(Policy::floor);
        match (policy, pod.strict_label()) {
            (Some(f), _) => Some(f),
            (None, true) => Some(STRICT_FLOOR),
            (None, false) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cgroup::CgroupOwner;
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::LabelSelectorRequirement;

    fn labels(kv: &[(&str, &str)]) -> BTreeMap<String, String> {
        kv.iter().map(|(k, v)| ((*k).into(), (*v).into())).collect()
    }

    fn pod(ns: &str, name: &str, l: &[(&str, &str)], ip: &str) -> Pod {
        Pod {
            uid: format!("uid-{name}"),
            namespace: ns.into(),
            name: name.into(),
            labels: labels(l),
            ips: vec![ip.parse().unwrap()],
            workload_kind: "Deployment",
            workload_name: name.trim_end_matches("-0").into(),
            ..Default::default()
        }
    }

    fn policy(ns: &str, name: &str, created: &str, app: &str) -> Policy {
        Policy {
            namespace: ns.into(),
            name: name.into(),
            created: created.into(),
            downstream: false,
            selector: Some(LabelSelector {
                match_labels: Some(labels(&[("app", app)])),
                ..Default::default()
            }),
            stage: "HybridCanary".into(),
            rollout_generation: 7,
            seed: 0x1234,
            weight_bps: 500,
            socket_reset: false,
            may_reject: false,
            min_kem_level: 3,
            handshake_cap: 50,
            alert_cap: 5,
        }
    }

    #[test]
    fn selectors_follow_metav1() {
        let l = labels(&[("app", "web"), ("tier", "front")]);
        let req = |k: &str, op: &str, v: &[&str]| LabelSelectorRequirement {
            key: k.into(),
            operator: op.into(),
            values: Some(v.iter().map(|s| (*s).into()).collect()),
        };
        let sel = |e: Vec<LabelSelectorRequirement>| LabelSelector {
            match_expressions: Some(e),
            match_labels: None,
        };
        assert!(
            !selector_matches(&LabelSelector::default(), &l),
            "empty selects nothing"
        );
        assert!(selector_matches(
            &sel(vec![req("app", "In", &["web", "x"])]),
            &l
        ));
        assert!(!selector_matches(
            &sel(vec![req("app", "NotIn", &["web"])]),
            &l
        ));
        assert!(selector_matches(
            &sel(vec![req("nope", "NotIn", &["web"])]),
            &l
        ));
        assert!(selector_matches(&sel(vec![req("tier", "Exists", &[])]), &l));
        assert!(!selector_matches(
            &sel(vec![req("tier", "DoesNotExist", &[])]),
            &l
        ));
        assert!(
            !selector_matches(&sel(vec![req("app", "In", &[])]), &l),
            "In needs values"
        );
        assert!(!selector_matches(&sel(vec![req("app", "Gt", &["1"])]), &l));
    }

    /// Known answers from Go `netip` and xxhash: `test/interop-matrix/cohort-hash`.
    #[test]
    fn cohort_hash_matches_the_go_vectors() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../test/interop-matrix/cohort-hash/vectors.json"
        );
        let f: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let weights: Vec<u32> = serde_json::from_value(f["weights"].clone()).unwrap();
        let vectors = f["vectors"].as_array().unwrap();
        assert!(vectors.len() >= 60);
        for v in vectors {
            let ip: IpAddr = v["addr"].as_str().unwrap().parse().unwrap();
            let seed = u64::from_str_radix(v["seed"].as_str().unwrap(), 16).unwrap();
            assert_eq!(ip_text(ip), v["text"].as_str().unwrap(), "{v}");
            let hash: u64 = v["hash"].as_str().unwrap().parse().unwrap();
            assert_eq!(xxh64(ip_text(ip).as_bytes(), seed), hash, "{v}");
            for (w, want) in weights.iter().zip(v["canary"].as_array().unwrap()) {
                assert_eq!(
                    hash_canary(ip, seed, *w),
                    want.as_bool().unwrap(),
                    "{v} weight {w}"
                );
            }
        }
    }

    #[test]
    fn prefixes_unmap_and_mask() {
        let p = |s: &str| prefix_text(s.parse().unwrap());
        assert_eq!(p("192.0.2.77"), "192.0.2.0/24");
        assert_eq!(p("::ffff:192.0.2.77"), "192.0.2.0/24");
        assert_eq!(p("2001:db8:aa:bb::1"), "2001:db8:aa::/48");
        // The cohort text keeps the mapped form.
        assert_eq!(
            ip_text("::ffff:192.0.2.1".parse().unwrap()),
            "::ffff:192.0.2.1"
        );
    }

    #[test]
    fn attribution_host_ztunnel_and_peers() {
        let mut c = Cluster::new("node-a".into(), &[], "envoy-gateway-system");
        c.put_pod(pod("shop", "web-0", &[("app", "web")], "10.0.0.5"));
        let mut zt = pod(
            "istio-system",
            "ztunnel-x",
            &[("app", "ztunnel")],
            "10.0.0.2",
        );
        zt.workload_kind = "DaemonSet";
        c.put_pod(zt);
        let sa = |s: &str| s.parse::<SocketAddr>().unwrap();
        let owner = |uid: &str| {
            Owner::Pod(CgroupOwner {
                pod_uid: uid.into(),
                container_id: String::new(),
            })
        };

        let Attribution::Local(h) = c.attribute(&Owner::Host, sa("10.9.0.1:22"), sa("1.2.3.4:5"))
        else {
            panic!()
        };
        assert_eq!(
            (h.kind, h.name.as_str(), h.namespace.as_str()),
            ("Host", "node-a", "")
        );

        let Attribution::Local(l) = c.attribute(
            &owner("uid-ztunnel-x"),
            sa("10.0.0.5:15008"),
            sa("10.1.0.9:40000"),
        ) else {
            panic!()
        };
        assert_eq!((l.name.as_str(), l.tunnel), ("web", Tunnel::Hbone));
        let Attribution::Local(l) = c.attribute(
            &owner("uid-ztunnel-x"),
            sa("10.0.0.5:41000"),
            sa("10.1.0.9:15008"),
        ) else {
            panic!()
        };
        assert_eq!((l.name.as_str(), l.tunnel), ("web", Tunnel::Hbone));
        // A control connection from the ztunnel address stays with ztunnel.
        let Attribution::Local(l) = c.attribute(
            &owner("uid-ztunnel-x"),
            sa("10.0.0.2:41000"),
            sa("10.96.0.1:15012"),
        ) else {
            panic!()
        };
        assert_eq!((l.name.as_str(), l.tunnel), ("ztunnel-x", Tunnel::None));
        // The redirected socket of the client pod, and the socket to the server pod with the
        // address of the client.
        for (local, remote) in [
            ("127.0.0.1:15001", "10.0.0.5:41000"),
            ("10.0.0.5:41000", "10.1.0.9:8443"),
            ("10.1.0.9:41000", "10.0.0.5:8443"),
        ] {
            assert_eq!(
                c.attribute(&owner("uid-ztunnel-x"), sa(local), sa(remote)),
                Attribution::Relayed
            );
        }
        assert_eq!(
            c.attribute(
                &owner("uid-ztunnel-x"),
                sa("10.0.0.77:15008"),
                sa("10.1.0.9:40000")
            ),
            Attribution::PodUnknown
        );
        assert_eq!(
            c.attribute(&owner("uid-gone"), sa("10.0.0.5:1"), sa("10.0.0.6:2")),
            Attribution::PodUnknown
        );

        let peer = |c: &Cluster, ip: &str| c.peer(ip.parse().unwrap());
        assert_eq!(peer(&c, "10.0.0.5"), ("shop/web-0".into(), None));
        assert_eq!(peer(&c, "::ffff:10.0.0.5"), ("shop/web-0".into(), None));
        // The pod of another node looks like an external client here; the engine has all pods.
        for remote in ["203.0.113.9", "::ffff:203.0.113.9"] {
            assert_eq!(
                peer(&c, remote),
                (
                    "203.0.113.0/24".into(),
                    Some("203.0.113.9".parse().unwrap())
                )
            );
        }
        assert_eq!(
            c.attribute(&Owner::Unknown, sa("10.0.0.5:1"), sa("10.0.0.6:2")),
            Attribution::PodUnknown
        );

        // A finished pod keeps its identity for the grace period, unless a new pod takes its address.
        let t0 = Instant::now();
        c.retire_pod("uid-web-0", t0);
        c.expire(t0 + POD_GRACE - Duration::from_millis(1));
        assert_eq!(peer(&c, "10.0.0.5").0, "shop/web-0");
        c.put_pod(pod("shop", "next-0", &[], "10.0.0.5"));
        assert_eq!(peer(&c, "10.0.0.5").0, "shop/next-0");
        assert!(
            matches!(c.attribute(&owner("uid-web-0"), sa("10.0.0.5:1"), sa("10.0.0.6:2")), Attribution::Local(l) if l.name == "web")
        );
        c.expire(t0 + POD_GRACE);
        assert_eq!(
            c.attribute(&owner("uid-web-0"), sa("10.0.0.5:1"), sa("10.0.0.6:2")),
            Attribution::PodUnknown
        );
        assert_eq!(peer(&c, "10.0.0.5").0, "shop/next-0");
        // A relist retires the pods that it misses.
        assert!(!c.synced());
        c.set_pods(vec![], t0);
        c.expire(t0 + POD_GRACE);
        assert_eq!(c.pods().count(), 0);
        c.set_policies(vec![]);
        assert!(c.synced());
    }

    #[test]
    fn policy_cohort_and_conflict() {
        let mut c = Cluster::new("n".into(), &[], "envoy-gateway-system");
        let web = pod("shop", "web-0", &[("app", "web")], "10.0.0.5");
        let canary = pod(
            "shop",
            "web-c",
            &[("app", "web"), (COHORT_LABEL, "canary")],
            "10.0.0.6",
        );
        let other_ns = pod("ops", "web-1", &[("app", "web")], "10.0.0.7");
        c.put_policy(policy("shop", "newer", "2026-02-01T00:00:00Z", "web"));
        c.put_policy(policy("shop", "older", "2026-01-01T00:00:00Z", "web"));
        let ip = "198.51.100.1".parse().unwrap();
        let v = c.view(Some(&web), Role::Server, ip);
        assert_eq!(
            (v.policy.map(|p| p.name.as_str()), v.cohort),
            (Some("older"), TrafficCohort::Baseline)
        );
        assert_eq!(
            c.view(Some(&canary), Role::Client, ip).cohort,
            TrafficCohort::Canary
        );
        assert_eq!(c.view(Some(&other_ns), Role::Server, ip).policy, None);
        assert_eq!(
            c.view(None, Role::Server, ip).cohort,
            TrafficCohort::Unspecified
        );

        // DownstreamListenerWeighted: the hash decides server connections in any namespace.
        let mut dlw = policy("shop", "gw", "2025-01-01T00:00:00Z", "envoy");
        dlw.downstream = true;
        dlw.weight_bps = 10_000;
        c.put_policy(dlw.clone());
        let envoy = pod(
            "envoy-gateway-system",
            "envoy-0",
            &[("app", "envoy")],
            "10.0.0.8",
        );
        assert_eq!(
            c.view(Some(&envoy), Role::Server, ip).cohort,
            TrafficCohort::Canary
        );
        assert_eq!(
            c.view(Some(&envoy), Role::Client, ip).cohort,
            TrafficCohort::Unspecified
        );
        dlw.weight_bps = 0;
        c.put_policy(dlw);
        assert_eq!(
            c.view(Some(&envoy), Role::Server, ip).cohort,
            TrafficCohort::Baseline
        );
    }

    /// The cases of `TestSelects` in `internal/agentsync`.
    #[test]
    fn a_policy_selects_only_pods_of_its_owner_or_of_envoy_gateway() {
        let mut c = Cluster::new("n".into(), &[], "gateways");
        for (downstream, ns, want) in [
            (true, "shop", true),
            (true, "gateways", true),
            (true, "attacker", false),
            (true, "envoy-gateway-system", false),
            (false, "shop", true),
            (false, "gateways", false),
        ] {
            let mut p = policy("shop", "p", "2026-01-01T00:00:00Z", "web");
            p.downstream = downstream;
            c.put_policy(p);
            let mut web = pod(ns, "web-0", &[("app", "web")], "10.0.0.5");
            assert_eq!(
                c.policy_for(&web).is_some(),
                want,
                "downstream {downstream}, namespace {ns}"
            );
            web.annotations.insert(MIRROR.into(), "0".into());
            assert!(c.policy_for(&web).is_none(), "mirror pod in {ns}");
        }
    }

    #[test]
    fn floors_follow_stage_mode_label_and_protection() {
        let mut c = Cluster::new("n".into(), &["infra".to_owned()], "gateways");
        let old = pod("shop", "web-0", &[("app", "web")], "10.0.0.5");
        let missed = pod(
            "shop",
            "web-1",
            &[("app", "web"), (COHORT_LABEL, "canary")],
            "10.0.0.6",
        );
        let mut web = missed.clone();
        web.annotations.insert(INJECTED.into(), "3".into());
        assert_eq!(c.floor(&web), None);
        let mut p = policy("shop", "p", "2026-01-01T00:00:00Z", "web");
        p.socket_reset = true;
        c.put_policy(p.clone());
        assert_eq!(c.floor(&web), None, "canary stage");
        for stage in ENFORCED_STAGES {
            p.stage = stage.into();
            c.put_policy(p.clone());
            assert_eq!(c.floor(&web), Some(STRICT_FLOOR), "{stage}");
            assert_eq!(c.floor(&old), None, "{stage}: not restarted yet");
            assert_eq!(c.floor(&missed), None, "{stage}: not injected");
        }
        p.stage = "RolledBack".into();
        c.put_policy(p.clone());
        assert_eq!(c.floor(&web), None);
        p.stage = "HybridEnforced".into();
        p.socket_reset = false;
        c.put_policy(p);
        assert_eq!(c.floor(&web), None, "AuditAndAlert");

        let strict = pod(
            "shop",
            "db-0",
            &[("app", "db"), (RATCHET_STRICT, "true")],
            "10.0.0.9",
        );
        assert_eq!(c.floor(&strict), Some(STRICT_FLOOR));
        for ns in ["kube-system", "istio-system", "infra", "gateways"] {
            let mut s = strict.clone();
            s.namespace = ns.into();
            assert_eq!(c.floor(&s), None, "{ns} is protected");
        }
    }
}
