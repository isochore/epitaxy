// SPDX-License-Identifier: Apache-2.0

//! The probe image as a DaemonSet in kind, with the credential agent on the node:
//! privileges, attribution of real pods under the kubelet cgroup layout, cohort by
//! label and by hash, `strict_cgroups` from a policy and from a pod label, and the
//! local fuse. `make test-probe-kind` creates the cluster, loads the images and runs it.

#![cfg(target_os = "linux")]

#[path = "peers.rs"]
mod peers;

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::process::Command;
use std::time::{Duration, Instant};

use probe::cluster::hash_canary;
use proto::agility::v1::*;
use serde_json::{Value, json};

const NS: &str = "probe-e2e";
const SEED: u64 = 0x5eed_0000_0000_0042;
/// CAP_NET_ADMIN (12) and CAP_BPF (39).
const CAPS: u64 = 1 << 12 | 1 << 39;
const WAIT: Duration = Duration::from_secs(60);

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"))
}

fn run(cmd: &mut Command) -> Result<String, String> {
    let out = cmd.output().map_err(|e| format!("{cmd:?}: {e}"))?;
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    if out.status.success() {
        Ok(text)
    } else {
        Err(format!(
            "{cmd:?}: {text}{}",
            String::from_utf8_lossy(&out.stderr)
        ))
    }
}

fn kubectl(args: &[&str]) -> String {
    run(Command::new("kubectl").args(args)).unwrap()
}

fn apply(yaml: &str) {
    use std::io::Write;
    let mut c = Command::new("kubectl")
        .args(["apply", "-f", "-"])
        .stdin(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    c.stdin.take().unwrap().write_all(yaml.as_bytes()).unwrap();
    assert!(c.wait().unwrap().success(), "kubectl apply");
}

fn on_node(script: &str) -> String {
    run(Command::new("docker").args(["exec", &env("KIND_NODE"), "sh", "-c", script])).unwrap()
}

fn manifest(path: &str) -> String {
    std::fs::read_to_string(format!("{}/{path}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

fn pod_json(ns: &str, name: &str) -> Value {
    serde_json::from_str(&kubectl(&["-n", ns, "get", "pod", name, "-o", "json"])).unwrap()
}

fn pod_ips(name: &str) -> Vec<IpAddr> {
    pod_json(NS, name)["status"]["podIPs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["ip"].as_str().unwrap().parse().unwrap())
        .collect()
}

fn server(name: &str, labels: Value) {
    apply(
        &json!({"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": name, "namespace": NS},
          "spec": {"replicas": 1, "selector": {"matchLabels": {"app": name}},
            "template": {"metadata": {"labels": labels, "annotations": {"valence.isochore.github.io/injected": "1"}},
              "spec": {"containers": [{"name": "s", "image": env("PROBE_PEER_IMAGE"), "imagePullPolicy": "Never",
                "args": ["-mode", "tls-server", "-addr", ":8443", "-cert", "/tls/tls.crt", "-key", "/tls/tls.key"],
                "volumeMounts": [{"name": "tls", "mountPath": "/tls"}]}],
                "volumes": [{"name": "tls", "secret": {"secretName": "peer-tls"}}]}}}})
        .to_string(),
    );
}

/// Runs the Go TLS client once in a new pod and returns its `ok` and `fail` counts.
fn client(name: &str, host_network: bool, args: &[&str]) -> (u64, u64) {
    let mut a = vec!["-mode", "tls-client"];
    a.extend_from_slice(args);
    let _ = kubectl(&[
        "-n",
        NS,
        "delete",
        "pod",
        name,
        "--ignore-not-found",
        "--wait=true",
    ]);
    apply(
        &json!({"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name, "namespace": NS, "labels": {"role": "client"}},
          "spec": {"restartPolicy": "Never", "hostNetwork": host_network,
            "containers": [{"name": "c", "image": env("PROBE_PEER_IMAGE"), "imagePullPolicy": "Never", "args": a,
              "volumeMounts": [{"name": "ca", "mountPath": "/ca"}]}],
            "volumes": [{"name": "ca", "configMap": {"name": "peer-ca"}}]}})
        .to_string(),
    );
    let end = Instant::now() + WAIT;
    loop {
        let phase = pod_json(NS, name)["status"]["phase"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        if phase == "Succeeded" || phase == "Failed" {
            break;
        }
        assert!(Instant::now() < end, "client {name} did not finish");
        std::thread::sleep(Duration::from_millis(250));
    }
    let logs = kubectl(&["-n", NS, "logs", name]);
    let line = logs
        .lines()
        .find(|l| l.starts_with("ok "))
        .unwrap_or_else(|| panic!("{name}: {logs}"));
    let v: Vec<u64> = line
        .split_whitespace()
        .filter_map(|w| w.parse().ok())
        .collect();
    (v[0], v[1])
}

fn target(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => format!("{v4}:8443"),
        IpAddr::V6(v6) => format!("[{v6}]:8443"),
    }
}

fn policy(name: &str, mode: &str, downgrade: &str, app: &str) {
    apply(
        &json!({"apiVersion": "valence.isochore.github.io/v1alpha1", "kind": "CryptoMigrationPolicy",
          "metadata": {"name": name, "namespace": NS},
          "spec": {"workloadSelector": {"matchLabels": {"app": app}},
            "targetProfile": {"targetSignatureAlgorithm": "ML-DSA-65"},
            "rolloutStrategy": {"executionMode": mode, "callerPrefixHandshakeCap": 20, "callerPrefixAlertCap": 3},
            "downgradeProtection": {"mode": downgrade}}})
        .to_string(),
    );
}

fn status(name: &str, stage: &str, generation: u64, weight_bps: u32, app: &str) {
    let s = json!({"status": {"currentStage": stage, "rolloutGeneration": generation,
        "cohortHash": {"seed": format!("{SEED:016x}"), "weightBps": weight_bps},
        "targetPodSelector": {"matchLabels": {"app": app}}}});
    kubectl(&[
        "-n",
        NS,
        "patch",
        "cryptomigrationpolicy",
        name,
        "--subresource=status",
        "--type=merge",
        "-p",
        &s.to_string(),
    ]);
}

struct Probe {
    engine: peers::Engine,
}

impl Probe {
    fn flows(&self) -> Vec<FlowCryptoSummary> {
        let b = self.engine.batches.lock().unwrap();
        b.iter().flat_map(|b| b.flows.clone()).collect()
    }

    async fn wait(
        &self,
        what: &str,
        f: impl Fn(&FlowCryptoSummary) -> bool,
        done: impl Fn(&[FlowCryptoSummary]) -> bool,
    ) -> Vec<FlowCryptoSummary> {
        let end = Instant::now() + WAIT;
        loop {
            let got: Vec<_> = self.flows().into_iter().filter(&f).collect();
            if done(&got) {
                return got;
            }
            assert!(Instant::now() < end, "{what}: timed out with {got:#?}");
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }
}

async fn wait_until(what: &str, f: impl Fn() -> bool) {
    let end = Instant::now() + WAIT;
    while !f() {
        assert!(Instant::now() < end, "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

fn sum(f: &[FlowCryptoSummary], g: impl Fn(&FlowCryptoSummary) -> u64) -> u64 {
    f.iter().map(g).sum()
}

/// `/proc/<pid>/status` of the probe process on the node.
fn probe_status() -> BTreeMap<String, String> {
    let pid = on_node(
        "for p in /proc/[0-9]*; do [ \"$(cat $p/comm 2>/dev/null)\" = valence-probe ] && basename $p; done; true",
    );
    let pid = pid
        .lines()
        .next()
        .expect("a probe process on the node")
        .to_owned();
    let text = on_node(&format!(
        "cat /proc/{pid}/status; echo NsPid: $(readlink /proc/{pid}/ns/pid) $(readlink /proc/1/ns/pid)"
    ));
    text.lines()
        .filter_map(|l| {
            l.split_once(':')
                .map(|(k, v)| (k.to_owned(), v.trim().to_owned()))
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the kind cluster of make test-probe-kind"]
async fn probe_daemonset_on_a_kind_node() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let dir = tempfile::tempdir().unwrap();
    let pki = peers::Pki::new(dir.path());
    let gateway = run(Command::new("docker").args([
        "network",
        "inspect",
        "kind",
        "-f",
        "{{range .IPAM.Config}}{{.Gateway}} {{end}}",
    ]))
    .unwrap()
    .split_whitespace()
    .find(|g| !g.contains(':'))
    .expect("IPv4 gateway of the kind network")
    .to_owned();
    let engine = peers::Engine::default();
    let l = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
    let port = l.local_addr().unwrap().port();
    drop(l);
    engine
        .serve(&pki, format!("0.0.0.0:{port}").parse().unwrap())
        .await;
    let op = peers::Operator::default();
    let op_addr = format!(
        "{gateway}:{}",
        op.serve(&pki, "0.0.0.0:0".parse().unwrap()).await
    );
    let probe = Probe { engine };

    let _ = kubectl(&[
        "delete",
        "namespace",
        NS,
        "--ignore-not-found",
        "--wait=true",
        "--timeout=180s",
    ]);
    kubectl(&["create", "namespace", NS]);
    // Fence state of an earlier run stays on the node; this run starts from generation 0.
    kubectl(&[
        "-n",
        "valence-system",
        "delete",
        "daemonset",
        "valence-credential-agent",
        "--ignore-not-found",
        "--cascade=foreground",
    ]);
    on_node("rm -rf /var/lib/valence/agent/fence");
    apply(
        &manifest("../credential-agent/test/agent.yaml")
            .replace("image: IMAGE", &format!("image: {}", env("AGENT_IMAGE")))
            .replace("OPERATOR", &op_addr),
    );
    for (kind, name, args) in [
        (
            "configmap",
            "valence-internal-ca",
            vec![format!("--from-file=ca.crt={}", pki.ca.display())],
        ),
        (
            "secret",
            "valence-credential-agent-tls",
            vec![
                "tls".into(),
                format!("--cert={}", pki.cert.display()),
                format!("--key={}", pki.key.display()),
            ],
        ),
    ] {
        let _ = kubectl(&[
            "-n",
            "valence-system",
            "delete",
            kind,
            name,
            "--ignore-not-found",
        ]);
        let mut a: Vec<&str> = vec!["-n", "valence-system", "create", kind];
        let rest: Vec<&str> = args.iter().map(String::as_str).collect();
        if kind == "secret" {
            a.extend([rest[0], name]);
            a.extend(&rest[1..]);
        } else {
            a.push(name);
            a.extend(&rest);
        }
        kubectl(&a);
    }
    apply(&manifest("../../config/samples/csidriver.yaml"));
    kubectl(&[
        "-n",
        "valence-system",
        "rollout",
        "status",
        "daemonset/valence-credential-agent",
        "--timeout=180s",
    ]);
    wait_until("agent hello", || {
        op.inbox
            .lock()
            .unwrap()
            .iter()
            .any(|m| matches!(m.msg, Some(agent_message::Msg::Hello(_))))
    })
    .await;

    let ds = manifest("test/probe.yaml")
        .replace("image: IMAGE", &format!("image: {}", env("PROBE_IMAGE")))
        .replace("ENGINE", &format!("{gateway}:{port}"));
    kubectl(&[
        "-n",
        "valence-system",
        "delete",
        "daemonset",
        "valence-probe",
        "--ignore-not-found",
        "--wait=true",
    ]);
    kubectl(&[
        "-n",
        "valence-system",
        "wait",
        "--for=delete",
        "pod",
        "-l",
        "app.kubernetes.io/name=valence-probe",
        "--timeout=120s",
    ]);
    apply(&ds);
    kubectl(&[
        "-n",
        "valence-system",
        "rollout",
        "status",
        "daemonset/valence-probe",
        "--timeout=180s",
    ]);
    let st = probe_status();
    let caps = u64::from_str_radix(&st["CapEff"], 16).unwrap();
    assert_eq!(caps, CAPS, "exactly CAP_BPF and CAP_NET_ADMIN");
    assert_eq!(st["CapPrm"], st["CapEff"]);
    assert_eq!(st["Seccomp"], "2", "a seccomp filter");
    assert_eq!(st["NoNewPrivs"], "1");
    let ns = st["NsPid"].split_whitespace().collect::<Vec<_>>();
    assert_ne!(ns[0], ns[1], "no hostPID");
    let probe_pod: Value = serde_json::from_str(&kubectl(&[
        "-n",
        "valence-system",
        "get",
        "pods",
        "-l",
        "app.kubernetes.io/name=valence-probe",
        "-o",
        "json",
    ]))
    .unwrap();
    let pp = &probe_pod["items"][0];
    assert_ne!(
        pp["status"]["podIP"], pp["status"]["hostIP"],
        "no hostNetwork"
    );
    println!(
        "probe: CapEff {caps:#x}, Seccomp {}, NoNewPrivs {}",
        st["Seccomp"], st["NoNewPrivs"]
    );

    // Workloads and policies.
    kubectl(&[
        "-n",
        NS,
        "create",
        "configmap",
        "peer-ca",
        &format!("--from-file=ca.crt={}", pki.ca.display()),
    ]);
    let (crt, key) = pki.server("peer", &["server.test"]);
    kubectl(&[
        "-n",
        NS,
        "create",
        "secret",
        "tls",
        "peer-tls",
        &format!("--cert={crt}"),
        &format!("--key={key}"),
    ]);
    policy("web-pqc", "ReplicaCanary", "AuditAndAlert", "web");
    policy(
        "gw-pqc",
        "DownstreamListenerWeighted",
        "AuditAndAlert",
        "gw",
    );
    policy("db-pqc", "ReplicaCanary", "SocketReset", "db");
    status("web-pqc", "HybridCanary", 1, 0, "web");
    status("gw-pqc", "HybridCanary", 2, 5000, "gw");
    status("db-pqc", "HybridEnforced", 3, 10000, "db");
    server(
        "web",
        json!({"app": "web", "valence.isochore.github.io/cohort": "canary"}),
    );
    server("gw", json!({"app": "gw"}));
    server(
        "db",
        json!({"app": "db", "valence.isochore.github.io/cohort": "canary"}),
    );
    server(
        "vault",
        json!({"app": "vault", "valence.isochore.github.io/ratchet-strict": "true"}),
    );
    kubectl(&[
        "-n",
        NS,
        "wait",
        "pod",
        "-l",
        "app in (web,gw,db,vault)",
        "--for=condition=Ready",
        "--timeout=180s",
    ]);
    let ip = |app: &str| -> Vec<IpAddr> {
        let name = kubectl(&[
            "-n",
            NS,
            "get",
            "pod",
            "-l",
            &format!("app={app}"),
            "-o",
            "jsonpath={.items[0].metadata.name}",
        ]);
        pod_ips(&name)
    };
    let (web, gw, db, vault) = (ip("web"), ip("gw"), ip("db"), ip("vault"));

    // Attribution and cohort by label.
    let (ok, _) = client(
        "c-attr",
        false,
        &["-addr", &target(web[0]), "-ca", "/ca/ca.crt"],
    );
    assert_eq!(ok, 1);
    let s = probe
        .wait(
            "attributed server flow",
            |f| {
                f.workload_name == "web"
                    && f.role == Role::Server as i32
                    && f.peer_identity == format!("{NS}/c-attr")
            },
            |f| sum(f, |x| x.handshake_success_count) >= 1,
        )
        .await;
    let f = &s[0];
    assert_eq!(
        (f.workload_namespace.as_str(), f.workload_kind.as_str()),
        (NS, "Deployment")
    );
    assert_eq!(
        (
            f.policy_namespace.as_str(),
            f.policy_name.as_str(),
            f.rollout_generation
        ),
        (NS, "web-pqc", 1)
    );
    assert_eq!(
        (f.cohort, f.named_group, f.group_class),
        (TrafficCohort::Canary as i32, 0x11ec, 2)
    );
    let c = probe
        .wait(
            "client flow",
            |f| f.workload_name == "c-attr" && f.role == Role::Client as i32,
            |f| !f.is_empty(),
        )
        .await;
    assert_eq!(c[0].workload_kind, "Pod");
    assert!(
        c[0].peer_identity.starts_with(&format!("{NS}/web-")),
        "{:?}",
        c[0]
    );
    let batches = probe.engine.batches.lock().unwrap().clone();
    assert!(
        batches
            .iter()
            .all(|b| b.kernel_guard_self_test == KernelGuardSelfTest::Passed as i32)
    );
    assert!(batches.iter().all(|b| b.node_name == env("KIND_NODE")));

    // Cohort by hash: the IPv4 and the IPv6 address of each client. The listener is dual-stack.
    let mut want: BTreeMap<String, BTreeSet<i32>> = BTreeMap::new();
    for i in 0..6 {
        let name = format!("c-hash-{i}");
        // Each run is a new pod, with new addresses; it connects with one family.
        for dst in [gw[0], gw[1]] {
            client(&name, false, &["-addr", &target(dst), "-ca", "/ca/ca.crt"]);
            let src = pod_ips(&name)
                .into_iter()
                .find(|ip| ip.is_ipv4() == dst.is_ipv4())
                .unwrap();
            let canary = hash_canary(src, SEED, 5000);
            want.entry(format!("{NS}/{name}"))
                .or_default()
                .insert(if canary {
                    TrafficCohort::Canary
                } else {
                    TrafficCohort::Baseline
                } as i32);
        }
    }
    let got = probe
        .wait(
            "hash cohorts",
            |f| f.workload_name == "gw" && f.role == Role::Server as i32,
            |f| {
                let mut g: BTreeMap<String, BTreeSet<i32>> = BTreeMap::new();
                for x in f {
                    g.entry(x.peer_identity.clone())
                        .or_default()
                        .insert(x.cohort);
                }
                want.iter().all(|(k, v)| g.get(k) == Some(v))
            },
        )
        .await;
    let cohorts: BTreeSet<i32> = got.iter().map(|f| f.cohort).collect();
    println!("hash cohorts per client: {want:?}");
    assert!(
        got.iter()
            .all(|f| f.policy_name == "gw-pqc" && f.rollout_generation == 2)
    );
    assert!(!cohorts.is_empty());

    // strict_cgroups from a policy in an enforced stage with SocketReset.
    let (ok, fail) = client(
        "c-db-classical",
        false,
        &["-addr", &target(db[0]), "-ca", "/ca/ca.crt", "-classical"],
    );
    assert_eq!((ok, fail), (0, 1), "the guard blocks a classical client");
    let (ok, _) = client(
        "c-db-hybrid",
        false,
        &["-addr", &target(db[0]), "-ca", "/ca/ca.crt"],
    );
    assert_eq!(ok, 1, "a hybrid client passes");
    probe
        .wait(
            "blocked",
            |f| f.workload_name == "db" && f.role == Role::Server as i32,
            |f| sum(f, |x| x.guard_blocked_count) >= 1,
        )
        .await;
    // The floor follows the policy: a canary stage removes it.
    status("db-pqc", "HybridCanary", 4, 0, "db");
    let end = Instant::now() + WAIT;
    loop {
        if client(
            "c-db-after",
            false,
            &["-addr", &target(db[0]), "-ca", "/ca/ca.crt", "-classical"],
        )
        .0 == 1
        {
            break;
        }
        assert!(
            Instant::now() < end,
            "the floor stayed after the stage change"
        );
    }
    // ... and from the pod label.
    let (ok, fail) = client(
        "c-vault",
        false,
        &[
            "-addr",
            &target(vault[0]),
            "-ca",
            "/ca/ca.crt",
            "-classical",
        ],
    );
    assert_eq!(
        (ok, fail),
        (0, 1),
        "the ratchet-strict label blocks a classical client"
    );

    // The local fuse: canary outcomes reach the agent, which trips on failures from three
    // prefixes and reports to the operator.
    let d = StageDirective {
        policy_namespace: NS.into(),
        policy_name: "web-pqc".into(),
        generation: 1,
        payload_digest: vec![1; 32],
        stage: MigrationStage::HybridCanary.into(),
        fuse: Some(FuseParameters {
            distinct_prefixes: 3,
            window: Some(prost_types::Duration {
                seconds: 120,
                nanos: 0,
            }),
            min_failure_ratio_bps: 2000,
        }),
        ..Default::default()
    };
    op.send(operator_message::Msg::StageDirective(d)).await;
    wait_until("stage ack", || {
        op.inbox.lock().unwrap().iter().any(|m| matches!(&m.msg, Some(agent_message::Msg::StageAck(a)) if a.generation == 1 && a.result() == StageResult::Applied))
    })
    .await;
    for (i, src) in ["192.0.2.10", "198.51.100.10", "203.0.113.10"]
        .iter()
        .enumerate()
    {
        on_node(&format!("ip addr replace {src}/32 dev lo"));
        // No trust: the client rejects the server certificate after the ServerHello.
        let args = ["-addr", &target(web[0]), "-src", src, "-count", "2"];
        assert_eq!(client(&format!("c-fuse-{i}"), true, &args), (0, 2), "{src}");
    }
    wait_until("fuse trip", || {
        op.inbox
            .lock()
            .unwrap()
            .iter()
            .any(|m| matches!(m.msg, Some(agent_message::Msg::FuseTripped(_))))
    })
    .await;
    let tripped = op
        .inbox
        .lock()
        .unwrap()
        .iter()
        .find_map(|m| match &m.msg {
            Some(agent_message::Msg::FuseTripped(t)) => Some(t.clone()),
            _ => None,
        })
        .unwrap();
    println!("fuse tripped: {tripped:?}");
    assert_eq!(
        (tripped.policy_name.as_str(), tripped.generation),
        ("web-pqc", 1)
    );
    assert!(tripped.distinct_failed_prefixes >= 3);

    // Metrics on 9090.
    let metrics = on_node(&format!(
        "wget -qO- http://{}:9090/metrics || curl -s http://{}:9090/metrics",
        pp["status"]["podIP"].as_str().unwrap(),
        pp["status"]["podIP"].as_str().unwrap()
    ));
    for m in [
        "valence_tls_handshakes_total",
        "valence_security_downgrade_anomalies_total",
        "valence_tls_path_mss_bytes_bucket",
    ] {
        assert!(metrics.contains(m), "{m} missing");
    }
    let _ = kubectl(&["delete", "namespace", NS, "--wait=false"]);
}
