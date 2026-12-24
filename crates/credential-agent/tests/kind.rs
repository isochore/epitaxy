// SPDX-License-Identifier: Apache-2.0

//! The agent image as a DaemonSet in kind: the kubelet mounts `csi.valence.isochore.github.io` volumes into pods.
//! `make test-agent-kind` creates the cluster, loads the images and runs this test as root,
//! because it reads the volumes through `/proc/<kind node>/root`.

#![cfg(target_os = "linux")]

mod common;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use common::*;
use credential_agent::csi::pb::csi::v1 as csi;
use k8s_openapi::api::authentication::v1::TokenRequest;
use k8s_openapi::api::core::v1::{Pod, ServiceAccount};
use kube::api::{Api, PostParams};
use proto::agility::v1::*;
use serde_json::json;

const NS: &str = "shop";
const POLICY: &str = "web-pqc";

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"))
}

fn run(cmd: &mut Command) -> String {
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "{cmd:?}: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

fn kubectl(args: &[&str]) -> String {
    run(Command::new("kubectl").args(args))
}

/// A pod is Ready when its container started, which can be before its script printed a line.
async fn wait_logs(pod: &str, want: &[&str]) {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let logs = kubectl(&["-n", NS, "logs", pod]);
        if want.iter().all(|w| logs.contains(w)) {
            return;
        }
        assert!(Instant::now() < deadline, "{want:?} not in {logs}");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

fn apply(yaml: &str) {
    use std::io::Write;
    let mut child = Command::new("kubectl")
        .args(["apply", "-f", "-"])
        .stdin(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(yaml.as_bytes())
        .unwrap();
    assert!(child.wait().unwrap().success());
}

fn on_node(node: &str, script: &str) -> String {
    run(Command::new("docker").args(["exec", node, "sh", "-c", script]))
}

fn manifest(name: &str) -> String {
    std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("test")
            .join(name),
    )
    .unwrap()
}

fn volume(root: &Path, uid: &str, name: &str) -> PathBuf {
    root.join(format!(
        "var/lib/kubelet/pods/{uid}/volumes/kubernetes.io~csi/{name}/mount"
    ))
}

/// Reads one payload through `..data`, as a runtime does, and checks that the key belongs to the
/// certificate. Returns the certificate.
fn consistent(dir: &Path) -> Option<String> {
    let data = dir.join(std::fs::read_link(dir.join("..data")).ok()?);
    let (crt, key) = (
        std::fs::read_to_string(data.join("tls.crt")).ok()?,
        std::fs::read_to_string(data.join("tls.key")).ok()?,
    );
    let key = rcgen::KeyPair::from_pem(&key).expect("complete key");
    let spki = rcgen::PublicKeyData::subject_public_key_info(&key);
    let (_, leaf) = x509_parser::pem::parse_x509_pem(crt.as_bytes()).expect("complete certificate");
    assert!(
        leaf.contents.windows(spki.len()).any(|w| w == spki),
        "tls.key does not belong to tls.crt"
    );
    Some(crt)
}

async fn token(sas: &Api<ServiceAccount>, pod: &Pod, audience: &str) -> String {
    let m = &pod.metadata;
    let req: TokenRequest = serde_json::from_value(json!({"spec": {
        "audiences": [audience], "expirationSeconds": 600,
        "boundObjectRef": {"kind": "Pod", "apiVersion": "v1", "name": m.name, "uid": m.uid}}}))
    .unwrap();
    let sa = pod
        .spec
        .as_ref()
        .unwrap()
        .service_account_name
        .clone()
        .unwrap();
    sas.create_subresource::<TokenRequest, TokenRequest>("token", &sa, &PostParams::default(), &req)
        .await
        .unwrap()
        .status
        .unwrap()
        .token
        .unwrap()
}

fn publish(pod: &Pod, kubelet: &str, volume: &str, token: &str) -> csi::NodePublishVolumeRequest {
    let m = &pod.metadata;
    let uid = m.uid.clone().unwrap();
    let ctx = [
        ("csi.storage.k8s.io/ephemeral", "true".to_owned()),
        ("csi.storage.k8s.io/pod.name", m.name.clone().unwrap()),
        ("csi.storage.k8s.io/pod.namespace", NS.to_owned()),
        ("csi.storage.k8s.io/pod.uid", uid.clone()),
        ("csi.storage.k8s.io/serviceAccount.name", "web".to_owned()),
        ("mode", "files".to_owned()),
        ("policy", format!("{NS}/{POLICY}")),
    ];
    csi::NodePublishVolumeRequest {
        volume_id: format!("csi-evil-{volume}"),
        target_path: format!("{kubelet}/pods/{uid}/volumes/kubernetes.io~csi/{volume}/mount"),
        volume_capability: Some(csi::VolumeCapability {
            access_type: Some(csi::volume_capability::AccessType::Mount(Default::default())),
            ..Default::default()
        }),
        volume_context: ctx.into_iter().map(|(k, v)| (k.to_owned(), v)).collect(),
        secrets: [(
            "csi.storage.k8s.io/serviceAccount.tokens".to_owned(),
            json!({"csi.valence.isochore.github.io": {"token": token, "expirationTimestamp": "2099-01-01T00:00:00Z"}}).to_string(),
        )]
        .into(),
        ..Default::default()
    }
}

fn binding(pod: &Pod) -> PodBinding {
    PodBinding {
        pod_uid: pod.metadata.uid.clone().unwrap(),
        cohort: TrafficCohort::Baseline.into(),
        spiffe_id: format!("spiffe://cluster.local/ns/{NS}/sa/web"),
        dns_names: vec![format!("web.{NS}.svc")],
        ..Default::default()
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the kind cluster of make test-agent-kind, as root"]
async fn kubelet_mounts_rotates_and_cleans_up_volumes() {
    let (node, image, busybox) = (env("KIND_NODE"), env("AGENT_IMAGE"), env("BUSYBOX_IMAGE"));
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let kube = kube::Client::try_default().await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let review = proto::channel::Authenticator::new(kube.clone(), "valence-operator");
    let op = FakeOperator::start_with(dir.path(), "0.0.0.0:0", Some(review)).await;
    // A 9 s lifetime renews every 6 s, so the reader sees rotations.
    op.set_lifetime(Duration::from_secs(9));
    let gateway = run(Command::new("docker").args([
        "network",
        "inspect",
        "kind",
        "-f",
        "{{range .IPAM.Config}}{{.Gateway}} {{end}}",
    ]));
    let gateway = gateway
        .split_whitespace()
        .find(|g| !g.contains(':'))
        .expect("IPv4 gateway of the kind network");
    let operator = format!("{gateway}:{}", op.addr.rsplit(':').next().unwrap());

    // Workloads of a failed earlier run go while the old agent can still unmount them.
    kubectl(&[
        "delete",
        "namespace",
        NS,
        "--ignore-not-found",
        "--wait=true",
        "--timeout=180s",
    ]);
    // Fence state of an earlier run stays on the node; this run starts from generation 0.
    on_node(&node, "rm -rf /var/lib/valence/agent/fence");

    // Trust, NodeLocal serving certificate, CSIDriver and DaemonSet.
    let tls_ca = TestCa::new(&rcgen::PKCS_ECDSA_P256_SHA256);
    let (crt, key) = tls_ca.server("valence-credential-agent.valence-system.svc");
    let (crt, key) = (
        write(dir.path(), "agent.crt", &crt),
        write(dir.path(), "agent.key", &key),
    );
    apply(
        &manifest("agent.yaml")
            .replace("image: IMAGE", &format!("image: {image}"))
            .replace("OPERATOR", &operator),
    );
    let _ = kubectl(&[
        "-n",
        "valence-system",
        "delete",
        "configmap/valence-internal-ca",
        "secret/valence-credential-agent-tls",
        "--ignore-not-found",
    ]);
    kubectl(&[
        "-n",
        "valence-system",
        "create",
        "configmap",
        "valence-internal-ca",
        &format!("--from-file=ca.crt={}", op.ca_file.display()),
    ]);
    kubectl(&[
        "-n",
        "valence-system",
        "create",
        "secret",
        "tls",
        "valence-credential-agent-tls",
        &format!("--cert={}", crt.display()),
        &format!("--key={}", key.display()),
    ]);
    apply(
        &std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../config/samples/csidriver.yaml"),
        )
        .unwrap(),
    );
    kubectl(&[
        "-n",
        "valence-system",
        "rollout",
        "status",
        "daemonset/valence-credential-agent",
        "--timeout=180s",
    ]);
    let hello = op.wait_hellos(1).await;
    assert_eq!(hello.node_name, node);

    apply(&manifest("workloads.yaml").replace("BUSYBOX", &busybox));
    let pods: Api<Pod> = Api::namespaced(kube.clone(), NS);
    let web = pods.get("web-0").await.unwrap();
    let gw = pods.get("gw-0").await.unwrap();
    let d = StageDirective {
        policy_namespace: NS.into(),
        policy_name: POLICY.into(),
        generation: 1,
        payload_digest: digest(1),
        stage: MigrationStage::HybridCanary.into(),
        sds_plan: Some(plan((NS, POLICY), CredentialSlot::Classical)),
        ..Default::default()
    };
    op.bindings(NS, POLICY, vec![binding(&web), binding(&gw)])
        .await;
    assert_eq!(op.directive(d.clone()).await.result(), StageResult::Applied);
    kubectl(&[
        "-n",
        NS,
        "wait",
        "pod/web-0",
        "pod/gw-0",
        "--for=condition=Ready",
        "--timeout=180s",
    ]);
    wait_logs(
        "web-0",
        &[
            "/certs/tls.crt 444 2000",
            "/certs/tls.key 440 2000",
            "/certs/ca.crt 444 2000",
        ],
    )
    .await;
    wait_logs("gw-0", &["socket-ok"]).await;

    let pid = run(Command::new("docker").args(["inspect", "-f", "{{.State.Pid}}", &node]));
    let root = PathBuf::from(format!("/proc/{}/root", pid.trim()));
    let (web_uid, gw_uid) = (
        web.metadata.uid.clone().unwrap(),
        gw.metadata.uid.clone().unwrap(),
    );
    let files = volume(&root, &web_uid, "certs");
    let sds = volume(&root, &gw_uid, "sds");
    for (uid, name) in [(&web_uid, "certs"), (&gw_uid, "sds")] {
        let target = format!("/var/lib/kubelet/pods/{uid}/volumes/kubernetes.io~csi/{name}/mount");
        assert_eq!(
            on_node(&node, &format!("findmnt -n -o SOURCE,FSTYPE {target}")).trim(),
            "csi.valence.isochore.github.io tmpfs"
        );
    }
    let baseline = SdsWatch::open(
        &sds.join("sds.sock"),
        &format!("valence/{NS}/{POLICY}/baseline"),
    )
    .await
    .next()
    .await;
    assert_eq!(leaf_alg(&chain(&baseline)), EC_PUBLIC_KEY);

    // Rotations while this process reads in a loop; then the agent crashes mid-flight.
    let read_for = |d: Duration| {
        let files = files.clone();
        tokio::task::spawn_blocking(move || {
            let (mut seen, mut reads, end) = (BTreeSet::new(), 0u64, Instant::now() + d);
            while Instant::now() < end {
                if let Some(c) = consistent(&files) {
                    seen.insert(c);
                    reads += 1;
                }
            }
            (seen, reads)
        })
    };
    let (before, reads) = read_for(Duration::from_secs(14)).await.unwrap();
    assert!(
        before.len() >= 2,
        "{} certificates in {reads} reads",
        before.len()
    );
    let agents: Api<Pod> = Api::namespaced(kube.clone(), "valence-system");
    let restarts = async || -> i32 {
        let lp = kube::api::ListParams::default()
            .labels("app.kubernetes.io/name=valence-credential-agent");
        let pods = agents.list(&lp).await.unwrap();
        pods.items
            .iter()
            .filter(|p| p.metadata.deletion_timestamp.is_none())
            .flat_map(|p| {
                p.status
                    .iter()
                    .flat_map(|s| s.container_statuses.iter().flatten())
            })
            .filter(|c| c.name == "agent")
            .map(|c| c.restart_count)
            .sum()
    };
    let restarts_before = restarts().await;
    // The node image has no pkill. The kernel truncates comm to 15 bytes.
    on_node(
        &node,
        r#"for p in /proc/[0-9]*; do [ "$(cat $p/comm 2>/dev/null)" = valence-credent ] && kill -9 ${p##*/}; done; true"#,
    );
    let reader = read_for(Duration::from_secs(30));
    let hello = op.wait_hellos(2).await;
    assert_eq!(hello.fences.len(), 1);
    // As the operator does after a hello, the fake sends the bindings and the current directive
    // again.
    op.bindings(NS, POLICY, vec![binding(&web), binding(&gw)])
        .await;
    assert_eq!(op.directive(d).await.result(), StageResult::Idempotent);
    let (after, reads) = reader.await.unwrap();
    assert!(
        after.difference(&before).count() >= 2,
        "rotations continue after the restart ({reads} reads)"
    );
    assert_eq!(
        restarts().await,
        restarts_before + 1,
        "the agent container restarted once"
    );
    let logs = kubectl(&["-n", NS, "logs", "web-0"]);
    assert!(
        !logs.contains("BAD"),
        "the reader pod saw a broken file: {logs}"
    );

    // Hostile publish requests through the CSI socket of the deployed agent.
    let sas: Api<ServiceAccount> = Api::namespaced(kube.clone(), NS);
    let far: Pod = serde_json::from_value(json!({
        "metadata": {"name": "far-0", "namespace": NS},
        "spec": {"serviceAccountName": "web", "nodeName": "other-node", "containers": [{"name": "c", "image": busybox}]}}))
    .unwrap();
    let far = pods.create(&PostParams::default(), &far).await.unwrap();
    let mut node_client = csi::node_client::NodeClient::new(
        uds(&root.join("var/lib/kubelet/plugins/csi.valence.isochore.github.io/csi.sock")).await,
    );
    let kubelet = "/var/lib/kubelet";
    let cases = [
        (
            "token of another pod",
            publish(
                &web,
                kubelet,
                "evil1",
                &token(&sas, &gw, "csi.valence.isochore.github.io").await,
            ),
            tonic::Code::PermissionDenied,
        ),
        (
            "token for another audience",
            publish(
                &web,
                kubelet,
                "evil2",
                &token(&sas, &web, "valence-operator").await,
            ),
            tonic::Code::Unauthenticated,
        ),
        (
            "pod on another node",
            publish(
                &far,
                kubelet,
                "evil3",
                &token(&sas, &far, "csi.valence.isochore.github.io").await,
            ),
            tonic::Code::PermissionDenied,
        ),
        (
            "path traversal",
            {
                let mut r = publish(
                    &web,
                    kubelet,
                    "evil4",
                    &token(&sas, &web, "csi.valence.isochore.github.io").await,
                );
                r.target_path = format!(
                    "{kubelet}/pods/{web_uid}/volumes/kubernetes.io~csi/../../../../../etc/mount"
                );
                r
            },
            tonic::Code::InvalidArgument,
        ),
    ];
    for (name, req, code) in cases {
        let target = req.target_path.clone();
        let e = node_client.node_publish_volume(req).await.unwrap_err();
        assert_eq!(e.code(), code, "{name}: {e}");
        assert!(
            on_node(&node, &format!("findmnt -n {target} || true")).is_empty(),
            "{name} mounted {target}"
        );
    }
    pods.delete("far-0", &Default::default()).await.unwrap();
    let _ = far;

    // NodeLocal.Outcomes accepts only the probe ServiceAccount, and only from this node.
    let probe_sas: Api<ServiceAccount> = Api::namespaced(kube.clone(), "valence-system");
    let probe_pods: Api<Pod> = Api::namespaced(kube.clone(), "valence-system");
    let _ = probe_sas
        .create(
            &PostParams::default(),
            &serde_json::from_value(json!({"metadata": {"name": "valence-probe"}})).unwrap(),
        )
        .await;
    let probe_pod = |name: &str, on: &str| -> Pod {
        serde_json::from_value(json!({"metadata": {"name": name},
            "spec": {"serviceAccountName": "valence-probe", "nodeName": on,
                     "containers": [{"name": "c", "image": busybox, "command": ["sleep", "3600"]}]}}))
        .unwrap()
    };
    let here = probe_pods
        .create(
            &PostParams::default(),
            &probe_pod(&format!("probe-here-{}", std::process::id()), &node),
        )
        .await
        .unwrap();
    let away = probe_pods
        .create(
            &PostParams::default(),
            &probe_pod(&format!("probe-away-{}", std::process::id()), "other-node"),
        )
        .await
        .unwrap();
    let ca = write(dir.path(), "agent-ca.crt", &tls_ca.pem);
    let tls = std::sync::Arc::new(proto::channel::client_config(&ca).unwrap());
    // /var/run is an absolute symlink to /run in the node, so the path through /proc/<pid>/root
    // must avoid it.
    let sock = format!("unix:{}", root.join("run/valence/agent.sock").display());
    let outcomes = async |token: String| {
        let file = write(dir.path(), "probe-token", &token);
        let ch = proto::channel::connect(
            &sock,
            "valence-credential-agent.valence-system.svc",
            tls.clone(),
        )
        .await
        .unwrap();
        let mut c = node_local_client::NodeLocalClient::with_interceptor(
            ch,
            proto::channel::TokenFile(file),
        );
        let o = CanaryOutcome {
            policy_namespace: NS.into(),
            policy_name: POLICY.into(),
            rollout_generation: 1,
            remote_addr: vec![10, 0, 0, 1],
            post_sh_abort: true,
            at: None,
        };
        c.outcomes(tokio_stream::iter(vec![o])).await.map(|_| ())
    };
    outcomes(token(&probe_sas, &here, "valence-credential-agent").await)
        .await
        .unwrap();
    for (name, t) in [
        (
            "probe on another node",
            token(&probe_sas, &away, "valence-credential-agent").await,
        ),
        (
            "another ServiceAccount",
            token(&sas, &web, "valence-credential-agent").await,
        ),
    ] {
        assert_eq!(
            outcomes(t).await.unwrap_err().code(),
            tonic::Code::PermissionDenied,
            "{name}"
        );
    }
    let wrong_audience = outcomes(token(&probe_sas, &here, "valence-operator").await)
        .await
        .unwrap_err();
    assert_eq!(wrong_audience.code(), tonic::Code::Unauthenticated);
    for p in [&here, &away] {
        probe_pods
            .delete(p.metadata.name.as_deref().unwrap(), &Default::default())
            .await
            .unwrap();
    }

    // Pod deletion unmounts and removes everything.
    kubectl(&[
        "-n",
        NS,
        "delete",
        "pod",
        "web-0",
        "gw-0",
        "--wait=true",
        "--timeout=120s",
    ]);
    assert_eq!(
        on_node(
            &node,
            "findmnt -n -t tmpfs -S csi.valence.isochore.github.io || true"
        )
        .trim(),
        ""
    );
    assert_eq!(
        on_node(&node, "ls /var/lib/valence/agent/volumes").trim(),
        ""
    );
    for uid in [&web_uid, &gw_uid] {
        assert_eq!(
            on_node(
                &node,
                &format!(
                    "ls /var/lib/kubelet/pods/{uid}/volumes/kubernetes.io~csi 2>/dev/null || true"
                )
            )
            .trim(),
            ""
        );
    }
    // The workloads go first: their volumes need the driver to unmount.
    kubectl(&["delete", "namespace", NS, "--wait=true"]);
    kubectl(&["delete", "namespace", "valence-system", "--wait=true"]);
    on_node(&node, "rm -rf /var/lib/valence/agent");
}
