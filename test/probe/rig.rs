// SPDX-License-Identifier: Apache-2.0

//! A node for the tests that need real sockets: the network namespaces `<name>-s` and
//! `<name>-c`, a kubepods cgroup tree, and the whole probe in this process. The probe sends to
//! an in-process `TelemetryIngest` and `NodeLocal` server. Peers run as processes in the cgroup
//! of a pod, so attribution walks real cgroups. Needs root.

#![allow(dead_code)]

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use probe::cluster::{Cluster, Pod, Policy};
use probe::metrics::Metrics;
use probe::sensor::{self, Config, Outputs};
use probe::uplink::{self, LinkStats};
use proto::agility::v1::{CryptoTelemetryBatch, FlowCryptoSummary};
use tokio::sync::{mpsc, watch};

use crate::peers;

pub const WAIT: Duration = Duration::from_secs(15);
pub type T<R = ()> = Result<R, String>;

#[allow(unused_macros)]
macro_rules! check {
    ($c:expr, $($fmt:tt)*) => {
        if !$c {
            return Err(format!("{}:{}: {}: {}", file!(), line!(), stringify!($c), format!($($fmt)*)));
        }
    };
}
#[allow(unused_imports)]
pub(crate) use check;

pub fn sh(cmd: &str) -> T {
    let st = Command::new("sh")
        .args(["-c", cmd])
        .status()
        .map_err(|e| format!("{cmd}: {e}"))?;
    if st.success() {
        Ok(())
    } else {
        Err(format!("{cmd}: {st}"))
    }
}

/// Polls `f` until it gives a value.
pub fn until<R>(what: &str, timeout: Duration, mut f: impl FnMut() -> Option<R>) -> T<R> {
    let end = Instant::now() + timeout;
    loop {
        if let Some(r) = f() {
            return Ok(r);
        }
        if Instant::now() > end {
            return Err(format!("timed out: {what}"));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A pod of namespace `shop` whose Deployment is `workload`.
pub fn pod(uid: &str, name: &str, workload: &str, ip: &str, labels: &[(&str, &str)]) -> Pod {
    Pod {
        uid: uid.into(),
        namespace: "shop".into(),
        name: name.into(),
        labels: labels
            .iter()
            .map(|(k, v)| ((*k).into(), (*v).into()))
            .collect(),
        ips: ip.parse().into_iter().collect(),
        workload_kind: "Deployment",
        workload_name: workload.into(),
        ..Default::default()
    }
}

pub struct Rig {
    pub dir: tempfile::TempDir,
    pub pki: peers::Pki,
    pub engine: peers::Engine,
    pub agent: peers::Agent,
    pub metrics: Arc<Metrics>,
    pub pins: PathBuf,
    pub stop: Arc<AtomicBool>,
    pub sensor: Option<std::thread::JoinHandle<Result<(), probe::Error>>>,
    pub servers: Vec<Child>,
    rt: tokio::runtime::Runtime,
    name: String,
    root: PathBuf,
    orig_cgroup: String,
}

impl Rig {
    /// Creates the namespaces and the cgroups of `pods`. `links` are the commands that connect the
    /// namespaces. Further namespaces must have a name that starts with `<name>-`.
    pub fn new(name: &str, links: &[String], pods: &[Pod]) -> T<Self> {
        let root = PathBuf::from(format!("/sys/fs/cgroup/epitaxy-test-{name}"));
        let pins = PathBuf::from(format!("/sys/fs/bpf/epitaxy-test-{name}"));
        // State of a run that did not reach its cleanup.
        clean(name, &root, &pins);
        sh(&format!(
            "ip netns add {name}-s && ip netns add {name}-c && ip -n {name}-s link set lo up && ip -n {name}-c link set lo up"
        ))?;
        sh(&links.join(" && "))?;
        let orig_cgroup = fs::read_to_string("/proc/self/cgroup")
            .map_err(|e| e.to_string())?
            .lines()
            .find_map(|l| l.strip_prefix("0::").map(str::to_owned))
            .ok_or("no cgroup v2")?;
        let probe_cg = root.join("probe");
        let dirs = pods.iter().map(|p| cgroup(&root, &p.uid));
        for d in dirs.chain([probe_cg.clone()]) {
            fs::create_dir_all(&d).map_err(|e| format!("{}: {e}", d.display()))?;
        }
        fs::write(probe_cg.join("cgroup.procs"), "0")
            .map_err(|e| format!("join probe cgroup: {e}"))?;
        let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
        // Peers that drop root read their certificates here.
        fs::set_permissions(
            dir.path(),
            std::os::unix::fs::PermissionsExt::from_mode(0o755),
        )
        .map_err(|e| e.to_string())?;
        Ok(Self {
            pki: peers::Pki::new(dir.path()),
            dir,
            engine: peers::Engine::default(),
            agent: peers::Agent::default(),
            metrics: Arc::new(Metrics::new("node-a".into())),
            pins,
            stop: Arc::new(AtomicBool::new(false)),
            sensor: None,
            servers: Vec::new(),
            rt: tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .map_err(|e| e.to_string())?,
            name: name.into(),
            root,
            orig_cgroup,
        })
    }

    /// Starts the engine and agent servers and the sensor of node `node-a`.
    pub fn start_probe(&mut self, pods: Vec<Pod>, policies: Vec<Policy>, max_prefixes: usize) -> T {
        let engine_addr: SocketAddr = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
            l.local_addr().map_err(|e| e.to_string())?
        };
        self.rt.block_on(self.engine.serve(&self.pki, engine_addr));
        let sock = self.dir.path().join("agent.sock");
        self.rt.block_on(self.agent.serve(&self.pki, &sock));
        let mut cl = Cluster::new("node-a".into(), &[], "envoy-gateway-system");
        cl.set_pods(pods, Instant::now());
        cl.set_policies(policies);
        let (batches, batch_rx) = mpsc::channel(4);
        let (outcomes, out_rx) = mpsc::channel(1024);
        let (engine, agent) = (
            Arc::new(LinkStats::default()),
            Arc::new(LinkStats::default()),
        );
        let ep = |address: String, name| self.pki.endpoint(address, name);
        self.rt.spawn(uplink::telemetry(
            ep(engine_addr.to_string(), peers::ENGINE_NAME),
            batch_rx,
            engine.clone(),
        ));
        self.rt.spawn(uplink::outcomes(
            ep(format!("unix:{}", sock.display()), peers::AGENT_NAME),
            out_rx,
            agent.clone(),
        ));
        let cfg = Config {
            node: "node-a".into(),
            probe: probe::Options {
                cgroup: self.root.clone(),
                pin_root: self.pins.clone(),
                skip_own_cgroup: true,
            },
            cgroup_root: self.root.clone(),
            max_prefixes,
        };
        let out = Outputs {
            batches,
            outcomes,
            engine,
            agent,
        };
        let (stop, metrics) = (self.stop.clone(), self.metrics.clone());
        let (ready_tx, mut ready) = watch::channel(false);
        self.sensor = Some(std::thread::spawn(move || {
            sensor::run(cfg, Arc::new(RwLock::new(cl)), metrics, out, stop, ready_tx)
        }));
        self.rt
            .block_on(async {
                tokio::time::timeout(Duration::from_secs(20), ready.wait_for(|r| *r))
                    .await
                    .map(|r| r.map(|_| ()))
            })
            .map_err(|_| "the sensor did not start".to_owned())?
            .map_err(|_| "the sensor stopped".to_owned())
    }

    /// Ends the sensor and detaches its programs, which stay pinned after the end of a probe.
    pub fn stop_probe(&mut self) -> T {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(s) = self.sensor.take() {
            s.join()
                .map_err(|_| "the sensor panicked")?
                .map_err(|e| e.to_string())?;
        }
        fs::remove_dir_all(&self.pins).map_err(|e| e.to_string())?;
        self.stop = Arc::new(AtomicBool::new(false));
        Ok(())
    }

    /// A command that runs `argv` in namespace `<name>-<side>` and in the cgroup of pod `uid`.
    pub fn command(&self, uid: &str, side: &str, argv: &[&str]) -> Command {
        let mut c = Command::new("sh");
        c.args([
            "-c",
            r#"echo $$ > "$1/cgroup.procs" && shift && exec ip netns exec "$@""#,
            "sh",
        ])
        .arg(cgroup(&self.root, uid))
        .arg(format!("{}-{side}", self.name))
        .args(argv)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
        c
    }

    pub fn spawn(&self, uid: &str, side: &str, argv: &[&str]) -> T<Child> {
        self.command(uid, side, argv)
            .spawn()
            .map_err(|e| format!("{argv:?}: {e}"))
    }

    /// Runs a peer to its end; a peer that hangs fails after 30 s.
    pub fn run(&self, uid: &str, side: &str, argv: &[&str]) -> T<String> {
        let argv = [&["timeout", "30"], argv].concat();
        let out = self
            .command(uid, side, &argv)
            .output()
            .map_err(|e| e.to_string())?;
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        if out.status.success() {
            Ok(text)
        } else {
            Err(format!("{argv:?}: {}: {text}", out.status))
        }
    }

    /// Waits for a listener in the server namespace; `proto` is `-t` or `-u`.
    pub fn wait_listen(&self, port: u16, proto: &str) -> T {
        let ns = format!("{}-s", self.name);
        until(
            &format!("a listener on {proto} port {port}"),
            Duration::from_secs(20),
            || {
                let out = Command::new("ip")
                    .args(["netns", "exec", &ns, "ss", "-Hln", proto])
                    .args(["sport", "=", &format!(":{port}")])
                    .output()
                    .ok()?;
                (!out.stdout.is_empty()).then_some(())
            },
        )
    }

    pub fn batches(&self) -> Vec<CryptoTelemetryBatch> {
        self.engine.batches.lock().unwrap().clone()
    }

    pub fn flows(&self) -> Vec<FlowCryptoSummary> {
        self.batches().into_iter().flat_map(|b| b.flows).collect()
    }

    /// Waits until the flows that match `f` satisfy `done`, and returns them.
    pub fn wait(
        &self,
        what: &str,
        f: impl Fn(&FlowCryptoSummary) -> bool,
        done: impl Fn(&[FlowCryptoSummary]) -> bool,
    ) -> T<Vec<FlowCryptoSummary>> {
        let end = Instant::now() + WAIT;
        loop {
            let got: Vec<_> = self.flows().into_iter().filter(&f).collect();
            if done(&got) {
                return Ok(got);
            }
            if Instant::now() > end {
                return Err(format!("{what}: timed out with {}", brief(&got)));
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        for c in &mut self.servers {
            let _ = c.kill();
            let _ = c.wait();
        }
        self.stop.store(true, Ordering::Relaxed);
        if let Some(s) = self.sensor.take() {
            let _ = s.join();
        }
        let _ = fs::write(
            format!("/sys/fs/cgroup{}/cgroup.procs", self.orig_cgroup),
            "0",
        );
        clean(&self.name, &self.root, &self.pins);
    }
}

fn clean(name: &str, root: &Path, pins: &Path) {
    let _ = fs::write(root.join("cgroup.kill"), "1");
    let _ = fs::remove_dir_all(pins);
    let _ = sh(&format!(
        "for n in $(ip netns list | cut -d' ' -f1 | grep '^{name}-'); do ip netns del $n; done"
    ));
    let _ = until("cgroups are empty", Duration::from_secs(5), || {
        let _ = sh(&format!(
            "[ ! -d {0} ] || find {0} -depth -type d -exec rmdir {{}} \\; 2>/dev/null",
            root.display()
        ));
        (!root.exists()).then_some(())
    });
}

/// The container cgroup of pod `uid`.
pub fn cgroup(root: &Path, uid: &str) -> PathBuf {
    let u = uid.replace('-', "_");
    root.join(format!(
        "kubepods.slice/kubepods-besteffort.slice/kubepods-besteffort-pod{u}.slice/cri-containerd-app.scope"
    ))
}

pub fn sum(fs: &[FlowCryptoSummary], f: impl Fn(&FlowCryptoSummary) -> u64) -> u64 {
    fs.iter().map(f).sum()
}

/// Handshakes with a known outcome.
pub fn handshakes(f: &FlowCryptoSummary) -> u64 {
    f.handshake_success_count
        + f.abort_client_alert_count
        + f.abort_server_alert_count
        + f.abort_close_count
}

/// One line per flow, for the message of a failed check.
pub fn brief(fs: &[FlowCryptoSummary]) -> String {
    fs.iter().fold(String::new(), |acc, f| {
        format!(
            "{acc}\n  {} {:?} {:?} peer {} version {:#06x} group {:#06x}: ok {} client-alert {} server-alert {} close {} unknown {} post-sh {} retrans {} resumed {} hrr {} mss {} alerts {:?}",
            f.workload_name, f.role(), f.transport(), f.peer_identity, f.tls_version, f.named_group,
            f.handshake_success_count, f.abort_client_alert_count, f.abort_server_alert_count,
            f.abort_close_count, f.outcome_unknown_count, f.post_sh_abort_count,
            f.handshake_retrans_count, f.psk_resumed_count, f.hello_retry_count,
            f.min_observed_mss_bytes, f.alert_counts_by_desc,
        )
    })
}
