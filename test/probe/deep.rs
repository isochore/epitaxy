// SPDX-License-Identifier: Apache-2.0

//! Deep discovery against real TLS libraries and hostile volumes. `crates/probe/test/deep.sh`
//! builds the peers and the certificates and runs this as root.

#![cfg(target_os = "linux")]

use std::collections::{BTreeSet, HashSet};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use probe::certfiles::{MAX_ENTRIES, Root, Scanner, Stats};
use probe::elf::Elf;
use probe::inventory::Assembler;
use probe::uprobes::{Record, Uprobes};
use proto::agility::v1::CertificateUse;
use wire::x509::from_pem;

fn work(name: &str) -> String {
    let dir = std::env::var("EPITAXY_WORK").expect("run crates/probe/test/deep.sh");
    format!("{dir}/{name}")
}

fn fingerprints(pem: &str) -> Vec<Vec<u8>> {
    from_pem(&std::fs::read(work(pem)).unwrap())
        .into_iter()
        .map(|c| c.unwrap().sha256.to_vec())
        .collect()
}

/// A process that ends with the test.
struct Peer(Child);

impl Peer {
    fn start(cmd: &mut Command) -> Self {
        // One process group per peer, so a server that forks ends with its children.
        Self(
            cmd.stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .process_group(0)
                .spawn()
                .unwrap(),
        )
    }

    fn pid(&self) -> i32 {
        self.0.id() as i32
    }

    fn signal(&self, s: &str) {
        let ok = Command::new("kill")
            .args([s, &self.pid().to_string()])
            .status()
            .unwrap();
        assert!(ok.success());
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        let _ = Command::new("kill")
            .args(["-9", "--", &format!("-{}", self.0.id())])
            .status();
        let _ = self.0.wait();
    }
}

fn wait_port(port: u16) {
    let end = Instant::now() + Duration::from_secs(20);
    while std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(Instant::now() < end, "nothing listens on {port}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn openssl_server(port: u16, chain: &str) -> Peer {
    let p = Peer::start(Command::new("openssl").args([
        "s_server",
        "-tls1_3",
        "-quiet",
        "-accept",
        &port.to_string(),
        "-cert",
        &work(&format!("{chain}-leaf.crt")),
        "-key",
        &work(&format!("{chain}-leaf.key")),
        "-cert_chain",
        &work(&format!("{chain}-issuers.crt")),
        "-www",
    ]));
    wait_port(port);
    p
}

/// One full handshake with the server on `port` from a client that nothing tracks.
fn handshake(port: u16) -> bool {
    let out = Command::new("openssl")
        .args([
            "s_client",
            "-tls1_3",
            "-connect",
            &format!("127.0.0.1:{port}"),
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).contains("TLSv1.3")
}

struct Watch {
    u: Uprobes,
    a: Assembler,
}

type Found = (CertificateUse, Vec<Vec<u8>>);

impl Watch {
    fn new() -> Self {
        Self {
            u: Uprobes::load().unwrap(),
            a: Assembler::default(),
        }
    }

    fn track(&mut self, pids: &[i32]) {
        self.u
            .track(&HashSet::from_iter(pids.iter().copied()), Instant::now());
    }

    /// The longest chain of each leaf until nothing arrives for 300 ms.
    fn found(&mut self) -> Vec<Found> {
        let mut out: Vec<Found> = Vec::new();
        loop {
            let mut r = Vec::new();
            self.u.poll(Duration::from_millis(300), &mut r).unwrap();
            if r.is_empty() {
                break;
            }
            for r in r {
                let f = match r {
                    Record::Certificate {
                        task,
                        kind,
                        index,
                        der,
                        ..
                    } => self.a.push(task, kind, index, &der, Instant::now()),
                    Record::Server { task, .. } => self.a.confirm(task),
                };
                let Some((u, chain)) = f else { continue };
                let chain: Vec<_> = chain.into_iter().map(|c| c.sha256_fingerprint).collect();
                match out.iter_mut().find(|(v, c)| *v == u && c[0] == chain[0]) {
                    Some(f) if f.1.len() < chain.len() => f.1 = chain,
                    Some(_) => {}
                    None => out.push((u, chain)),
                }
            }
        }
        out
    }

    fn state(&self, library: &str) -> Option<&'static str> {
        self.u
            .libraries()
            .keys()
            .find(|(l, _)| *l == library)
            .map(|(_, s)| *s)
    }
}

const OWN: CertificateUse = CertificateUse::Own;
const PEER: CertificateUse = CertificateUse::Peer;

#[test]
#[ignore = "needs root and deep.sh"]
fn openssl_shared_library() {
    for chain in ["ec", "mldsa"] {
        let want = fingerprints(&format!("{chain}-chain.crt"));
        let (port, mut w) = (port(), Watch::new());
        let server = openssl_server(port, chain);
        w.track(&[server.pid()]);
        assert_eq!(w.state("openssl"), Some("attached"));
        assert!(handshake(port));
        assert_eq!(w.found(), [(OWN, want.clone())], "{chain} server");
        // A certificate that user space has already costs no copy.
        assert!(handshake(port));
        assert_eq!(w.found(), []);
        assert_eq!(w.a.invalid + w.u.invalid, 0);
    }
}

/// Accepts one connection, lets the test track the client that waits in its handshake, and then
/// forwards to the server.
fn after_track(port: u16, listener: std::net::TcpListener, track: impl FnOnce()) {
    let (client, _) = listener.accept().unwrap();
    track();
    let server = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    for (mut from, mut to) in [
        (client.try_clone().unwrap(), server.try_clone().unwrap()),
        (server, client),
    ] {
        std::thread::spawn(move || std::io::copy(&mut from, &mut to));
    }
}

/// A container on the host network that ends with the test.
struct Container(String);

impl Container {
    fn run(args: &[&str]) -> Self {
        let out = Command::new("docker")
            .args(["run", "-d", "--rm", "--network=host"])
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        Self(String::from_utf8(out.stdout).unwrap().trim().to_owned())
    }

    fn pid(&self) -> i32 {
        let args = ["inspect", "-f", "{{.State.Pid}}", &self.0];
        let out = Command::new("docker").args(args).output().unwrap();
        String::from_utf8(out.stdout)
            .unwrap()
            .trim()
            .parse()
            .unwrap()
    }
}

impl Drop for Container {
    fn drop(&mut self) {
        let _ = Command::new("docker").args(["rm", "-f", &self.0]).output();
    }
}

#[test]
#[ignore = "needs root and deep.sh"]
fn openssl_client_sees_the_server_chain() {
    let want = fingerprints("ec-chain.crt");
    // Node.js links OpenSSL statically and exports its functions.
    let node = std::env::var("EPITAXY_NODE_IMAGE").unwrap();
    for library in ["shared", "static"] {
        // s_server serves one connection at a time.
        let port = port();
        let _server = openssl_server(port, "ec");
        let mut w = Watch::new();
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let at = l.local_addr().unwrap().port();
        let to = format!("127.0.0.1:{at}");
        let (mut process, mut container) = (None, None);
        if library == "shared" {
            let args = ["s_client", "-tls1_3", "-connect", &to];
            process = Some(Peer::start(Command::new("openssl").args(args)));
        } else {
            let js = format!("require('tls').connect({{port:{at},rejectUnauthorized:false}})");
            container = Some(Container::run(&[&node, "node", "-e", &js]));
        }
        after_track(port, l, || {
            let pid = process.as_ref().map(Peer::pid);
            w.track(&[pid.unwrap_or_else(|| container.as_ref().unwrap().pid())]);
        });
        assert_eq!(w.state("openssl"), Some("attached"), "{library}");
        std::thread::sleep(Duration::from_secs(1));
        assert_eq!(
            w.found(),
            [(PEER, want.clone())],
            "{library} {:?}",
            w.u.counters()
        );
        drop((process.take(), container.take()));
        println!("openssl {library}: the client reports the server chain");
    }
}

/// nginx on 127.0.0.1 with a certificate chain of the tests.
fn nginx(image: &str, port: u16, chain: &str) -> Container {
    let conf = work("nginx.conf");
    std::fs::write(
        &conf,
        format!(
            "events {{}}\nhttp {{ access_log off; server {{ listen 127.0.0.1:{port} ssl; \
             ssl_protocols TLSv1.3;\nssl_certificate /w/{chain}-chain.crt; \
             ssl_certificate_key /w/{chain}-leaf.key; }} }}\n"
        ),
    )
    .unwrap();
    let volume = format!("{}:/w:ro", work(""));
    let config = format!("{conf}:/etc/nginx/nginx.conf:ro");
    Container::run(&["-v", &volume, "-v", &config, image])
}

/// nginx as shipped: stripped libraries in an overlay file system, and worker processes that
/// the master forks. Only the master is tracked, as for a server that forks per connection.
#[test]
#[ignore = "needs root and deep.sh"]
fn nginx_workers_report_their_chain() {
    let want = fingerprints("mldsa-chain.crt");
    for image in std::env::var("EPITAXY_NGINX_IMAGES").unwrap().split(' ') {
        let port = port();
        let c = nginx(image, port, "mldsa");
        wait_port(port);
        let mut w = Watch::new();
        w.track(&[c.pid()]);
        assert_eq!(w.state("openssl"), Some("attached"), "{image}");
        assert!(handshake(port));
        assert_eq!(w.found(), [(OWN, want.clone())], "{image}");
        println!("{image}: a worker reports the ML-DSA-87 chain");
    }
}

fn go_or_rustls(binary: &str, library: &str, own: bool, attached: bool) {
    let want = fingerprints("ec-chain.crt");
    let (chain, key) = (work("ec-chain.crt"), work("ec-leaf.key"));
    let (port, mut w) = (port(), Watch::new());
    let addr = format!("127.0.0.1:{port}");
    let (server, client): (Vec<&str>, Vec<String>) = if library == "go" {
        (
            vec![
                "-mode",
                "tls-server",
                "-addr",
                &addr,
                "-cert",
                &chain,
                "-key",
                &key,
            ],
            [
                "-mode",
                "tls-client",
                "-addr",
                &addr,
                "-ca",
                &work("ec-root.crt"),
                "-rate",
                "10",
                "-duration",
                "3s",
            ]
            .map(Into::into)
            .into(),
        )
    } else {
        (
            vec!["server", &addr, &chain, &key],
            ["client", &addr, &work("ec-root.crt"), "3000"]
                .map(Into::into)
                .into(),
        )
    };
    let server = Peer::start(Command::new(work(binary)).args(server));
    wait_port(port);
    let client = Peer::start(Command::new(work(binary)).args(client));
    w.track(&[server.pid(), client.pid()]);
    let state = if attached {
        "attached"
    } else {
        "not_instrumentable"
    };
    assert_eq!(w.state(library), Some(state), "{binary}");
    std::thread::sleep(Duration::from_secs(1));
    let mut found = w.found();
    found.sort_by_key(|f| f.0 as i32);
    let mut expect = Vec::new();
    if own && attached {
        expect.push((OWN, want.clone()));
    }
    if attached {
        expect.push((PEER, want));
    }
    assert_eq!(found, expect, "{binary}");
    assert_eq!(w.a.invalid + w.u.invalid, 0, "{binary}");
    println!("{binary}: {library} {state}, {} chains", found.len());
}

#[test]
#[ignore = "needs root and deep.sh"]
fn go_as_built_and_stripped() {
    for b in [
        "go-peer",
        "go-peer-stripped",
        "go-peer-pie",
        "go-peer-external",
    ] {
        go_or_rustls(b, "go", true, true);
    }
}

#[test]
#[ignore = "needs root and deep.sh"]
fn go_function_table_agrees_with_the_symbols() {
    let names = [
        "crypto/tls.selectSignatureScheme",
        "crypto/tls.(*Conn).verifyServerCertificate",
    ];
    for arch in ["amd64", "arm64"] {
        let file = std::fs::File::open(work(&format!("go-peer-{arch}"))).unwrap();
        let elf = Elf::open(&file).unwrap();
        let mut want = elf
            .functions(".symtab", |n| names.iter().any(|w| n == w.as_bytes()))
            .unwrap();
        want.sort_by_key(|(n, _)| names.iter().position(|w| w == n));
        assert_eq!(want.len(), 2, "{arch}");
        let file = std::fs::File::open(work(&format!("go-peer-{arch}-stripped"))).unwrap();
        let elf = Elf::open(&file).unwrap();
        assert!(elf.functions(".symtab", |_| true).unwrap().is_empty());
        let table = elf.go().unwrap().unwrap();
        let got = elf.go_functions(&table, &names).unwrap();
        let want: Vec<_> = want.into_iter().map(|(_, o)| Some(o)).collect();
        assert_eq!(got, want, "{arch}");
    }
}

/// Every truncation and many corruptions of a real file give a result or an error.
#[test]
#[ignore = "needs root and deep.sh"]
fn corrupt_binaries_do_not_stop_the_reader() {
    let good = std::fs::read(work("go-peer-arm64-stripped")).unwrap();
    let path = work("corrupt");
    let mut x = 0x2545_f491_4f6c_dd1d_u64;
    let headers = [0..64usize, 64..1024, good.len() - 4096..good.len()];
    for i in 0..300 {
        let mut b = good.clone();
        for _ in 0..4 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let r = &headers[i % headers.len()];
            let at = r.start + x as usize % r.len();
            b[at] = (x >> 32) as u8;
        }
        if i % 5 == 0 {
            b.truncate(x as usize % good.len());
        }
        std::fs::write(&path, &b).unwrap();
        let file = std::fs::File::open(&path).unwrap();
        let Ok(elf) = Elf::open(&file) else { continue };
        let _ = elf.functions(".dynsym", |_| true);
        let _ = elf.rodata_contains([b"no such text"]);
        if let Ok(Some(t)) = elf.go() {
            let _ = elf.go_functions(&t, &["crypto/tls.selectSignatureScheme"]);
        }
    }
}

#[test]
#[ignore = "needs root and deep.sh"]
fn rustls_needs_its_symbols() {
    go_or_rustls("rustls-peer", "rustls", false, true);
    go_or_rustls("rustls-peer-stripped", "rustls", false, false);
}

#[test]
#[ignore = "needs root and deep.sh"]
fn envoy_is_reported_and_not_instrumented() {
    let image = std::env::var("EPITAXY_ENVOY_IMAGE").unwrap();
    let out = Command::new("docker")
        .args(["create", &image])
        .output()
        .unwrap();
    let id = String::from_utf8(out.stdout).unwrap().trim().to_owned();
    let envoy = PathBuf::from(work("envoy"));
    let from = format!("{id}:/usr/local/bin/envoy");
    assert!(
        Command::new("docker")
            .args(["cp", &from])
            .arg(&envoy)
            .status()
            .unwrap()
            .success()
    );
    let _ = Command::new("docker").args(["rm", &id]).output();
    let p = Peer::start(Command::new(&envoy).args(["--config-yaml", "{}"]));
    let mut w = Watch::new();
    let t = Instant::now();
    w.track(&[p.pid()]);
    println!(
        "envoy: classified in {:?}, {:?}",
        t.elapsed(),
        w.u.libraries()
    );
    assert_eq!(w.state("boringssl"), Some("not_instrumentable"));
    assert_eq!(w.state("rustls"), Some("not_instrumentable"));
}

#[test]
#[ignore = "needs root and deep.sh"]
fn targets_that_stop_exit_and_upgrade_stay_alive() {
    let port = port();
    let mut w = Watch::new();
    let (chain, key) = (work("ec-chain.crt"), work("ec-leaf.key"));
    let addr = format!("127.0.0.1:{port}");
    let args = [
        "-mode",
        "tls-server",
        "-addr",
        &addr,
        "-cert",
        &chain,
        "-key",
        &key,
    ];
    let binary = work("go-upgrade");
    std::fs::copy(work("go-peer-stripped"), &binary).unwrap();
    let mut server = Peer::start(Command::new(&binary).args(args));
    wait_port(port);
    w.track(&[server.pid()]);
    assert_eq!(w.state("go"), Some("attached"));

    // Stopped under load, and the uprobes go while it is stopped.
    let load = std::thread::spawn(move || (0..40).filter(|_| handshake(port)).count());
    for _ in 0..10 {
        server.signal("-STOP");
        w.track(&[]);
        assert_eq!(w.state("go"), None, "no process, no uprobe");
        w.track(&[server.pid()]);
        server.signal("-CONT");
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(load.join().unwrap(), 40, "every handshake completed");
    assert!(server.0.try_wait().unwrap().is_none(), "the server runs");
    assert_eq!(w.found(), [(OWN, fingerprints("ec-chain.crt"))]);

    // An upgrade replaces the file. The running process keeps the old one and its uprobes.
    std::fs::rename(work("go-peer-pie"), work("go-next")).unwrap();
    std::fs::copy(work("go-next"), work("go-peer-pie")).unwrap();
    std::fs::rename(work("go-next"), &binary).unwrap();
    assert!(handshake(port));
    drop(server);
    let server = Peer::start(Command::new(&binary).args(args));
    wait_port(port);
    w.track(&[server.pid()]);
    assert_eq!(
        w.u.libraries().values().sum::<u64>(),
        1,
        "only the new file"
    );
    assert!(handshake(port));
    assert!(Path::new(&format!("/proc/{}", server.pid())).exists());
}

/// A container whose `/vol` holds what `script` makes of it. `/w` has the test certificates and
/// is not a volume that the scan looks at.
fn hostile(script: &str) -> Container {
    let volume = format!("{}:/w:ro", work(""));
    let c = Container::run(&[
        "-v",
        &volume,
        "--tmpfs",
        "/vol:exec",
        "--tmpfs",
        "/other",
        "busybox:1.38.0",
        "sleep",
        "600",
    ]);
    c.exec(script);
    c
}

impl Container {
    fn exec(&self, script: &str) {
        let args = ["exec", &self.0, "sh", "-ec", script];
        let out = Command::new("docker").args(args).output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// The leaves that a scan of the mounts finds, and what it met.
    fn scan(&self, s: &mut Scanner, mounts: &[&str]) -> (BTreeSet<Vec<u8>>, Stats) {
        let root = Root::of(self.pid()).unwrap().expect("a local root");
        let mounts: Vec<String> = mounts.iter().map(|m| (*m).into()).collect();
        let t = Instant::now();
        let chains = s.scan(&self.0, &root, &mounts);
        assert!(
            t.elapsed() < Duration::from_secs(2),
            "the scan took {:?}",
            t.elapsed()
        );
        let leaves = chains.iter().map(|c| c[0].sha256_fingerprint.clone());
        (leaves.collect(), s.take_stats())
    }
}

fn leaf(pem: &str) -> Vec<u8> {
    fingerprints(pem).remove(0)
}

#[test]
#[ignore = "needs root and deep.sh"]
fn volumes_as_the_kubelet_writes_them() {
    let c = hostile(
        "cd /vol; mkdir ..1 ..1/sub; cp /w/ec-chain.crt ..1/tls.crt; cp /w/ec-leaf.key ..1/tls.key
         cp /w/ec-root.crt ..1/ca.crt; cp /w/mldsa-chain.crt ..1/sub/web.pem; echo x >..1/token
         ln -s ..1 ..data; for f in tls.crt tls.key ca.crt sub token; do ln -s ..data/$f $f; done",
    );
    let mut s = Scanner::default();
    let both = BTreeSet::from([leaf("ec-chain.crt"), leaf("mldsa-chain.crt")]);
    let (found, stats) = c.scan(&mut s, &["/vol", "/missing"]);
    assert_eq!(found, both, "the leaves, and not the CA file");
    assert_eq!(
        stats,
        Stats {
            read: 2,
            ..Default::default()
        },
        "no key and no token"
    );
    let (found, stats) = c.scan(&mut s, &["/vol"]);
    assert_eq!(
        (found, stats),
        (both, Stats::default()),
        "nothing changed, nothing is read"
    );

    // A rotation switches the link to a new directory.
    c.exec("cd /vol; mkdir ..2; cp /w/mldsa-leaf.crt ..2/tls.crt; ln -s ..2 ..tmp; mv -T ..tmp ..data; rm -r ..1");
    let (found, _) = c.scan(&mut s, &["/vol"]);
    assert_eq!(found, BTreeSet::from([leaf("mldsa-leaf.crt")]));

    // One file as a subPath mount, and DER.
    c.exec("cd /vol; sed 's/-----.*//' /w/ec-leaf.crt | tr -d '\\n' | base64 -d >one.der");
    let (found, _) = c.scan(&mut s, &["/vol/one.der"]);
    assert_eq!(found, BTreeSet::from([leaf("ec-leaf.crt")]));
}

#[test]
#[ignore = "needs root and deep.sh"]
fn a_key_next_to_the_certificate_is_wiped() {
    let c = hostile("cat /w/ec-leaf.key /w/ec-chain.crt >/vol/site.pem");
    let (found, _) = c.scan(&mut Scanner::default(), &["/vol"]);
    assert_eq!(found, BTreeSet::from([leaf("ec-chain.crt")]));
    let key = std::fs::read(work("ec-leaf.key")).unwrap();
    // The needle is reversed, so the search does not find itself.
    let mut needle: Vec<u8> = key.split(|b| *b == b'\n').nth(1).unwrap()[8..56].to_vec();
    needle.reverse();
    assert!(
        memory_has(&needle),
        "the search finds a key that is in memory"
    );
    drop(zeroize::Zeroizing::new(key));
    assert!(!memory_has(&needle), "key material stays in memory");
}

/// Whether the writable memory of this process holds the reversed needle.
fn memory_has(needle: &[u8]) -> bool {
    let mem = std::fs::File::open("/proc/self/mem").unwrap();
    use std::os::unix::fs::FileExt;
    for line in std::fs::read_to_string("/proc/self/maps").unwrap().lines() {
        let (range, rest) = line.split_once(' ').unwrap();
        if !rest.starts_with("rw") {
            continue;
        }
        let (a, b) = range.split_once('-').unwrap();
        let hex = |s| u64::from_str_radix(s, 16).unwrap();
        let mut buf = vec![0; (hex(b) - hex(a)) as usize];
        if mem.read_exact_at(&mut buf, hex(a)).is_ok() {
            let hit = buf
                .windows(needle.len())
                .any(|w| w.iter().eq(needle.iter().rev()));
            if hit {
                return true;
            }
        }
    }
    false
}

#[test]
#[ignore = "needs root and deep.sh"]
fn hostile_volumes_give_nothing_and_cost_little() {
    let outside = "/etc/epitaxy-deep-test.crt";
    std::fs::copy(work("mldsa-leaf.crt"), outside).unwrap();
    let c = hostile(&format!(
        "cp /w/ec-leaf.crt /etc/inside.crt; cd /vol
         ln -s {outside} host.crt; ln -s /etc/inside.crt root.crt; ln -s ../etc/inside.crt up.crt
         ln -s /proc/1/root/etc/inside.crt magic.crt; ln -s /proc/self/exe exe.crt
         mkfifo fifo.crt; mknod dev.crt c 1 5; ln -s loop.crt loop.crt; ln -s . again
         dd if=/dev/zero of=huge.crt bs=1 count=0 seek=8G 2>/dev/null
         printf -- '-----BEGIN CERTIFICATE-----\\nAAAA\\n-----END CERTIFICATE-----\\n' >broken.crt
         d=.; for i in 1 2 3 4 5 6 7 8; do d=$d/d; mkdir $d; done; cp /w/ec-leaf.crt $d/deep.crt",
    ));
    let (found, stats) = c.scan(&mut Scanner::default(), &["/vol"]);
    println!("hostile volume: {stats:?}");
    assert_eq!(found, BTreeSet::new());
    assert_eq!(
        (stats.read, stats.too_large),
        (1, 1),
        "only broken.crt is read"
    );
    assert!(stats.refused >= 7, "{stats:?}");

    // The mount path itself is a link: it stays inside the container root.
    c.exec(&format!(
        "rmdir /other 2>/dev/null || true; ln -s / /link; ln -s {outside} /tls.crt"
    ));
    let (found, stats) = c.scan(
        &mut Scanner::default(),
        &["/tls.crt", "/proc", "/sys", "../../../etc"],
    );
    assert_eq!(
        found,
        BTreeSet::from([leaf("ec-leaf.crt")]),
        "the /etc of the container"
    );
    assert_eq!(stats.filesystem, 2, "proc and sysfs");

    // A directory with more entries than the scan reads.
    c.exec("mkdir /vol/many; cd /vol/many; seq 1 20000 | sed 's/$/.crt/' | xargs touch");
    let (_, stats) = c.scan(&mut Scanner::default(), &["/vol/many"]);
    assert_eq!(stats.limit as usize, 1 + MAX_ENTRIES - 64, "{stats:?}");
    std::fs::remove_file(outside).unwrap();
}

/// The container swaps a certificate file for a link to a file outside the volume, as fast as it
/// can, while the scan runs.
#[test]
#[ignore = "needs root and deep.sh"]
fn a_swapped_link_never_leaves_the_volume() {
    let c = hostile(
        "cp /w/ec-leaf.crt /etc/secret.crt; cp /w/mldsa-leaf.crt /vol/good; cd /vol; ln good tls.crt",
    );
    let args = [
        "exec",
        "-d",
        &c.0,
        "sh",
        "-c",
        "cd /vol; while :; do ln -s /etc/secret.crt a; mv a tls.crt; ln good b; mv b tls.crt; done",
    ];
    assert!(
        Command::new("docker")
            .args(args)
            .status()
            .unwrap()
            .success()
    );
    let (mut good, mut refused, mut scans) = (0, 0, 0);
    let end = Instant::now() + Duration::from_secs(5);
    while Instant::now() < end {
        let (found, stats) = c.scan(&mut Scanner::default(), &["/vol"]);
        assert!(
            !found.contains(&leaf("ec-leaf.crt")),
            "the scan followed the link"
        );
        good += found.len();
        refused += stats.refused;
        scans += 1;
    }
    println!("{scans} scans during the swap: {good} certificates, {refused} refused links");
    assert!(good > 0 && refused > 0, "the race did not happen");
}

/// CPU time of a process and its children in seconds.
fn cpu(pid: i32) -> f64 {
    let ticks = |pid: &str| -> f64 {
        let s = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
        let rest = s.rsplit_once(')').map_or("", |r| r.1);
        let f: Vec<f64> = rest
            .split_whitespace()
            .filter_map(|v| v.parse().ok())
            .collect();
        // The state is not a number: utime and stime are fields 14 and 15 of the whole line.
        f.get(10).copied().unwrap_or(0.0) + f.get(11).copied().unwrap_or(0.0)
    };
    let children = format!("/proc/{pid}/task/{pid}/children");
    let children = std::fs::read_to_string(children).unwrap_or_default();
    let all = children.split_whitespace().map(ticks).sum::<f64>() + ticks(&pid.to_string());
    all / 100.0
}

/// The CPU time per handshake of a server with and without the uprobes, in turns, so a slow
/// change of the machine affects both. `deep.sh overhead` runs it; the machine must be quiet.
#[test]
#[ignore = "a measurement: deep.sh overhead"]
fn overhead() {
    let rate = std::env::var("EPITAXY_RATE").unwrap_or_else(|_| "500".into());
    let nginx_image = std::env::var("EPITAXY_NGINX_IMAGES").unwrap();
    let nginx_image = nginx_image.split(' ').next().unwrap();
    for library in ["go", "openssl"] {
        let port = port();
        let addr = format!("127.0.0.1:{port}");
        let (mut peer, mut container) = (None, None);
        if library == "go" {
            let (chain, key) = (work("ec-chain.crt"), work("ec-leaf.key"));
            let args = [
                "-mode",
                "tls-server",
                "-addr",
                &addr,
                "-cert",
                &chain,
                "-key",
                &key,
            ];
            peer = Some(Peer::start(
                Command::new(work("go-peer-stripped")).args(args),
            ));
        } else {
            container = Some(nginx(nginx_image, port, "ec"));
        }
        wait_port(port);
        let pid = peer
            .as_ref()
            .map_or_else(|| container.as_ref().unwrap().pid(), Peer::pid);
        let mut w = Watch::new();
        let mut cost = [Vec::new(), Vec::new()];
        for round in 0..12 {
            let on = round % 2;
            w.track(if on == 1 {
                std::slice::from_ref(&pid)
            } else {
                &[]
            });
            let before = cpu(pid);
            let alpn = if library == "go" {
                "epitaxy-test"
            } else {
                "http/1.1"
            };
            let out = Command::new(work("go-peer"))
                .args([
                    "-mode",
                    "tls-client",
                    "-insecure",
                    "-alpn",
                    alpn,
                    "-addr",
                    &addr,
                ])
                .args(["-rate", &rate, "-duration", "5s"])
                .output()
                .unwrap();
            let line = String::from_utf8_lossy(&out.stdout).into_owned();
            let ok: f64 = line.split_whitespace().nth(1).unwrap().parse().unwrap();
            assert!(line.trim().ends_with("fail 0"), "{line}");
            cost[on].push((cpu(pid) - before) / ok * 1e6);
            w.found();
        }
        let median = |v: &mut Vec<f64>| {
            v.sort_by(f64::total_cmp);
            (v[v.len() / 2 - 1] + v[v.len() / 2]) / 2.0
        };
        let [off, on] = &mut cost;
        let spread = |v: &[f64]| format!("{:.0} to {:.0}", v[0], v[v.len() - 1]);
        let (a, b) = (median(off), median(on));
        println!(
            "RESULT server_cpu_{library} {{\"handshakes_per_second\":{rate},\"without_us\":{a:.0},\
             \"without_range_us\":\"{}\",\"with_us\":{b:.0},\"with_range_us\":\"{}\"}}",
            spread(off),
            spread(on)
        );
        println!(
            "{library}: {rate} handshakes/s, server CPU per handshake {a:.0} us ({}) without, \
             {b:.0} us ({}) with uprobes, {:+.1}%",
            spread(off),
            spread(on),
            (b - a) / a * 100.0
        );
    }
}
