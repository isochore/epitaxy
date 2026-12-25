// SPDX-License-Identifier: Apache-2.0

//! Integration tests with real sockets: two network
//! namespaces joined by veth, all peers in one test cgroup, the probe attached
//! to that cgroup. The peers are rustls with aws-lc-rs (in-process) and the
//! OpenSSL 3.5 command line tools. The tests need root; run them with
//! `make test-bpf`. An argument filters by name. With EPITAXY_FLIGHTS=<dir>
//! the rustls and OpenSSL tests record their byte streams there for the fuzz
//! harness in test/bpf/fuzz_tls.c.

#![allow(unsafe_code)]

use libbpf_rs::{MapCore, MapFlags, MapHandle};
use probe::abi::{self, ConnSummary, Counter, Flag, Outcome};
use probe::{Counters, Event, Events, Options, Probe};
use rustls::crypto::{CryptoProvider, SupportedKxGroup, aws_lc_rs as aws};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, Ordering};
use std::thread;
use std::time::{Duration, Instant};

const NS_S: &str = "epitaxy-bpf-a";
const NS_C: &str = "epitaxy-bpf-b";
const IF_S: &str = "vpk0";
const IF_C: &str = "vpk1";
const ADDR_S: &str = "10.231.0.1";
const ADDR6_S: &str = "fd00:231::1";
const CGROUP: &str = "/sys/fs/cgroup/epitaxy-test-bpf";
const PINS: &str = "/sys/fs/bpf/epitaxy-test-bpf";

type T = Result<(), String>;

macro_rules! check {
    ($c:expr) => {
        if !$c {
            return Err(format!(
                "{}:{}: check failed: {}",
                file!(),
                line!(),
                stringify!($c)
            ));
        }
    };
}

macro_rules! eq {
    ($a:expr, $b:expr) => {{
        let (a, b) = (&$a, &$b);
        if a != b {
            return Err(format!(
                "{}:{}: {} = {:?}, want {:?}",
                file!(),
                line!(),
                stringify!($a),
                a,
                b
            ));
        }
    }};
}

fn sh(cmd: &str) -> Result<(), String> {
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

fn out(x: Outcome) -> u8 {
    x.0 as u8
}

/// One HTTP/1.0 request: the OpenSSL `-www` server answers it and closes.
const REQUEST: &[u8] = b"GET / HTTP/1.0\r\n\r\n";
/// Bounds every peer read, so a broken case fails and does not hang.
const IO_TIMEOUT: Duration = Duration::from_secs(10);

static PORT: AtomicU16 = AtomicU16::new(21000);

fn port() -> u16 {
    PORT.fetch_add(1, Ordering::Relaxed)
}

// ---------------------------------------------------------------- environment

struct Env {
    probe: Option<Probe>,
    events: Events,
    seen: Vec<Event>,
    certs: PathBuf,
    flights: Option<PathBuf>,
    orig_cgroup: String,
}

fn enter_ns(ns: &str) {
    let f = File::open(format!("/run/netns/{ns}")).expect("open netns");
    // SAFETY: setns on the calling thread with a valid namespace fd.
    let r = unsafe { libc::setns(f.as_raw_fd(), libc::CLONE_NEWNET) };
    assert_eq!(r, 0, "setns {ns}: {}", io::Error::last_os_error());
}

/// Runs f on a new thread inside a network namespace. Its sockets and child processes live there.
fn in_ns<R: Send + 'static>(
    ns: &'static str,
    f: impl FnOnce() -> R + Send + 'static,
) -> thread::JoinHandle<R> {
    thread::spawn(move || {
        enter_ns(ns);
        f()
    })
}

impl Env {
    fn new() -> Result<Self, String> {
        let _ = sh(&format!(
            "ip netns del {NS_S} 2>/dev/null; ip netns del {NS_C} 2>/dev/null"
        ));
        let _ = fs::remove_dir_all(PINS);
        for cmd in [
            format!("ip netns add {NS_S}"),
            format!("ip netns add {NS_C}"),
            format!("ip link add {IF_S} netns {NS_S} type veth peer name {IF_C} netns {NS_C}"),
            format!("ip -n {NS_S} addr add {ADDR_S}/24 dev {IF_S}"),
            format!("ip -n {NS_C} addr add 10.231.0.2/24 dev {IF_C}"),
            format!("ip -n {NS_S} -6 addr add {ADDR6_S}/64 dev {IF_S} nodad"),
            format!("ip -n {NS_C} -6 addr add fd00:231::2/64 dev {IF_C} nodad"),
            format!("ip -n {NS_S} link set lo up"),
            format!("ip -n {NS_C} link set lo up"),
            format!("ip -n {NS_S} link set {IF_S} up"),
            format!("ip -n {NS_C} link set {IF_C} up"),
            // Cookie-less TCP Fast Open for the listener test.
            format!("ip netns exec {NS_S} sysctl -qw net.ipv4.tcp_fastopen=519"),
            format!("ip netns exec {NS_C} sysctl -qw net.ipv4.tcp_fastopen=519"),
        ] {
            sh(&cmd)?;
        }
        let orig_cgroup = fs::read_to_string("/proc/self/cgroup")
            .map_err(|e| e.to_string())?
            .lines()
            .find_map(|l| l.strip_prefix("0::").map(str::to_owned))
            .ok_or("no cgroup v2")?;
        fs::create_dir_all(CGROUP).map_err(|e| format!("{CGROUP}: {e}"))?;
        fs::write(format!("{CGROUP}/cgroup.procs"), "0")
            .map_err(|e| format!("join cgroup: {e}"))?;
        let certs = std::env::temp_dir().join("epitaxy-test-bpf");
        make_certs(&certs)?;
        let probe = Probe::load(&Options {
            cgroup: CGROUP.into(),
            pin_root: PINS.into(),
            skip_own_cgroup: false,
        })
        .map_err(|e| e.to_string())?;
        let events = probe.events().map_err(|e| e.to_string())?;
        let flights = std::env::var_os("EPITAXY_FLIGHTS").map(PathBuf::from);
        if let Some(d) = &flights {
            fs::create_dir_all(d).map_err(|e| e.to_string())?;
        }
        Ok(Self {
            probe: Some(probe),
            events,
            seen: Vec::new(),
            certs,
            flights,
            orig_cgroup,
        })
    }

    fn probe(&self) -> &Probe {
        self.probe.as_ref().expect("probe")
    }

    fn cert(&self, name: &str) -> String {
        self.certs.join(name).display().to_string()
    }

    fn counters(&self) -> Counters {
        self.probe().counters().expect("counters")
    }

    fn poll(&mut self) {
        self.events
            .poll(Duration::from_millis(50), &mut self.seen)
            .expect("poll");
    }

    /// Waits for the client and server summaries of the connections to `port`.
    fn pair(&mut self, port: u16) -> Result<(ConnSummary, ConnSummary), String> {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            self.poll();
            let (c, s) = self.summaries(port);
            if c.len() == 1 && s.len() == 1 {
                return Ok((c[0], s[0]));
            }
            if c.len() > 1 || s.len() > 1 || Instant::now() > deadline {
                return Err(format!(
                    "port {port}: {} client and {} server summaries: {:?} {:?}",
                    c.len(),
                    s.len(),
                    c,
                    s
                ));
            }
        }
    }

    fn summaries(&self, port: u16) -> (Vec<ConnSummary>, Vec<ConnSummary>) {
        let all: Vec<ConnSummary> = self
            .seen
            .iter()
            .filter_map(|e| {
                if let Event::Summary(s) = e {
                    Some(*s)
                } else {
                    None
                }
            })
            .collect();
        let c = all
            .iter()
            .filter(|s| s.remote_port == port && s.role == 1)
            .copied()
            .collect();
        let s = all
            .iter()
            .filter(|s| s.local_port == port && s.role == 2)
            .copied()
            .collect();
        (c, s)
    }

    fn chunks(&self, cookie: u64, dir: u8) -> Vec<u8> {
        let mut v = Vec::new();
        for e in &self.seen {
            if let Event::Chunk(c) = e
                && c.sock_cookie == cookie
                && c.dir == dir
            {
                assert_eq!(c.stream_off as usize, v.len(), "chunk offsets");
                v.extend_from_slice(c.data());
            }
        }
        v
    }

    fn record(&self, name: &str, log: &[(u8, Vec<u8>)]) {
        if let Some(d) = &self.flights {
            let mut f = Vec::new();
            for (dir, b) in log {
                f.push(*dir);
                f.extend_from_slice(&(b.len() as u32).to_le_bytes());
                f.extend_from_slice(b);
            }
            fs::write(d.join(name), f).expect("write flight");
        }
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        if let Some(p) = self.probe.take()
            && let Err(e) = p.unpin()
        {
            eprintln!("unpin: {e}");
        }
        let _ = sh(&format!("ip netns del {NS_S}; ip netns del {NS_C}"));
        let _ = fs::write(
            format!("/sys/fs/cgroup{}/cgroup.procs", self.orig_cgroup),
            "0",
        );
        let _ = fs::remove_dir(CGROUP);
    }
}

fn make_certs(dir: &Path) -> T {
    if dir.join("done").exists() {
        return Ok(());
    }
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let d = dir.display();
    let ec = "-newkey ec -pkeyopt ec_paramgen_curve:P-256";
    let ca_ext = "-addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign";
    let srv = format!(
        "subjectAltName=DNS:server.test,IP:{ADDR_S},IP:{ADDR6_S}\nextendedKeyUsage=serverAuth\n"
    );
    fs::write(dir.join("srv.ext"), srv).map_err(|e| e.to_string())?;
    fs::write(dir.join("cli.ext"), "extendedKeyUsage=clientAuth\n").map_err(|e| e.to_string())?;
    fs::write(
        dir.join("ca.ext"),
        "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n",
    )
    .map_err(|e| e.to_string())?;
    let leaf = |name: &str, key: &str, ca: &str, ext: &str| {
        format!(
            "openssl req -new {key} -nodes -keyout {d}/{name}.key -subj /CN={name} -out {d}/{name}.csr 2>/dev/null && \
             openssl x509 -req -in {d}/{name}.csr -CA {d}/{ca}.pem -CAkey {d}/{ca}.key -days 30 -extfile {d}/{ext} -out {d}/{name}.pem 2>/dev/null"
        )
    };
    let names: Vec<String> = (0..800)
        .map(|i| format!("DNS:n{i:04}.big.example.test"))
        .collect();
    for cmd in [
        format!(
            "openssl req -x509 {ec} -nodes -keyout {d}/ca.key -out {d}/ca.pem -subj /CN=ca -days 30 {ca_ext} 2>/dev/null"
        ),
        format!(
            "openssl req -x509 {ec} -nodes -keyout {d}/other.key -out {d}/other.pem -subj /CN=other -days 30 {ca_ext} 2>/dev/null"
        ),
        leaf("server", ec, "ca", "srv.ext"),
        leaf("client", ec, "ca", "cli.ext"),
        leaf("stranger", ec, "other", "cli.ext"),
        // ML-DSA-65 chain: a server flight of about 16 KB.
        format!(
            "openssl req -x509 -newkey ML-DSA-65 -nodes -keyout {d}/mca.key -out {d}/mca.pem -subj /CN=mldsa-ca -days 30 {ca_ext} 2>/dev/null"
        ),
        leaf("mint", "-newkey ML-DSA-65", "mca", "ca.ext"),
        leaf("mleaf", "-newkey ML-DSA-65", "mint", "srv.ext"),
        // A certificate of about 20 KB, above the 16 KiB capture cap.
        format!(
            "openssl req -x509 -newkey rsa:2048 -nodes -keyout {d}/big.key -out {d}/big.pem -subj /CN=big -days 30 -addext subjectAltName={} 2>/dev/null",
            names.join(",")
        ),
    ] {
        sh(&cmd)?;
    }
    fs::write(dir.join("done"), "").map_err(|e| e.to_string())
}

// ---------------------------------------------------------------- rustls peers

fn provider(groups: &[&'static dyn SupportedKxGroup]) -> Arc<CryptoProvider> {
    let mut p = aws::default_provider();
    if !groups.is_empty() {
        p.kx_groups = groups.to_vec();
    }
    Arc::new(p)
}

fn certs(path: &str) -> Vec<CertificateDer<'static>> {
    CertificateDer::pem_file_iter(path)
        .expect("pem")
        .map(|c| c.expect("cert"))
        .collect()
}

fn key(path: &str) -> PrivateKeyDer<'static> {
    PrivateKeyDer::from_pem_file(path).expect("key")
}

fn roots(path: &str) -> Arc<RootCertStore> {
    let mut r = RootCertStore::empty();
    for c in certs(path) {
        r.add(c).expect("root");
    }
    Arc::new(r)
}

fn server_cfg(
    env: &Env,
    groups: &[&'static dyn SupportedKxGroup],
    client_auth: bool,
) -> Arc<ServerConfig> {
    let p = provider(groups);
    let b = ServerConfig::builder_with_provider(p.clone())
        .with_safe_default_protocol_versions()
        .expect("versions");
    let b = if client_auth {
        let v = WebPkiClientVerifier::builder_with_provider(roots(&env.cert("ca.pem")), p)
            .build()
            .expect("verifier");
        b.with_client_cert_verifier(v)
    } else {
        b.with_no_client_auth()
    };
    Arc::new(
        b.with_single_cert(certs(&env.cert("server.pem")), key(&env.cert("server.key")))
            .expect("server cert"),
    )
}

fn client_cfg(
    env: &Env,
    groups: &[&'static dyn SupportedKxGroup],
    ca: &str,
    client_cert: Option<&str>,
) -> Arc<ClientConfig> {
    let b = ClientConfig::builder_with_provider(provider(groups))
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_root_certificates(roots(&env.cert(ca)));
    Arc::new(match client_cert {
        Some(n) => b
            .with_client_auth_cert(
                certs(&env.cert(&format!("{n}.pem"))),
                key(&env.cert(&format!("{n}.key"))),
            )
            .expect("client cert"),
        None => b.with_no_client_auth(),
    })
}

/// A socket wrapper that logs every write and read for the flight recorder.
struct Logged {
    s: TcpStream,
    tx_dir: u8,
    log: Vec<(u8, Vec<u8>)>,
}

impl Read for Logged {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        let n = self.s.read(b)?;
        if n > 0 {
            self.log.push((1 - self.tx_dir, b[..n].to_vec()));
        }
        Ok(n)
    }
}

impl Write for Logged {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        let n = self.s.write(b)?;
        self.log.push((self.tx_dir, b[..n].to_vec()));
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.s.flush()
    }
}

/// Writes all pending TLS bytes, also after an error, so a queued alert goes out.
fn flush_tls(conn: &mut rustls::Connection, io: &mut impl Write) {
    while conn.wants_write() {
        if conn.write_tls(io).is_err() {
            break;
        }
    }
}

/// Waits until the kernel has no unacknowledged bytes on the socket, so the
/// next write starts a new segment.
fn wait_acked(s: &TcpStream) {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let mut n: libc::c_int = 0;
        // SAFETY: TIOCOUTQ writes one int.
        unsafe { libc::ioctl(s.as_raw_fd(), libc::TIOCOUTQ, &mut n) };
        if n == 0 || Instant::now() > deadline {
            return;
        }
        thread::sleep(Duration::from_millis(1));
    }
}

#[derive(Debug, Default)]
struct PeerResult {
    err: Option<io::Error>,
    app_bytes: usize,
    log: Vec<(u8, Vec<u8>)>,
    elapsed: Duration,
}

/// Accepts one connection, reads one request line, answers, and closes with close_notify.
fn rustls_server(l: TcpListener, cfg: Arc<ServerConfig>) -> PeerResult {
    let (s, _) = l.accept().expect("accept");
    serve_tls(s, cfg)
}

/// Runs the server side of rustls_server on a connected socket.
fn serve_tls(s: TcpStream, cfg: Arc<ServerConfig>) -> PeerResult {
    let start = Instant::now();
    s.set_read_timeout(Some(IO_TIMEOUT)).expect("timeout");
    let mut io = Logged {
        s,
        tx_dir: 1,
        log: Vec::new(),
    };
    let half_rtt = cfg.send_half_rtt_data;
    let mut conn: rustls::Connection = ServerConnection::new(cfg).expect("server conn").into();
    let mut res = PeerResult::default();
    let r = (|| -> io::Result<usize> {
        if half_rtt {
            // rustls sends this after its Finished, unless it requested a client certificate.
            conn.writer().write_all(&[b'h'; 3000])?;
        }
        while conn.is_handshaking() {
            conn.complete_io(&mut io)?;
        }
        let mut buf = [0u8; 256];
        let mut got = 0;
        while !buf[..got].contains(&b'\n') {
            conn.complete_io(&mut io)?;
            match conn.reader().read(&mut buf[got..]) {
                Ok(0) => break,
                Ok(n) => got += n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e),
            }
        }
        conn.writer().write_all(b"pong\n")?;
        conn.send_close_notify();
        flush_tls(&mut conn, &mut io);
        Ok(got)
    })();
    match r {
        Ok(n) => res.app_bytes = n,
        Err(e) => {
            flush_tls(&mut conn, &mut io);
            res.err = Some(e);
        }
    }
    let _ = io.s.shutdown(std::net::Shutdown::Both);
    res.log = io.log;
    res.elapsed = start.elapsed();
    res
}

/// Connects, optionally writes the ClientHello in segments, sends a request, reads to the end.
fn rustls_client(addr: SocketAddr, cfg: Arc<ClientConfig>, segments: &[usize]) -> PeerResult {
    client_tls(TcpStream::connect(addr).expect("connect"), cfg, segments)
}

/// Runs the client side of rustls_client on a connected socket.
fn client_tls(s: TcpStream, cfg: Arc<ClientConfig>, segments: &[usize]) -> PeerResult {
    let start = Instant::now();
    s.set_nodelay(true).expect("nodelay");
    s.set_read_timeout(Some(IO_TIMEOUT)).expect("timeout");
    let mut io = Logged {
        s,
        tx_dir: 0,
        log: Vec::new(),
    };
    let name = ServerName::try_from("server.test").expect("name");
    let mut conn: rustls::Connection = ClientConnection::new(cfg, name)
        .expect("client conn")
        .into();
    let mut res = PeerResult::default();
    let r = (|| -> io::Result<usize> {
        if !segments.is_empty() {
            let mut hello = Vec::new();
            while conn.wants_write() {
                conn.write_tls(&mut hello)?;
            }
            let mut at = 0;
            for &cut in segments.iter().chain(std::iter::once(&hello.len())) {
                io.write_all(&hello[at..cut])?;
                wait_acked(&io.s);
                at = cut;
            }
        }
        while conn.is_handshaking() {
            conn.complete_io(&mut io)?;
        }
        conn.writer().write_all(REQUEST)?;
        let mut v = Vec::new();
        loop {
            conn.complete_io(&mut io)?;
            match conn.reader().read_to_end(&mut v) {
                Ok(_) => break,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e),
            }
        }
        conn.send_close_notify();
        flush_tls(&mut conn, &mut io);
        Ok(v.len())
    })();
    match r {
        Ok(n) => res.app_bytes = n,
        Err(e) => {
            flush_tls(&mut conn, &mut io);
            res.err = Some(e);
        }
    }
    let _ = io.s.shutdown(std::net::Shutdown::Both);
    res.log = io.log;
    res.elapsed = start.elapsed();
    res
}

fn listen(ns: &'static str, ip: &str, port: u16) -> TcpListener {
    let addr = sa(ip, port);
    in_ns(ns, move || TcpListener::bind(addr).expect("bind"))
        .join()
        .expect("listen thread")
}

fn sa(ip: &str, port: u16) -> SocketAddr {
    SocketAddr::new(ip.parse::<IpAddr>().expect("ip"), port)
}

/// Runs a rustls server and client and returns both results.
fn rustls_pair(
    env: &Env,
    scfg: Arc<ServerConfig>,
    ccfg: Arc<ClientConfig>,
    ip: &'static str,
    port: u16,
    segments: Vec<usize>,
) -> (PeerResult, PeerResult) {
    let l = listen(NS_S, ip, port);
    let srv = in_ns(NS_S, move || rustls_server(l, scfg));
    let cli = in_ns(NS_C, move || rustls_client(sa(ip, port), ccfg, &segments));
    let c = cli.join().expect("client");
    let s = srv.join().expect("server");
    let _ = env;
    (c, s)
}

// ---------------------------------------------------------------- OpenSSL peers

fn wait_listen(ns: &str, port: u16) -> T {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        let o = Command::new("ip")
            .args([
                "netns",
                "exec",
                ns,
                "ss",
                "-Hltn",
                &format!("sport = :{port}"),
            ])
            .output()
            .map_err(|e| e.to_string())?;
        if !o.stdout.is_empty() {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(10));
    }
    Err(format!("nothing listens on {port}"))
}

fn ns_cmd(ns: &str, args: &str) -> Command {
    let mut c = Command::new("ip");
    c.args(["netns", "exec", ns, "sh", "-c", args]);
    c
}

fn s_server(ns: &str, port: u16, args: &str) -> Result<Child, String> {
    let c = ns_cmd(
        ns,
        &format!("exec openssl s_server -accept {port} -naccept 1 -quiet {args}"),
    )
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::null())
    .spawn()
    .map_err(|e| e.to_string())?;
    wait_listen(ns, port)?;
    Ok(c)
}

/// Sends an HTTP/1.0 request and waits for the server to close. Returns the exit status.
fn s_client(ns: &str, host: &str, port: u16, args: &str) -> Result<bool, String> {
    let st = ns_cmd(
        ns,
        &format!("printf 'GET / HTTP/1.0\\r\\n\\r\\n' | timeout 10 openssl s_client -connect {host}:{port} -ign_eof {args} >/dev/null 2>&1"),
    )
    .status()
    .map_err(|e| e.to_string())?;
    Ok(st.success())
}

fn openssl_pair(port: u16, sargs: &str, cargs: &str) -> Result<bool, String> {
    let mut srv = s_server(NS_S, port, &format!("-www {sargs}"))?;
    let ok = s_client(NS_C, ADDR_S, port, cargs)?;
    let _ = srv.wait();
    Ok(ok)
}

// ---------------------------------------------------------------- expectations

struct Want {
    outcome: Outcome,
    version: u16,
    group: u16,
    class: u8,
    alert_from: u8,
    hrr: u8,
    set: &'static [Flag],
    clear: &'static [Flag],
}

const OK13: Want = Want {
    outcome: Outcome::EPITAXY_OUT_OK,
    version: 0x0304,
    group: 0x11ec,
    class: 2,
    alert_from: 0,
    hrr: 0,
    set: &[
        Flag::EPITAXY_F_SH_SEEN,
        Flag::EPITAXY_F_TLS13,
        Flag::EPITAXY_F_C_FLIGHT,
        Flag::EPITAXY_F_DECIDED,
    ],
    clear: &[
        Flag::EPITAXY_F_DESYNC,
        Flag::EPITAXY_F_MALFORMED,
        Flag::EPITAXY_F_GROUP_UNKNOWN,
        Flag::EPITAXY_F_STEP_LIMIT,
    ],
};

fn expect(s: &ConnSummary, role: u8, w: &Want) -> T {
    let ctx = format!("role {role}: {s:?}");
    let m = |e: String| format!("{e}\n  {ctx}");
    (|| -> T {
        eq!(s.role, role);
        eq!(s.transport, 1);
        eq!(s.outcome, out(w.outcome));
        eq!(s.tls_version, w.version);
        eq!(s.selected_group, w.group);
        eq!(s.group_class, w.class);
        eq!(s.alert_from, w.alert_from);
        eq!(s.hrr_count, w.hrr);
        for f in w.set {
            if !s.has(*f) {
                return Err(format!("flag {:#x} missing", f.0));
            }
        }
        for f in w.clear {
            if s.has(*f) {
                return Err(format!("flag {:#x} set", f.0));
            }
        }
        check!(s.mss_cache > 0 && s.mss_cache <= 1460);
        check!(s.outcome_ns >= s.start_ns && s.start_ns > 0);
        Ok(())
    })()
    .map_err(m)
}

fn expect_pair(env: &mut Env, port: u16, w: &Want) -> T {
    let (c, s) = env.pair(port)?;
    expect(&c, 1, w)?;
    expect(&s, 2, w)?;
    eq!(c.local(), s.remote());
    eq!(c.remote(), s.local());
    Ok(())
}

// ---------------------------------------------------------------- tests

fn tls13_rustls(env: &mut Env) -> T {
    let p = port();
    let (c, s) = rustls_pair(
        env,
        server_cfg(env, &[], false),
        client_cfg(env, &[], "ca.pem", None),
        ADDR_S,
        p,
        vec![],
    );
    check!(c.err.is_none() && s.err.is_none());
    eq!(c.app_bytes, 5);
    env.record("rustls-tls13", &c.log);
    expect_pair(env, p, &OK13)?;
    // The capture holds the ClientHello and the ServerHello.
    let (cs, _) = env.pair(p)?;
    let hello: Vec<u8> = c
        .log
        .iter()
        .filter(|(d, _)| *d == 0)
        .take(1)
        .flat_map(|(_, b)| b.clone())
        .collect();
    let cap = env.chunks(cs.sock_cookie, 0);
    check!(hello.starts_with(&cap) && cap.len() >= 1200);
    check!(env.chunks(cs.sock_cookie, 1).len() > 1100);
    Ok(())
}

fn tls13_ipv6(env: &mut Env) -> T {
    let p = port();
    let (c, s) = rustls_pair(
        env,
        server_cfg(env, &[], false),
        client_cfg(env, &[], "ca.pem", None),
        ADDR6_S,
        p,
        vec![],
    );
    check!(c.err.is_none() && s.err.is_none());
    expect_pair(env, p, &OK13)?;
    let (cs, _) = env.pair(p)?;
    eq!(cs.family, libc::AF_INET6 as u8);
    eq!(cs.remote(), sa(ADDR6_S, p));
    Ok(())
}

fn tls13_openssl(env: &mut Env) -> T {
    for tickets in ["2", "0"] {
        let p = port();
        check!(openssl_pair(
            p,
            &format!(
                "-num_tickets {tickets} -cert {} -key {}",
                env.cert("server.pem"),
                env.cert("server.key")
            ),
            ""
        )?);
        expect_pair(env, p, &OK13).map_err(|e| format!("{tickets} tickets: {e}"))?;
    }
    Ok(())
}

fn tls13_cross(env: &mut Env) -> T {
    // rustls client, OpenSSL server.
    let p = port();
    let mut srv = s_server(
        NS_S,
        p,
        &format!(
            "-www -cert {} -key {}",
            env.cert("server.pem"),
            env.cert("server.key")
        ),
    )?;
    let ccfg = client_cfg(env, &[], "ca.pem", None);
    let c = in_ns(NS_C, move || rustls_client(sa(ADDR_S, p), ccfg, &[]))
        .join()
        .expect("client");
    let _ = srv.wait();
    check!(c.err.is_none());
    env.record("rustls-openssl-tls13", &c.log);
    expect_pair(env, p, &OK13)?;
    // OpenSSL client, rustls server.
    let p = port();
    let l = listen(NS_S, ADDR_S, p);
    let scfg = server_cfg(env, &[], false);
    let srv = in_ns(NS_S, move || rustls_server(l, scfg));
    let _ = s_client(NS_C, ADDR_S, p, "")?;
    check!(srv.join().expect("server").err.is_none());
    expect_pair(env, p, &OK13)
}

fn client_alert_large_flight(env: &mut Env) -> T {
    large_flight_rejected(env)?;
    // A client with a receive buffer of 4 KB takes the flight in many small windows.
    let rmem = |v| {
        sh(&format!(
            "ip netns exec {NS_C} sysctl -qw net.ipv4.tcp_rmem='{v}'"
        ))
    };
    rmem("4096 4096 4096")?;
    let r = large_flight_rejected(env).map_err(|e| format!("4 KB receive buffer: {e}"));
    rmem("4096 131072 6291456")?;
    r
}

fn large_flight_rejected(env: &mut Env) -> T {
    let p = port();
    let mut srv = s_server(
        NS_S,
        p,
        &format!(
            "-www -cert {} -key {} -cert_chain {}",
            env.cert("mleaf.pem"),
            env.cert("mleaf.key"),
            env.cert("mint.pem")
        ),
    )?;
    check!(!s_client(
        NS_C,
        ADDR_S,
        p,
        &format!("-CAfile {} -verify_return_error", env.cert("other.pem"))
    )?);
    let _ = srv.kill();
    let _ = srv.wait();
    // OpenSSL 3.5 sends this alert before it installs its handshake write key,
    // so the alert is plaintext and the kernel reads unknown_ca (48).
    let w = Want {
        outcome: Outcome::EPITAXY_OUT_ABORT_CLIENT_ALERT,
        alert_from: 1,
        set: &[
            Flag::EPITAXY_F_SH_SEEN,
            Flag::EPITAXY_F_TLS13,
            Flag::EPITAXY_F_ALERT_PLAINTEXT,
        ],
        clear: &[Flag::EPITAXY_F_C_FLIGHT, Flag::EPITAXY_F_DESYNC],
        ..OK13
    };
    expect_pair(env, p, &w)?;
    let (c, s) = env.pair(p)?;
    eq!((c.alert_desc, s.alert_desc), (48, 48));
    // The client saw the whole ML-DSA flight before it gave up.
    check!(c.bytes_s2c > 12000);
    Ok(())
}

fn server_rejects_client_cert(env: &mut Env) -> T {
    for (name, cert) in [
        ("unknown issuer", Some("stranger")),
        ("no certificate", None),
    ] {
        let p = port();
        let (c, s) = rustls_pair(
            env,
            server_cfg(env, &[], true),
            client_cfg(env, &[], "ca.pem", cert),
            ADDR_S,
            p,
            vec![],
        );
        check!(c.err.is_some() && s.err.is_some());
        let w = Want {
            outcome: Outcome::EPITAXY_OUT_ABORT_SERVER_ALERT,
            alert_from: 2,
            set: &[
                Flag::EPITAXY_F_SH_SEEN,
                Flag::EPITAXY_F_TLS13,
                Flag::EPITAXY_F_C_FLIGHT,
            ],
            clear: &[Flag::EPITAXY_F_DESYNC],
            ..OK13
        };
        expect_pair(env, p, &w).map_err(|e| format!("{name}: {e}"))?;
    }
    // A valid client certificate passes.
    let p = port();
    let (c, s) = rustls_pair(
        env,
        server_cfg(env, &[], true),
        client_cfg(env, &[], "ca.pem", Some("client")),
        ADDR_S,
        p,
        vec![],
    );
    check!(c.err.is_none() && s.err.is_none());
    env.record("rustls-mtls", &c.log);
    expect_pair(env, p, &OK13)
}

/// 0.5-RTT data (RFC 9846 section 4.4.4). Without client authentication it is
/// harmless. With client authentication rustls does not send it, so the server
/// rejection is still the first record after the client flight.
fn half_rtt(env: &mut Env) -> T {
    let mut scfg = Arc::unwrap_or_clone(server_cfg(env, &[], false));
    scfg.send_half_rtt_data = true;
    let p = port();
    let (c, s) = rustls_pair(
        env,
        Arc::new(scfg),
        client_cfg(env, &[], "ca.pem", None),
        ADDR_S,
        p,
        vec![],
    );
    check!(c.err.is_none() && s.err.is_none());
    eq!(c.app_bytes, 3005);
    expect_pair(env, p, &OK13)?;
    let mut scfg = Arc::unwrap_or_clone(server_cfg(env, &[], true));
    scfg.send_half_rtt_data = true;
    let p = port();
    let (c, s) = rustls_pair(
        env,
        Arc::new(scfg),
        client_cfg(env, &[], "ca.pem", Some("stranger")),
        ADDR_S,
        p,
        vec![],
    );
    check!(c.err.is_some() && s.err.is_some());
    let w = Want {
        outcome: Outcome::EPITAXY_OUT_ABORT_SERVER_ALERT,
        alert_from: 2,
        set: &[
            Flag::EPITAXY_F_SH_SEEN,
            Flag::EPITAXY_F_TLS13,
            Flag::EPITAXY_F_C_FLIGHT,
        ],
        clear: &[Flag::EPITAXY_F_DESYNC],
        ..OK13
    };
    expect_pair(env, p, &w)
}

fn close_without_alert(env: &mut Env) -> T {
    let p = port();
    let l = listen(NS_S, ADDR_S, p);
    let srv = in_ns(NS_S, move || {
        let (mut s, _) = l.accept().expect("accept");
        let mut b = [0u8; 4096];
        let _ = s.read(&mut b);
    });
    let ccfg = client_cfg(env, &[], "ca.pem", None);
    let c = in_ns(NS_C, move || rustls_client(sa(ADDR_S, p), ccfg, &[]))
        .join()
        .expect("client");
    srv.join().expect("server");
    check!(c.err.is_some());
    let w = Want {
        outcome: Outcome::EPITAXY_OUT_ABORT_CLOSE,
        version: 0,
        group: 0,
        class: 0,
        set: &[],
        clear: &[Flag::EPITAXY_F_SH_SEEN],
        ..OK13
    };
    expect_pair(env, p, &w)
}

/// Sends a key share for the first group only. The rustls default also shares a classical group.
#[derive(Debug)]
struct FirstShareOnly;

impl rustls::client::KeyShareSelector for FirstShareOnly {
    fn select_key_shares(
        &self,
        _hint: Option<usize>,
        _supported: &[&'static dyn SupportedKxGroup],
    ) -> rustls::client::KeyShareSelection {
        rustls::client::KeyShareSelection::new().with(0)
    }
}

static FIRST_SHARE_ONLY: FirstShareOnly = FirstShareOnly;

fn hello_retry(env: &mut Env) -> T {
    // rustls: the client shares only X25519, the server accepts only X25519MLKEM768.
    let p = port();
    let mut ccfg = Arc::unwrap_or_clone(client_cfg(
        env,
        &[aws::kx_group::X25519, aws::kx_group::X25519MLKEM768],
        "ca.pem",
        None,
    ));
    ccfg.kx_selector = &FIRST_SHARE_ONLY;
    let (c, s) = rustls_pair(
        env,
        server_cfg(env, &[aws::kx_group::X25519MLKEM768], false),
        Arc::new(ccfg),
        ADDR_S,
        p,
        vec![],
    );
    check!(c.err.is_none() && s.err.is_none());
    env.record("rustls-hrr", &c.log);
    expect_pair(env, p, &Want { hrr: 1, ..OK13 })?;
    // OpenSSL without middlebox compatibility: no CCS at all.
    let p = port();
    check!(openssl_pair(
        p,
        &format!(
            "-cert {} -key {} -groups X25519MLKEM768 -no_middlebox",
            env.cert("server.pem"),
            env.cert("server.key")
        ),
        "-groups X25519:X25519MLKEM768 -no_middlebox",
    )?);
    let w = Want {
        hrr: 1,
        clear: &[
            Flag::EPITAXY_F_CCS_C2S,
            Flag::EPITAXY_F_CCS_S2C,
            Flag::EPITAXY_F_DESYNC,
        ],
        ..OK13
    };
    expect_pair(env, p, &w)?;
    // OpenSSL with middlebox compatibility.
    let p = port();
    check!(openssl_pair(
        p,
        &format!(
            "-cert {} -key {} -groups X25519MLKEM768",
            env.cert("server.pem"),
            env.cert("server.key")
        ),
        "-groups X25519:X25519MLKEM768",
    )?);
    let w = Want {
        hrr: 1,
        set: &[
            Flag::EPITAXY_F_SH_SEEN,
            Flag::EPITAXY_F_CCS_C2S,
            Flag::EPITAXY_F_CCS_S2C,
        ],
        ..OK13
    };
    expect_pair(env, p, &w)
}

fn resumption(env: &mut Env) -> T {
    let scfg = server_cfg(env, &[], false);
    let ccfg = client_cfg(env, &[], "ca.pem", None);
    let p1 = port();
    let (c, _) = rustls_pair(env, scfg.clone(), ccfg.clone(), ADDR_S, p1, vec![]);
    check!(c.err.is_none());
    expect_pair(env, p1, &OK13)?;
    let p2 = port();
    let (c, _) = rustls_pair(env, scfg, ccfg, ADDR_S, p2, vec![]);
    check!(c.err.is_none());
    env.record("rustls-resumed", &c.log);
    let w = Want {
        set: &[
            Flag::EPITAXY_F_SH_SEEN,
            Flag::EPITAXY_F_TLS13,
            Flag::EPITAXY_F_PSK_SELECTED,
            Flag::EPITAXY_F_DECIDED,
        ],
        ..OK13
    };
    expect_pair(env, p2, &w)
}

fn tls12(env: &mut Env) -> T {
    let sess = env.cert("tls12.sess");
    let _ = fs::remove_file(&sess);
    let key = format!(
        "-cert {} -key {}",
        env.cert("server.pem"),
        env.cert("server.key")
    );
    let w = Want {
        version: 0x0303,
        group: 0,
        class: 0,
        set: &[
            Flag::EPITAXY_F_SH_SEEN,
            Flag::EPITAXY_F_CCS_C2S,
            Flag::EPITAXY_F_CCS_S2C,
            Flag::EPITAXY_F_FIN_C2S,
            Flag::EPITAXY_F_FIN_S2C,
        ],
        clear: &[
            Flag::EPITAXY_F_TLS13,
            Flag::EPITAXY_F_DESYNC,
            Flag::EPITAXY_F_PSK_SELECTED,
        ],
        ..OK13
    };
    // Full handshake, then an abbreviated one with the saved session.
    let p = port();
    check!(openssl_pair(
        p,
        &format!("{key} -tls1_2"),
        &format!("-tls1_2 -sess_out {sess}")
    )?);
    expect_pair(env, p, &w)?;
    let p = port();
    check!(openssl_pair(
        p,
        &format!("{key} -tls1_2"),
        &format!("-tls1_2 -sess_in {sess}")
    )?);
    expect_pair(env, p, &w)?;
    // A server certificate above the 16 KiB S2C capture cap.
    let before = env.counters();
    let p = port();
    sh(&format!(
        "ip -n {NS_S} route replace 10.231.0.0/24 dev {IF_S} initcwnd 64"
    ))?;
    let big = format!(
        "-cert {} -key {} -tls1_2",
        env.cert("big.pem"),
        env.cert("big.key")
    );
    check!(openssl_pair(p, &big, "-tls1_2")?);
    let (c, s) = env.pair(p)?;
    expect(
        &c,
        1,
        &Want {
            set: &[Flag::EPITAXY_F_CAPTURE_TRUNC],
            ..w
        },
    )?;
    expect(
        &s,
        2,
        &Want {
            set: &[Flag::EPITAXY_F_CAPTURE_TRUNC],
            ..w
        },
    )?;
    eq!(env.chunks(s.sock_cookie, 1).len(), 16384);
    eq!(env.chunks(c.sock_cookie, 1).len(), 16384);
    eq!(
        env.counters().get(Counter::EPITAXY_CNT_CAPTURE_TRUNCATED),
        before.get(Counter::EPITAXY_CNT_CAPTURE_TRUNCATED) + 2
    );
    Ok(())
}

fn client_hello_segments(env: &mut Env) -> T {
    sh(&format!("ip netns exec {NS_S} ethtool -K {IF_S} gro off"))?;
    for segs in [vec![100], vec![100, 900]] {
        let p = port();
        let (c, s) = rustls_pair(
            env,
            server_cfg(env, &[], false),
            client_cfg(env, &[], "ca.pem", None),
            ADDR_S,
            p,
            segs.clone(),
        );
        check!(c.err.is_none() && s.err.is_none());
        check!(c.log.iter().filter(|(d, _)| *d == 0).count() > segs.len());
        expect_pair(env, p, &OK13)?;
        let (_, ss) = env.pair(p)?;
        let hello: Vec<u8> = c
            .log
            .iter()
            .filter(|(d, _)| *d == 0)
            .take(segs.len() + 1)
            .flat_map(|(_, b)| b.clone())
            .collect();
        eq!(env.chunks(ss.sock_cookie, 0), hello);
    }
    Ok(())
}

fn offloads(env: &mut Env) -> T {
    for state in ["off", "on"] {
        for (ns, ifc) in [(NS_S, IF_S), (NS_C, IF_C)] {
            sh(&format!(
                "ip netns exec {ns} ethtool -K {ifc} tso {state} gso {state} gro {state} >/dev/null 2>&1"
            ))?;
        }
        for _ in 0..3 {
            let p = port();
            let (c, s) = rustls_pair(
                env,
                server_cfg(env, &[], false),
                client_cfg(env, &[], "ca.pem", None),
                ADDR_S,
                p,
                vec![],
            );
            check!(c.err.is_none() && s.err.is_none());
            expect_pair(env, p, &OK13).map_err(|e| format!("offloads {state}: {e}"))?;
        }
    }
    Ok(())
}

/// netem on the server veth reorders and drops what the server sends. The
/// server egress hook runs before netem, so the server sees its own stream in
/// order plus retransmissions; the client ingress sees holes.
fn netem(env: &mut Env) -> T {
    sh(&format!(
        "ip netns exec {NS_S} tc qdisc replace dev {IF_S} root netem delay 2ms reorder 25% 50% loss 3%"
    ))?;
    sh(&format!(
        "ip -n {NS_S} link set {IF_S} mtu 1280; ip -n {NS_C} link set {IF_C} mtu 1280"
    ))?;
    let before = env.counters();
    let (mut ok, mut desync) = (0, 0);
    let mut res = Ok(());
    for _ in 0..12 {
        let p = port();
        let (c, s) = rustls_pair(
            env,
            server_cfg(env, &[], false),
            client_cfg(env, &[], "ca.pem", None),
            ADDR_S,
            p,
            vec![],
        );
        if c.err.is_some() || s.err.is_some() {
            continue;
        }
        let (cs, ss) = match env.pair(p) {
            Ok(x) => x,
            Err(e) => {
                res = Err(e);
                break;
            }
        };
        if let Err(e) = expect(&ss, 2, &OK13) {
            res = Err(format!("server side must be exact: {e}"));
            break;
        }
        if cs.outcome == out(Outcome::EPITAXY_OUT_OK) {
            ok += 1;
        } else if cs.outcome == out(Outcome::EPITAXY_OUT_UNKNOWN) && cs.has(Flag::EPITAXY_F_DESYNC)
        {
            desync += 1;
        } else {
            res = Err(format!("client side: {cs:?}"));
            break;
        }
    }
    let _ = sh(&format!(
        "ip netns exec {NS_S} tc qdisc del dev {IF_S} root"
    ));
    let _ = sh(&format!(
        "ip -n {NS_S} link set {IF_S} mtu 1500; ip -n {NS_C} link set {IF_C} mtu 1500"
    ));
    res?;
    let d =
        env.counters().get(Counter::EPITAXY_CNT_DESYNC) - before.get(Counter::EPITAXY_CNT_DESYNC);
    println!("     netem: client OK {ok}, client desync {desync}, DESYNC counter +{d}");
    eq!(d, desync as u64);
    check!(ok + desync >= 8);
    Ok(())
}

/// A copy of the ClientHello that arrives, or leaves, after the report starts no second connection.
fn late_client_hello(env: &mut Env) -> T {
    sh(&format!(
        "ip netns exec {NS_C} ethtool -K {IF_C} tx off >/dev/null"
    ))?;
    let p = port();
    let l = listen(NS_S, ADDR_S, p);
    let (scfg, ccfg) = (
        server_cfg(env, &[], false),
        client_cfg(env, &[], "ca.pem", None),
    );
    let srv = in_ns(NS_S, move || {
        let (mut s, _) = l.accept().expect("accept");
        let mut conn = ServerConnection::new(scfg).expect("server conn");
        let mut tls = rustls::Stream::new(&mut conn, &mut s);
        tls.read_exact(&mut [0; REQUEST.len()]).expect("request");
        tls.write_all(b"pong\n").expect("answer");
        s.read_to_end(&mut Vec::new()).expect("read to FIN");
    });
    let (go, wait) = std::sync::mpsc::channel::<()>();
    let cli = in_ns(NS_C, move || {
        let wire = packet_socket();
        let mut s = TcpStream::connect(sa(ADDR_S, p)).expect("connect");
        let name = ServerName::try_from("server.test").expect("name");
        let mut conn = ClientConnection::new(ccfg, name).expect("client conn");
        let mut tls = rustls::Stream::new(&mut conn, &mut s);
        tls.write_all(REQUEST).expect("request");
        tls.read_exact(&mut [0; 5]).expect("answer");
        let mut frame = [0u8; 65536];
        let hello = loop {
            let n = (&wire)
                .read(&mut frame)
                .expect("a frame with the ClientHello");
            let port = frame[36..38] == p.to_be_bytes();
            let data = 34 + usize::from(frame[46] >> 4) * 4;
            if port && n > data + 5 && frame[data] == 22 && frame[data + 5] == 1 {
                break &frame[..n];
            }
        };
        wait.recv().expect("the report");
        (&wire).write_all(hello).expect("send the copy");
        thread::sleep(Duration::from_millis(100));
    });
    let reported = env.pair(p);
    go.send(()).expect("client");
    cli.join().expect("client");
    srv.join().expect("server");
    reported?;
    env.poll();
    env.pair(p)?;

    // The client closes, and its kernel sends the ClientHello again until the server resets.
    let p = port();
    let l = listen(NS_S, ADDR_S, p);
    let s = in_ns(NS_C, move || {
        TcpStream::connect(sa(ADDR_S, p)).expect("connect")
    });
    let mut s = s.join().expect("client");
    let mut hello = Vec::new();
    ClientConnection::new(
        client_cfg(env, &[], "ca.pem", None),
        ServerName::try_from("server.test").expect("name"),
    )
    .expect("client conn")
    .write_tls(&mut hello)
    .expect("hello");
    sh(&format!(
        "ip netns exec {NS_S} tc qdisc replace dev {IF_S} root netem loss 100%"
    ))?;
    s.write_all(&hello).expect("write");
    drop(s);
    thread::sleep(Duration::from_millis(500));
    sh(&format!(
        "ip netns exec {NS_S} tc qdisc del dev {IF_S} root"
    ))?;
    drop(l);
    thread::sleep(Duration::from_millis(100));
    env.poll();
    eq!(env.summaries(p).0.len(), 1);
    Ok(())
}

/// Reads and writes the Ethernet frames of the client interface.
fn packet_socket() -> File {
    let proto = (libc::ETH_P_ALL as u16).to_be();
    let ifname = std::ffi::CString::new(IF_C).expect("name");
    // SAFETY: a new socket, and bind with a valid address.
    unsafe {
        let fd = libc::socket(libc::AF_PACKET, libc::SOCK_RAW, proto.into());
        assert!(fd >= 0, "packet socket: {}", io::Error::last_os_error());
        let mut a: libc::sockaddr_ll = std::mem::zeroed();
        a.sll_family = libc::AF_PACKET as u16;
        a.sll_protocol = proto;
        a.sll_ifindex = libc::if_nametoindex(ifname.as_ptr()) as i32;
        let r = libc::bind(
            fd,
            (&raw const a).cast(),
            size_of::<libc::sockaddr_ll>() as u32,
        );
        assert_eq!(r, 0, "bind: {}", io::Error::last_os_error());
        File::from_raw_fd(fd)
    }
}

fn kernel_guard(env: &mut Env) -> T {
    let before = env.counters();
    let p = port();
    strict(env, |env| {
        let (c, s) = rustls_pair(
            env,
            server_cfg(env, &[], false),
            client_cfg(env, &[aws::kx_group::X25519], "ca.pem", None),
            ADDR_S,
            p,
            vec![],
        );
        let ce = c.err.as_ref().map(|e| e.kind());
        let se = s.err.as_ref().map(|e| e.raw_os_error());
        println!(
            "     guard: client {:?} after {:?}, server {:?} after {:?}",
            ce, c.elapsed, se, s.elapsed
        );
        eq!(ce, Some(io::ErrorKind::ConnectionReset));
        eq!(se, Some(Some(libc::ETIMEDOUT)));
        eq!(s.app_bytes, 0);
        check!(c.elapsed < Duration::from_secs(3));
        let (_, ss) = env.pair(p)?;
        let w = Want {
            outcome: Outcome::EPITAXY_OUT_BLOCKED,
            group: 0x001d,
            class: 0,
            set: &[
                Flag::EPITAXY_F_SH_SEEN,
                Flag::EPITAXY_F_TLS13,
                Flag::EPITAXY_F_STRICT,
            ],
            clear: &[Flag::EPITAXY_F_C_FLIGHT],
            ..OK13
        };
        expect(&ss, 2, &w)?;
        eq!(
            env.counters().get(Counter::EPITAXY_CNT_GUARD_BLOCKED),
            before.get(Counter::EPITAXY_CNT_GUARD_BLOCKED) + 1
        );
        // A hybrid client passes the same strict server.
        let p = port();
        let (c, s) = rustls_pair(
            env,
            server_cfg(env, &[], false),
            client_cfg(env, &[], "ca.pem", None),
            ADDR_S,
            p,
            vec![],
        );
        check!(c.err.is_none() && s.err.is_none());
        let (_, ss) = env.pair(p)?;
        expect(
            &ss,
            2,
            &Want {
                set: &[Flag::EPITAXY_F_STRICT, Flag::EPITAXY_F_DECIDED],
                ..OK13
            },
        )
    })
}

/// Runs f with the test cgroup as a strict cgroup.
fn strict<R>(env: &mut Env, f: impl FnOnce(&mut Env) -> Result<R, String>) -> Result<R, String> {
    let cg = fs::metadata(CGROUP).map_err(|e| e.to_string())?;
    let cg = std::os::unix::fs::MetadataExt::ino(&cg);
    let min = abi::Strict {
        min_tls_version: 0x0304,
        min_class: 2,
        ..Default::default()
    };
    env.probe()
        .set_strict(cg, Some(min))
        .map_err(|e| e.to_string())?;
    let res = f(env);
    env.probe()
        .set_strict(cg, None)
        .map_err(|e| e.to_string())?;
    res
}

fn setopt(s: &impl AsRawFd, level: libc::c_int, name: libc::c_int, v: libc::c_int) {
    // SAFETY: setsockopt reads one int.
    let r = unsafe { libc::setsockopt(s.as_raw_fd(), level, name, (&raw const v).cast(), 4) };
    assert_eq!(
        r,
        0,
        "setsockopt {level} {name}: {}",
        io::Error::last_os_error()
    );
}

/// A client socket with options that must be set before connect.
fn connect_with(
    protocol: libc::c_int,
    port: u16,
    opts: &[(libc::c_int, libc::c_int, libc::c_int)],
) -> TcpStream {
    // SAFETY: a new socket, and connect with a valid address.
    unsafe {
        let s = TcpStream::from_raw_fd(libc::socket(libc::AF_INET, libc::SOCK_STREAM, protocol));
        for &(level, name, v) in opts {
            setopt(&s, level, name, v);
        }
        let mut a: libc::sockaddr_in = std::mem::zeroed();
        a.sin_family = libc::AF_INET as u16;
        a.sin_port = port.to_be();
        a.sin_addr.s_addr = u32::from_ne_bytes([10, 231, 0, 1]);
        let r = libc::connect(
            s.as_raw_fd(),
            (&raw const a).cast(),
            size_of::<libc::sockaddr_in>() as u32,
        );
        assert_eq!(r, 0, "connect: {}", io::Error::last_os_error());
        s
    }
}

/// How a client of a strict server shapes its connection.
#[derive(Default, Clone)]
struct Shape {
    name: &'static str,
    cuts: Vec<usize>,
    opts: Vec<(libc::c_int, libc::c_int, libc::c_int)>,
    /// The lines of text that the server sends before the handshake.
    text: usize,
    alpn_bytes: usize,
}

fn shapes() -> Vec<Shape> {
    let tcp = libc::IPPROTO_TCP;
    let base = Shape::default();
    vec![
        Shape {
            name: "record header split after 3 bytes",
            cuts: vec![3],
            ..base.clone()
        },
        Shape {
            name: "one byte, then the rest",
            cuts: vec![1],
            ..base.clone()
        },
        Shape {
            name: "five segments",
            cuts: vec![1, 2, 5, 100],
            ..base.clone()
        },
        Shape {
            name: "STARTTLS, split",
            cuts: vec![5],
            text: 1,
            ..base.clone()
        },
        Shape {
            name: "STARTTLS after 55 KB of text",
            text: 5000,
            ..base.clone()
        },
        Shape {
            name: "TCP Fast Open",
            opts: vec![(tcp, libc::TCP_FASTOPEN_CONNECT, 1)],
            ..base.clone()
        },
        Shape {
            name: "small segments from the server",
            cuts: vec![4],
            opts: vec![(tcp, libc::TCP_MAXSEG, 88)],
            ..base.clone()
        },
        Shape {
            name: "small window",
            cuts: vec![4],
            opts: vec![
                (tcp, libc::TCP_WINDOW_CLAMP, 1),
                (libc::SOL_SOCKET, libc::SO_RCVBUF, 1),
            ],
            ..base.clone()
        },
        Shape {
            name: "ClientHello of 20 KB",
            cuts: vec![2],
            alpn_bytes: 20_000,
            ..base.clone()
        },
    ]
}

fn shaped_pair(
    env: &mut Env,
    groups: &[&'static dyn SupportedKxGroup],
    shape: &Shape,
) -> (PeerResult, PeerResult, Option<ConnSummary>) {
    let p = port();
    let l = listen(NS_S, ADDR_S, p);
    setopt(&l, libc::IPPROTO_TCP, libc::TCP_FASTOPEN, 8);
    let scfg = server_cfg(env, &[], false);
    let mut ccfg = client_cfg(env, groups, "ca.pem", None);
    Arc::get_mut(&mut ccfg).expect("one owner").alpn_protocols =
        vec![vec![b'a'; 250]; shape.alpn_bytes / 251];
    let (text, shape) = (shape.text, shape.clone());
    let srv = in_ns(NS_S, move || {
        let (mut s, _) = l.accept().expect("accept");
        s.write_all(&b"220 ready\r\n".repeat(text))
            .expect("write text");
        serve_tls(s, scfg)
    });
    let cli = in_ns(NS_C, move || {
        let mut s = connect_with(0, p, &shape.opts);
        s.read_exact(&mut vec![0; 11 * text]).expect("read text");
        client_tls(s, ccfg, &shape.cuts)
    });
    let (c, s) = (cli.join().expect("client"), srv.join().expect("server"));
    let deadline = Instant::now() + Duration::from_secs(1);
    loop {
        env.poll();
        let mut ss = env.summaries(p).1;
        // With loss, a report of a lost first segment can come before the summary.
        ss.retain(|s| !s.has(Flag::EPITAXY_F_HEAD_LOST));
        assert!(ss.len() <= 1, "{ss:?}");
        if !ss.is_empty() || Instant::now() > deadline {
            return (c, s, ss.pop());
        }
    }
}

/// The guard of a strict server does not depend on what the client controls.
fn guard_client_shapes(env: &mut Env) -> T {
    let blocked = out(Outcome::EPITAXY_OUT_BLOCKED);
    strict(env, |env| {
        let mut failed = Vec::new();
        for shape in shapes() {
            let before = env.counters().get(Counter::EPITAXY_CNT_GUARD_BLOCKED);
            let (c, s, sum) = shaped_pair(env, &[aws::kx_group::X25519], &shape);
            let n = env.counters().get(Counter::EPITAXY_CNT_GUARD_BLOCKED) - before;
            println!(
                "     classical, {}: client {:?}, server {:?}, server read {} bytes",
                shape.name, c.err, s.err, s.app_bytes
            );
            if c.err.is_none()
                || s.app_bytes != 0
                || n != 1
                || sum.map(|s| s.outcome) != Some(blocked)
            {
                failed.push(format!("classical, {}: {n} blocked, {sum:?}", shape.name));
            }
            let (c, s, sum) = shaped_pair(env, &[], &shape);
            if c.err.is_some() || s.err.is_some() || sum.is_none_or(|s| s.outcome == blocked) {
                let e = (c.err, s.err);
                failed.push(format!("hybrid, {}: {e:?} {sum:?}", shape.name));
            }
        }
        if failed.is_empty() {
            Ok(())
        } else {
            Err(failed.join("; "))
        }
    })
}

/// Loss and reordering on the path do not block a hybrid client, whose ClientHello needs two segments.
fn guard_reordered(env: &mut Env) -> T {
    sh(&format!(
        "ip netns exec {NS_C} tc qdisc replace dev {IF_C} root netem delay 2ms reorder 40% 50% loss 5%"
    ))?;
    let res = strict(env, |env| {
        for cuts in [vec![], vec![3], vec![700]].iter().cycle().take(12) {
            let shape = Shape {
                cuts: cuts.clone(),
                ..Shape::default()
            };
            let (c, s, sum) = shaped_pair(env, &[], &shape);
            check!(c.err.is_none() && s.err.is_none());
            check!(sum.is_some_and(|s| s.outcome != out(Outcome::EPITAXY_OUT_BLOCKED)));
        }
        Ok(())
    });
    let _ = sh(&format!(
        "ip netns exec {NS_C} tc qdisc del dev {IF_C} root"
    ));
    res
}

/// A client that closes its direction early can still read data that the server sends with its
/// first flight, so the guard stays until the ServerHello.
fn guard_half_closed(env: &mut Env) -> T {
    half_closed(env, &[aws::kx_group::X25519], Outcome::EPITAXY_OUT_BLOCKED)?;
    half_closed(env, &[], Outcome::EPITAXY_OUT_ABORT_CLOSE)
}

fn half_closed(env: &mut Env, groups: &[&'static dyn SupportedKxGroup], want: Outcome) -> T {
    let (c, _) = rustls_pair(
        env,
        server_cfg(env, &[], false),
        client_cfg(env, groups, "ca.pem", None),
        ADDR_S,
        port(),
        vec![],
    );
    let part = |d: u8| -> Vec<u8> {
        let log = c.log.iter().skip_while(|(x, _)| *x != d);
        log.take_while(|(x, _)| *x == d)
            .flat_map(|(_, b)| b.clone())
            .collect()
    };
    let (hello, flight) = (part(0), part(1));
    strict(env, |env| {
        let p = port();
        let l = listen(NS_S, ADDR_S, p);
        let srv = in_ns(NS_S, move || {
            let (mut s, _) = l.accept().expect("accept");
            s.read_to_end(&mut Vec::new()).expect("read to FIN");
            s.write_all(&flight).expect("write");
            s.shutdown(std::net::Shutdown::Write).expect("shutdown");
            thread::sleep(Duration::from_millis(500));
        });
        in_ns(NS_C, move || {
            let mut s = TcpStream::connect(sa(ADDR_S, p)).expect("connect");
            s.write_all(&hello).expect("write");
            s.shutdown(std::net::Shutdown::Write).expect("shutdown");
            let _ = s.read_to_end(&mut Vec::new());
        })
        .join()
        .expect("client");
        srv.join().expect("server");
        env.poll();
        let (_, ss) = env.summaries(p);
        eq!(
            ss.iter().map(|s| s.outcome).collect::<Vec<_>>(),
            vec![out(want)]
        );
        Ok(())
    })
}

fn listen_mptcp(p: u16) -> Option<TcpListener> {
    in_ns(NS_S, move || {
        // SAFETY: a new socket, and bind with a valid address.
        unsafe {
            let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM, libc::IPPROTO_MPTCP);
            if fd < 0 {
                return None;
            }
            let l = TcpListener::from_raw_fd(fd);
            let mut a: libc::sockaddr_in = std::mem::zeroed();
            a.sin_family = libc::AF_INET as u16;
            a.sin_port = p.to_be();
            let r = libc::bind(
                fd,
                (&raw const a).cast(),
                size_of::<libc::sockaddr_in>() as u32,
            );
            assert_eq!(r, 0, "bind: {}", io::Error::last_os_error());
            assert_eq!(libc::listen(fd, 8), 0);
            Some(l)
        }
    })
    .join()
    .expect("listen thread")
}

/// Multipath TCP can send parts of one TLS stream over several TCP connections. The guard follows one,
/// so a strict server gets no second one.
fn guard_multipath(env: &mut Env) -> T {
    for cmd in [
        format!("ip -n {NS_C} addr add 10.231.0.3/24 dev {IF_C}"),
        format!("ip -n {NS_S} mptcp limits set subflow 2"),
        format!("ip -n {NS_C} mptcp limits set subflow 2"),
        format!("ip -n {NS_C} mptcp endpoint add 10.231.0.2 dev {IF_C} subflow backup"),
        format!("ip -n {NS_C} mptcp endpoint add 10.231.0.3 dev {IF_C} subflow"),
    ] {
        if let Err(e) = sh(&cmd) {
            println!("     skipped: {e}");
            return Ok(());
        }
    }
    let run = |env: &mut Env, groups: &[&'static dyn SupportedKxGroup]| {
        let p = port();
        let l = listen_mptcp(p).ok_or("no MPTCP listener")?;
        let (scfg, ccfg) = (
            server_cfg(env, &[], false),
            client_cfg(env, groups, "ca.pem", None),
        );
        let srv = in_ns(NS_S, move || {
            let (mut s, _) = l.accept().expect("accept");
            s.read_exact(&mut [0; 2]).expect("read text");
            s.write_all(b"ok").expect("write text");
            serve_tls(s, scfg)
        });
        let cli = in_ns(NS_C, move || {
            let mut s = connect_with(libc::IPPROTO_MPTCP, p, &[]);
            // The client adds TCP connections after the first data.
            s.write_all(b"go").expect("write text");
            s.read_exact(&mut [0; 2]).expect("read text");
            thread::sleep(Duration::from_millis(500));
            let o = Command::new("ss")
                .args([
                    "-Htn",
                    "state",
                    "established",
                    "dport",
                    "=",
                    &format!(":{p}"),
                ])
                .output()
                .expect("ss");
            let subflows = String::from_utf8_lossy(&o.stdout).lines().count();
            (client_tls(s, ccfg, &[]), subflows)
        });
        let (c, subflows) = cli.join().expect("client");
        let s = srv.join().expect("server");
        println!(
            "     {subflows} subflows, client {:?}, server {:?}, server read {} bytes",
            c.err, s.err, s.app_bytes
        );
        Ok::<_, String>((subflows, c.err.is_none(), s.app_bytes))
    };
    let res = (|| {
        eq!(run(env, &[])?.0, 2);
        strict(env, |env| {
            let (subflows, ok, bytes) = run(env, &[aws::kx_group::X25519])?;
            eq!((subflows, ok, bytes), (1, false, 0));
            let (subflows, ok, _) = run(env, &[])?;
            eq!((subflows, ok), (1, true));
            Ok(())
        })
    })();
    let _ = sh(&format!(
        "ip -n {NS_C} mptcp endpoint flush; ip -n {NS_C} addr del 10.231.0.3/24 dev {IF_C}"
    ));
    res
}

const ADDR6_RAW: &str = "fd00:231::9";
const SYN: u8 = 0x02;
const ACK: u8 = 0x10;

/// An Ethernet frame from ADDR6_RAW to the server, with destination options headers before TCP.
fn tcp6_frame(
    mac: [u8; 6],
    ports: [u16; 2],
    [seq, ack]: [u32; 2],
    flags: u8,
    options: usize,
    data: &[u8],
) -> Vec<u8> {
    let ip = |s: &str| s.parse::<std::net::Ipv6Addr>().expect("address").octets();
    let addrs = [ip(ADDR6_RAW), ip(ADDR6_S)].concat();
    let mut tcp = Vec::new();
    ports.iter().for_each(|p| tcp.extend(p.to_be_bytes()));
    [seq, ack].iter().for_each(|n| tcp.extend(n.to_be_bytes()));
    tcp.extend([5 << 4, flags, 0xff, 0xff, 0, 0, 0, 0]);
    tcp.extend(data);
    let mut pseudo = [&addrs[..], &(tcp.len() as u32).to_be_bytes(), &[0, 0, 0, 6]].concat();
    pseudo.extend(&tcp);
    let mut sum: u32 = pseudo
        .chunks(2)
        .map(|c| u32::from(c[0]) << 8 | u32::from(*c.get(1).unwrap_or(&0)))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    tcp[16..18].copy_from_slice(&(!(sum as u16)).to_be_bytes());

    let next = |i: usize| if i == options { 6 } else { 60 };
    let mut f = [&mac[..], &[2, 0, 0, 0, 0, 9, 0x86, 0xdd, 0x60, 0, 0, 0]].concat();
    f.extend(((8 * options + tcp.len()) as u16).to_be_bytes());
    f.extend([next(0), 64]);
    f.extend(&addrs);
    for i in 0..options {
        f.extend([next(i + 1), 0, 1, 4, 0, 0, 0, 0]);
    }
    f.extend(&tcp);
    f
}

/// Waits for the SYN and ACK of the server. Returns its sequence number.
fn syn_ack(wire: &File, [client, server]: [u16; 2]) -> Option<u32> {
    let end = Instant::now() + Duration::from_millis(500);
    let ports = [server.to_be_bytes(), client.to_be_bytes()].concat();
    let mut f = [0u8; 65536];
    loop {
        let left = end.saturating_duration_since(Instant::now()).as_millis() as i32;
        let mut p = libc::pollfd {
            fd: wire.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one valid pollfd.
        if unsafe { libc::poll(&mut p, 1, left) } != 1 {
            return None;
        }
        let mut r = wire;
        let n = r.read(&mut f).expect("frame");
        if n >= 74 && f[12..14] == [0x86, 0xdd] && f[54..58] == ports && f[67] == SYN | ACK {
            return Some(u32::from_be_bytes(f[58..62].try_into().expect("4 bytes")));
        }
    }
}

/// A client can put more IPv6 extension headers before TCP than the program reads. A strict server gets
/// no such segment: not as the start of a connection, and not later.
fn guard_unparsed(env: &mut Env) -> T {
    sh(&format!(
        "ip -n {NS_S} neigh replace {ADDR6_RAW} lladdr 02:00:00:00:00:09 dev {IF_S} nud permanent"
    ))?;
    let o = Command::new("ip")
        .args(["-n", NS_S, "-br", "link", "show", "dev", IF_S])
        .output()
        .map_err(|e| e.to_string())?;
    let o = String::from_utf8_lossy(&o.stdout);
    let mac = o.split_whitespace().nth(2).ok_or("no MAC address")?;
    let mac: Vec<u8> = mac
        .split(':')
        .map(|b| u8::from_str_radix(b, 16).map_err(|e| e.to_string()))
        .collect::<Result<_, _>>()?;
    let mac: [u8; 6] = mac.try_into().map_err(|_| "no MAC address")?;
    let p = port();
    let l = listen(NS_S, ADDR6_S, p);
    let mut wire = in_ns(NS_C, packet_socket).join().expect("packet socket");
    let mut send = |port: u16, nums: [u32; 2], flags: u8, options: usize, data: &[u8]| {
        let f = tcp6_frame(mac, [port, p], nums, flags, options, data);
        wire.write_all(&f).expect("send");
        (flags == SYN).then(|| syn_ack(&wire, [port, p])).flatten()
    };
    let receive = |s: &mut TcpStream| {
        let mut b = [0; 8];
        s.set_read_timeout(Some(Duration::from_millis(300)))
            .expect("timeout");
        s.read(&mut b).map(|n| b[..n].to_vec()).ok()
    };

    for guarded in [false, true] {
        let mut run = || {
            let first = 1001 + 2 * u16::from(guarded);
            eq!(send(first, [1, 0], SYN, 5, b"").is_none(), guarded);
            let c = first + 1;
            let isn = send(c, [1, 0], SYN, 4, b"").ok_or("no answer to the SYN")?;
            let nums = [2, isn.wrapping_add(1)];
            send(c, nums, ACK, 4, b"");
            let (mut s, _) = l.accept().map_err(|e| e.to_string())?;
            send(c, nums, ACK, 5, b"many");
            eq!(receive(&mut s), (!guarded).then(|| b"many".to_vec()));
            send(
                c,
                [nums[0] + 4 * u32::from(!guarded), nums[1]],
                ACK,
                4,
                b"few",
            );
            eq!(receive(&mut s), Some(b"few".to_vec()));
            Ok(())
        };
        if guarded {
            strict(env, |_| run())?;
        } else {
            run()?;
        }
    }
    Ok(())
}

/// A strict server that does not speak TLS is not affected and causes no event.
fn guard_plaintext(env: &mut Env) -> T {
    strict(env, |env| {
        for n in [2, 1000, 100_000] {
            let p = port();
            let l = listen(NS_S, ADDR_S, p);
            let srv = in_ns(NS_S, move || {
                let (mut s, _) = l.accept().expect("accept");
                let mut v = vec![0; n];
                s.read_exact(&mut v).expect("read");
                s.write_all(&v).expect("write");
            });
            let same = in_ns(NS_C, move || {
                let mut s = TcpStream::connect(sa(ADDR_S, p)).expect("connect");
                let sent: Vec<u8> = b"HTTP/1.1 200 OK\r\n\r\n"
                    .iter()
                    .copied()
                    .cycle()
                    .take(n)
                    .collect();
                s.write_all(&sent).expect("write");
                let mut v = Vec::new();
                s.read_to_end(&mut v).expect("read");
                v == sent
            });
            check!(same.join().expect("client"));
            srv.join().expect("server");
            env.poll();
            env.poll();
            eq!(env.summaries(p).1.len(), 0);
        }
        Ok(())
    })
}

fn guard_self_test(env: &mut Env) -> T {
    let d = env.probe().guard_self_test().map_err(|e| e.to_string())?;
    println!("     self-test: blocked socket aborted after {d:?}");
    check!(d < Duration::from_secs(3));
    Ok(())
}

/// The ClientHello arrives on the listener when the server defers its accept, and when the client
/// uses TCP Fast Open. A later segment of it arrives on the new socket.
fn hello_on_listener(env: &mut Env) -> T {
    let before = env.counters();
    for fast_open in [false, true] {
        for cuts in [&[][..], &[300]] {
            let p = port();
            let l = listen(NS_S, ADDR_S, p);
            let (option, value) = if fast_open {
                (libc::TCP_FASTOPEN, 8)
            } else {
                (libc::TCP_DEFER_ACCEPT, 5)
            };
            tcp_option(l.as_raw_fd(), option, value);
            let scfg = server_cfg(env, &[], false);
            let ccfg = client_cfg(env, &[], "ca.pem", None);
            let srv = in_ns(NS_S, move || serve_tls(l.accept().expect("accept").0, scfg));
            let cli = in_ns(NS_C, move || {
                let s = if fast_open {
                    connect_with_data(p)
                } else {
                    TcpStream::connect(sa(ADDR_S, p)).expect("connect")
                };
                client_tls(s, ccfg, cuts)
            });
            let (c, s) = (cli.join().expect("client"), srv.join().expect("server"));
            check!(c.err.is_none() && s.err.is_none());
            expect_pair(env, p, &OK13)?;
            let (c, s) = env.pair(p)?;
            // The first segment was on the listener.
            check!(s.sock_cookie >> 63 == 1);
            for dir in [0, 1] {
                eq!(
                    env.chunks(s.sock_cookie, dir),
                    env.chunks(c.sock_cookie, dir)
                );
            }
        }
    }
    eq!(
        env.counters().get(Counter::EPITAXY_CNT_MISSED_ON_LISTENER),
        before.get(Counter::EPITAXY_CNT_MISSED_ON_LISTENER)
    );

    // Too many connections at the same time push the state out of the map.
    let p = port();
    let l = listen(NS_S, ADDR_S, p);
    tcp_option(l.as_raw_fd(), libc::TCP_DEFER_ACCEPT, 5);
    let (scfg, ccfg) = (
        server_cfg(env, &[], false),
        client_cfg(env, &[], "ca.pem", None),
    );
    let map = format!("{PINS}/maps/abi-{}/early_conns", abi::VERSION);
    let map = MapHandle::from_pinned_path(map).expect("early_conns");
    let srv = in_ns(NS_S, move || {
        let s = l.accept().expect("accept").0;
        for k in map.keys().collect::<Vec<_>>() {
            map.delete(&k).expect("delete");
        }
        serve_tls(s, scfg)
    });
    let cli = in_ns(NS_C, move || {
        client_tls(
            TcpStream::connect(sa(ADDR_S, p)).expect("connect"),
            ccfg,
            &[],
        )
    });
    let (c, s) = (cli.join().expect("client"), srv.join().expect("server"));
    check!(c.err.is_none() && s.err.is_none());
    eq!(
        env.counters().get(Counter::EPITAXY_CNT_MISSED_ON_LISTENER),
        before.get(Counter::EPITAXY_CNT_MISSED_ON_LISTENER) + 1
    );
    Ok(())
}

/// The hook can see one ClientHello on the listener and then on the new socket. The state from the
/// listener continues, but not the state of an earlier connection between the same ports.
fn hello_after_listener(env: &mut Env) -> T {
    let path = format!("{PINS}/maps/abi-{}/early_conns", abi::VERSION);
    for same in [true, false] {
        let p = port();
        let l = listen(NS_S, ADDR_S, p);
        let scfg = server_cfg(env, &[], false);
        let srv = in_ns(NS_S, move || rustls_server(l, scfg));
        let ccfg = client_cfg(env, &[], "ca.pem", None);
        let map = MapHandle::from_pinned_path(&path).expect("early_conns");
        let cli = in_ns(NS_C, move || {
            let wire = packet_socket();
            let s = TcpStream::connect(sa(ADDR_S, p)).expect("connect");
            let mut frame = [0u8; 2048];
            while (&wire).read(&mut frame).expect("SYN") < 54
                || frame[36..38] != p.to_be_bytes()
                || frame[47] != 2
            {}
            let syn = u32::from_be_bytes(frame[38..42].try_into().expect("sequence"));
            let mut early = abi::Conn {
                role: 2,
                transport: 1,
                state: abi::ConnState::EPITAXY_ST_HANDSHAKE.0 as u8,
                early: 1,
                start_ns: 1,
                ..abi::Conn::default()
            };
            early.sh.need = 4;
            early.dir[0].isn = syn.wrapping_add(if same { 1 } else { 9 });
            early.dir[0].next_seq = early.dir[0].isn;
            early.dir[0].flags = 1;
            let mut key = [0u8; 40];
            key[..4].copy_from_slice(&[10, 231, 0, 1]);
            key[16..20].copy_from_slice(&[10, 231, 0, 2]);
            let from = s.local_addr().expect("address").port();
            key[32..].copy_from_slice(&(u64::from(p) << 16 | u64::from(from)).to_ne_bytes());
            map.update(&key, abi::bytes(&early), MapFlags::ANY)
                .expect("early state");
            let r = client_tls(s, ccfg, &[]);
            let left = map.lookup(&key, MapFlags::ANY).expect("early_conns");
            (r, left.is_some())
        });
        let ((c, left), s) = (cli.join().expect("client"), srv.join().expect("server"));
        check!(c.err.is_none() && s.err.is_none());
        check!(!left);
        expect_pair(env, p, &OK13)?;
        eq!(env.pair(p)?.1.sock_cookie >> 63 == 1, same);
    }
    Ok(())
}

fn tcp_option(fd: i32, option: libc::c_int, value: libc::c_int) {
    // SAFETY: setsockopt with an int value.
    let r = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            option,
            (&raw const value).cast(),
            size_of::<libc::c_int>() as u32,
        )
    };
    assert_eq!(r, 0, "setsockopt: {}", io::Error::last_os_error());
}

/// A socket that sends its SYN with the first data.
fn connect_with_data(p: u16) -> TcpStream {
    // SAFETY: a new socket, and connect with a valid address.
    unsafe {
        let s = TcpStream::from_raw_fd(libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0));
        tcp_option(s.as_raw_fd(), libc::TCP_FASTOPEN_CONNECT, 1);
        let mut a: libc::sockaddr_in = std::mem::zeroed();
        a.sin_family = libc::AF_INET as u16;
        a.sin_port = p.to_be();
        a.sin_addr.s_addr = u32::from_ne_bytes([10, 231, 0, 1]);
        let r = libc::connect(
            s.as_raw_fd(),
            (&raw const a).cast(),
            size_of::<libc::sockaddr_in>() as u32,
        );
        assert_eq!(r, 0, "connect: {}", io::Error::last_os_error());
        s
    }
}

/// A plaintext exchange, then TLS on the same connection. `c` and `s` are the
/// bytes that the client and the server send before the ClientHello.
fn upgrade(env: &mut Env, c: Vec<u8>, s: Vec<u8>) -> Result<u16, String> {
    let p = port();
    let l = listen(NS_S, ADDR_S, p);
    let scfg = server_cfg(env, &[], false);
    let ccfg = client_cfg(env, &[], "ca.pem", None);
    let (cn, sn) = (c.len(), s.len());
    let srv = in_ns(NS_S, move || {
        let (mut sock, _) = l.accept().expect("accept");
        let mut b = vec![0u8; cn];
        sock.read_exact(&mut b).expect("read preamble");
        sock.write_all(&s).expect("write preamble");
        serve_tls(sock, scfg)
    });
    let cli = in_ns(NS_C, move || {
        let mut sock = TcpStream::connect(sa(ADDR_S, p)).expect("connect");
        sock.write_all(&c).expect("write preamble");
        let mut b = vec![0u8; sn];
        sock.read_exact(&mut b).expect("read preamble");
        client_tls(sock, ccfg, &[])
    });
    let (c, s) = (cli.join().expect("client"), srv.join().expect("server"));
    if c.err.is_some() || s.err.is_some() {
        return Err(format!("upgrade: client {:?}, server {:?}", c.err, s.err));
    }
    Ok(p)
}

/// The fast path skips sockets that moved more than EPITAXY_PREAMBLE_MAX
/// (16,384) bytes. A STARTTLS preamble stays below it.
fn starttls_preamble(env: &mut Env) -> T {
    // PostgreSQL: 8-byte SSLRequest, 1-byte 'S'.
    let p = upgrade(env, vec![0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f], b"S".to_vec())?;
    expect_pair(env, p, &OK13)?;
    // 16,000 bytes in each direction stay below the bound. The kernel counts
    // the SYN in bytes_acked, so 16,384 data bytes are already above it.
    let p = upgrade(env, vec![b'c'; 16000], vec![b's'; 16000])?;
    expect_pair(env, p, &OK13)?;
    // After 20,000 bytes the ClientHello is not inspected.
    let p = upgrade(env, vec![b'c'; 20000], vec![b's'; 20000])?;
    let deadline = Instant::now() + Duration::from_millis(500);
    while Instant::now() < deadline {
        env.poll();
    }
    let (c, s) = env.summaries(p);
    eq!((c.len(), s.len()), (0, 0));
    Ok(())
}

fn ssh_capture(env: &mut Env) -> T {
    let p = port();
    let l = listen(NS_S, ADDR_S, p);
    let mut sb = b"SSH-2.0-OpenSSH_9.9 epitaxy\r\n".to_vec();
    sb.extend(vec![0x21; 10000]);
    let mut cb = b"SSH-2.0-epitaxy-test\r\n".to_vec();
    cb.extend(vec![0x43; 10000]);
    let (sb2, cb2) = (sb.clone(), cb.clone());
    let srv = in_ns(NS_S, move || {
        let (mut s, _) = l.accept().expect("accept");
        s.write_all(&sb2).expect("write");
        let mut v = vec![0u8; cb2.len()];
        s.read_exact(&mut v).expect("read");
    });
    let cli = in_ns(NS_C, move || {
        let mut s = TcpStream::connect(sa(ADDR_S, p)).expect("connect");
        s.write_all(&cb).expect("write");
        let mut v = vec![0u8; sb.len()];
        s.read_exact(&mut v).expect("read");
    });
    cli.join().expect("client");
    srv.join().expect("server");
    let deadline = Instant::now() + Duration::from_secs(5);
    let all = loop {
        env.poll();
        let all: Vec<ConnSummary> = env
            .seen
            .iter()
            .filter_map(|e| {
                if let Event::Summary(s) = e {
                    Some(*s)
                } else {
                    None
                }
            })
            .filter(|s| s.transport == 3 && (s.local_port == p || s.remote_port == p))
            .collect();
        // A chunk can follow its summary by one poll: a reader stops at a record that another
        // CPU has reserved and not yet submitted.
        let captured = all
            .iter()
            .all(|s| (0..2).all(|d| env.chunks(s.sock_cookie, d).len() == 8192));
        if (all.len() == 2 && captured) || Instant::now() > deadline {
            break all;
        }
    };
    eq!(all.len(), 2);
    let (mut sbr, mut cbr) = (
        b"SSH-2.0-OpenSSH_9.9 epitaxy\r\n".to_vec(),
        b"SSH-2.0-epitaxy-test\r\n".to_vec(),
    );
    sbr.extend(vec![0x21; 10000]);
    cbr.extend(vec![0x43; 10000]);
    for s in &all {
        eq!(
            (s.role, s.outcome, s.close_kind),
            (0, out(Outcome::EPITAXY_OUT_UNKNOWN), 0)
        );
        let (sent, recv) = if s.local_port == p {
            (&sbr, &cbr)
        } else {
            (&cbr, &sbr)
        };
        eq!(env.chunks(s.sock_cookie, 0), sent[..8192].to_vec());
        eq!(env.chunks(s.sock_cookie, 1), recv[..8192].to_vec());
    }
    Ok(())
}

fn quic_initial(version: u32, ty: u8, len: usize, tag: u8) -> Vec<u8> {
    let mut v = vec![0xc0 | (ty << 4)];
    v.extend_from_slice(&version.to_be_bytes());
    // Two connection IDs of length 0.
    v.extend_from_slice(&[0, 0]);
    v.resize(len, tag);
    v
}

fn quic_sampling(env: &mut Env) -> T {
    const UDP_SEGMENT: libc::c_int = 103;
    const UDP_GRO: libc::c_int = 104;
    let p = port();
    let v2 = 0x6b3343cf;
    sh(&format!(
        "ip netns exec {NS_S} ethtool -K {IF_S} gro on >/dev/null 2>&1"
    ))?;
    let rx = in_ns(NS_S, move || {
        let s = UdpSocket::bind(sa(ADDR_S, p)).expect("bind");
        let one: libc::c_int = 1;
        // SAFETY: setsockopt with an int value.
        unsafe {
            libc::setsockopt(
                s.as_raw_fd(),
                libc::IPPROTO_UDP,
                UDP_GRO,
                (&one as *const libc::c_int).cast(),
                4,
            )
        };
        s
    })
    .join()
    .expect("rx");
    let rx_addr = rx.local_addr().expect("addr");
    let client = in_ns(NS_C, move || {
        let s = UdpSocket::bind("10.231.0.2:0").expect("bind");
        let seg: libc::c_int = 1200;
        // SAFETY: setsockopt with an int value.
        unsafe {
            libc::setsockopt(
                s.as_raw_fd(),
                libc::IPPROTO_UDP,
                UDP_SEGMENT,
                (&seg as *const libc::c_int).cast(),
                4,
            )
        };
        // Three v1 Initials in one GSO send, then six more: eight per direction are kept.
        let batch: Vec<u8> = (0..3u8).flat_map(|i| quic_initial(1, 0, 1200, i)).collect();
        s.send_to(&batch, rx_addr).expect("gso send");
        for i in 3..9 {
            s.send_to(&quic_initial(1, 0, 1200, i), rx_addr)
                .expect("send");
        }
        s
    })
    .join()
    .expect("client");
    let caddr = client.local_addr().expect("addr");
    let mut buf = [0u8; 8000];
    let mut got = 0;
    rx.set_read_timeout(Some(Duration::from_secs(2)))
        .expect("timeout");
    while got < 9 * 1200 {
        got += rx.recv(&mut buf).map_err(|e| e.to_string())?;
    }
    // The server answers with a v2 Retry, then a short header.
    rx.send_to(&quic_initial(v2, 0, 300, 9), caddr)
        .map_err(|e| e.to_string())?;
    rx.send_to(&[0x41, 1, 2, 3, 4, 5, 6, 7], caddr)
        .map_err(|e| e.to_string())?;
    rx.send_to(&[0x41, 1, 2, 3, 4, 5, 6, 7], caddr)
        .map_err(|e| e.to_string())?;
    let deadline = Instant::now() + Duration::from_secs(3);
    let q = loop {
        env.poll();
        let q: Vec<abi::QuicDatagram> = env
            .seen
            .iter()
            .filter_map(|e| {
                if let Event::Quic(q) = e {
                    Some(**q)
                } else {
                    None
                }
            })
            .filter(|q| q.local_port == p || q.key.peer_port == p)
            .collect();
        if q.len() >= 18 || Instant::now() > deadline {
            break q;
        }
    };
    let client_tx: Vec<_> = q
        .iter()
        .filter(|q| q.key.peer_port == p && q.dir == 1)
        .collect();
    let server_rx: Vec<_> = q
        .iter()
        .filter(|q| q.local_port == p && q.dir == 0)
        .collect();
    let server_tx: Vec<_> = q
        .iter()
        .filter(|q| q.local_port == p && q.dir == 1)
        .collect();
    let client_rx: Vec<_> = q
        .iter()
        .filter(|q| q.key.peer_port == p && q.dir == 0)
        .collect();
    eq!(client_tx.len(), 8);
    eq!(
        client_tx[..3]
            .iter()
            .map(|q| q.gso_size)
            .collect::<Vec<_>>(),
        vec![1200; 3]
    );
    check!(
        client_tx
            .iter()
            .enumerate()
            .all(|(i, q)| q.dgram_len == 1200 && q.copied_len == 1200 && q.data()[7] == i as u8)
    );
    eq!(server_rx.len(), 8);
    check!(
        server_rx
            .iter()
            .enumerate()
            .all(|(i, q)| q.dgram_len == 1200 && q.data()[7] == i as u8 && q.version == 1)
    );
    println!(
        "     quic: ingress gso_size {:?}",
        server_rx.iter().map(|q| q.gso_size).collect::<Vec<_>>()
    );
    let short = abi::QuicPkt::EPITAXY_QUIC_SHORT.0 as u8;
    eq!(
        server_tx
            .iter()
            .map(|q| (q.pkt_type, q.version))
            .collect::<Vec<_>>(),
        vec![(abi::QuicPkt::EPITAXY_QUIC_RETRY.0 as u8, v2), (short, 0)]
    );
    eq!(
        client_rx.iter().map(|q| q.pkt_type).collect::<Vec<_>>(),
        vec![abi::QuicPkt::EPITAXY_QUIC_RETRY.0 as u8, short]
    );
    // A v2 Initial on a new flow.
    let rx2 = in_ns(NS_C, move || {
        let s = UdpSocket::bind("10.231.0.2:0").expect("bind");
        s.send_to(&quic_initial(v2, 1, 1250, 7), rx_addr)
            .expect("send");
        s
    })
    .join()
    .expect("v2");
    let v2port = rx2.local_addr().expect("addr").port();
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        env.poll();
        let n = env
            .seen
            .iter()
            .filter(|e| matches!(e, Event::Quic(q) if q.version == v2 && q.pkt_type == 0 && (q.key.peer_port == v2port || q.local_port == v2port)))
            .count();
        if n >= 1 {
            return Ok(());
        }
        if Instant::now() > deadline {
            return Err("no v2 Initial record".into());
        }
    }
}

fn verifier_cost(env: &mut Env) -> T {
    for v in env.probe().verified_insns().map_err(|e| e.to_string())? {
        println!("     verified_insns {} {}", v.program, v.verified_insns);
        // Twice the cost of the first implementation. A larger value needs review.
        let budget = if v.program == "epitaxy_sockops" {
            2000
        } else {
            50000
        };
        if v.verified_insns > budget {
            return Err(format!(
                "{} verified {} instructions, budget {budget}",
                v.program, v.verified_insns
            ));
        }
    }
    Ok(())
}

fn restart_swaps_programs(env: &mut Env) -> T {
    // A second load on the same pins swaps the programs and keeps the maps.
    let ids = |p: &str| fs::read_dir(p).map(|d| d.count()).unwrap_or(0);
    let maps_before = ids(&format!("{PINS}/maps/abi-{}", abi::VERSION));
    let second = Probe::load(&Options {
        cgroup: CGROUP.into(),
        pin_root: PINS.into(),
        skip_own_cgroup: false,
    })
    .map_err(|e| e.to_string())?;
    eq!(ids(&format!("{PINS}/links")), 3);
    eq!(
        ids(&format!("{PINS}/maps/abi-{}", abi::VERSION)),
        maps_before
    );
    // The first probe's counters map is the same map.
    eq!(
        second.counters().map_err(|e| e.to_string())?,
        env.counters()
    );
    drop(second);
    // Traffic still flows through the swapped programs.
    tls13_rustls(env)
}

type Case = (&'static str, fn(&mut Env) -> T);

fn main() {
    let tests: &[Case] = &[
        ("verifier_cost", verifier_cost),
        ("guard_self_test", guard_self_test),
        ("tls13/rustls", tls13_rustls),
        ("tls13/ipv6", tls13_ipv6),
        ("tls13/openssl", tls13_openssl),
        ("tls13/cross", tls13_cross),
        ("tls13/client_alert_large_flight", client_alert_large_flight),
        (
            "tls13/server_rejects_client_cert",
            server_rejects_client_cert,
        ),
        ("tls13/close_without_alert", close_without_alert),
        ("tls13/half_rtt", half_rtt),
        ("tls13/hello_retry", hello_retry),
        ("tls13/resumption", resumption),
        ("tls12", tls12),
        ("segments/client_hello", client_hello_segments),
        ("segments/offloads", offloads),
        ("segments/netem", netem),
        ("segments/late_client_hello", late_client_hello),
        ("guard/strict_server", kernel_guard),
        ("guard/client_shapes", guard_client_shapes),
        ("guard/reordered", guard_reordered),
        ("guard/half_closed", guard_half_closed),
        ("guard/multipath", guard_multipath),
        ("guard/plaintext", guard_plaintext),
        ("guard/unparsed", guard_unparsed),
        ("tcp/hello_on_listener", hello_on_listener),
        ("tcp/hello_after_listener", hello_after_listener),
        ("tls13/starttls_preamble", starttls_preamble),
        ("ssh/capture", ssh_capture),
        ("quic/sampling", quic_sampling),
        ("loader/restart", restart_swaps_programs),
    ];
    let filter = std::env::args().nth(1).filter(|a| !a.starts_with('-'));
    let mut env = match Env::new() {
        Ok(e) => e,
        Err(e) => {
            eprintln!("bpf-net: setup: {e}");
            std::process::exit(1);
        }
    };
    let (mut pass, mut fail) = (0, 0);
    for (name, t) in tests {
        if filter.as_deref().is_some_and(|f| !name.contains(f)) {
            continue;
        }
        match t(&mut env) {
            Ok(()) => {
                pass += 1;
                println!("ok   {name}");
            }
            Err(e) => {
                fail += 1;
                println!("FAIL {name}: {e}");
            }
        }
    }
    drop(env);
    println!("bpf-net: {pass} passed, {fail} failed");
    if fail > 0 {
        std::process::exit(1);
    }
}
