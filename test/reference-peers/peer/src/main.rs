// SPDX-License-Identifier: Apache-2.0

//! `reference-peer`: TLS 1.3 client and server peers for the alpha certificate features.
//! They are test infrastructure for Valence and are not hardened for
//! production use.
//!
//! - `composite`: Composite ML-DSA (RFC 10073) certificates and CertificateVerify, on rustls with
//!   the aws-lc-rs provider and a composite signing key and verifier.
//! - `tai`: TLS Trust Anchor Identifiers (draft-ietf-tls-trust-anchor-ids-08) and intermediate
//!   elision, on the native BoringSSL implementation.
//! - `mtc`: Merkle Tree Certificates (draft-ietf-plants-merkle-tree-certs-09) on BoringSSL,
//!   verified against landmark subtrees from a trust bundle file.
//!
//! Every handshake prints one JSON line to standard output.

// The agent's composite module, so that the agent and the peers share one implementation. The
// peers load keys and do not generate them.
#[allow(dead_code)]
#[path = "../../../../crates/credential-agent/src/composite.rs"]
mod composite;

mod boring_tls;
mod composite_tls;
mod mtc;
mod pem;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::time::Duration;

use clap::{Args, Parser, Subcommand, ValueEnum};
use serde_json::{Value, json};

#[derive(Parser)]
#[command(about = "TLS 1.3 reference peers for Valence tests")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Accepts TLS 1.3 connections, writes "ok" and closes each one.
    Serve(ServeArgs),
    /// Connects, completes the handshake and reads until the server closes.
    Connect(ConnectArgs),
    /// Verifies a Merkle Tree certificate against a trust bundle, without TLS.
    VerifyMtc {
        #[arg(long)]
        trust_bundle: PathBuf,
        #[arg(long)]
        cert: PathBuf,
        #[arg(long)]
        server_name: String,
    },
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Feature {
    Composite,
    Tai,
    Mtc,
}

#[derive(Args)]
struct ServeArgs {
    #[arg(long, value_enum)]
    tls: Feature,
    #[arg(long, default_value = "0.0.0.0:8443")]
    listen: String,
    /// composite: a PEM chain. tai and mtc: a PEM credential list with CERTIFICATE PROPERTIES
    /// (draft-ietf-tls-trust-anchor-ids-08 section 7.5). With --fallback, the list may be missing.
    /// The server reads all files again for each connection, so it follows a rotation.
    #[arg(long)]
    credentials: PathBuf,
    /// The PKCS #8 PEM private key of the leaf.
    #[arg(long)]
    key: PathBuf,
    /// tai and mtc: a PEM chain that serves peers whose trust anchors match no credential.
    #[arg(long)]
    fallback: Option<PathBuf>,
    /// composite: require a client certificate from these PEM roots.
    #[arg(long)]
    client_ca: Option<PathBuf>,
    /// Exit after this many handshakes.
    #[arg(long)]
    count: Option<u64>,
}

#[derive(Args)]
struct ConnectArgs {
    #[arg(long, value_enum)]
    tls: Feature,
    #[arg(long)]
    addr: String,
    #[arg(long)]
    server_name: String,
    /// PEM trust anchors. tai: roots and short-lived intermediates whose subjects are trust
    /// anchor IDs. mtc: MTC CA certificates and landmark certificates. Read before each attempt.
    /// Repeat it to join files, for example a classical root and a ClusterTrustBundle projection.
    /// A file that does not exist yet adds nothing.
    #[arg(long, required = true)]
    trust_bundle: Vec<PathBuf>,
    /// composite: a client certificate chain for mutual TLS.
    #[arg(long, requires = "key")]
    cert: Option<PathBuf>,
    #[arg(long)]
    key: Option<PathBuf>,
    /// tai and mtc: do not send the trust_anchors extension.
    #[arg(long)]
    no_trust_anchors: bool,
    /// composite: use the default aws-lc-rs provider, which has no Composite ML-DSA support.
    #[arg(long)]
    without_composite: bool,
    /// mtc: verify with the BoringSSL Merkle Tree certificate verifier, which accepts
    /// standalone certificates only.
    #[arg(long)]
    native_verify: bool,
    #[arg(long, default_value_t = 1)]
    repeat: u32,
    #[arg(long, default_value_t = 1000)]
    interval_ms: u64,
}

fn main() {
    let cli = Cli::parse();
    let code = match cli.cmd {
        Cmd::Serve(a) => match serve(&a) {
            Ok(()) => 0,
            Err(e) => {
                print_line(&json!({"ok": false, "error": e}));
                1
            }
        },
        Cmd::Connect(a) => {
            let mut ok = false;
            for i in 0..a.repeat {
                if i > 0 {
                    std::thread::sleep(Duration::from_millis(a.interval_ms));
                }
                let r = connect(&a);
                ok = r["ok"] == true;
                print_line(&r);
            }
            if ok { 0 } else { 1 }
        }
        Cmd::VerifyMtc {
            trust_bundle,
            cert,
            server_name,
        } => {
            let r = mtc::verify_files(&trust_bundle, &cert, &server_name);
            let ok = r["ok"] == true;
            print_line(&r);
            if ok { 0 } else { 1 }
        }
    };
    std::process::exit(code);
}

fn print_line(v: &Value) {
    let mut out = std::io::stdout().lock();
    // A closed standard output leaves nothing to report to.
    let _ = writeln!(out, "{v}").and_then(|()| out.flush());
}

/// A server for one feature: it completes the handshake on a stream and reports it.
pub trait Server: Send + Sync {
    fn handshake(&self, tcp: TcpStream) -> Result<Value, String>;
}

/// Builds the server from the current files. The kubelet and the credential agent replace all
/// files of a volume at once through the symlink `..data`, so the paths resolve through one
/// target of it. A target that disappears during the read is a rotation: the next try sees the new one.
fn load(a: &ServeArgs) -> Result<Box<dyn Server>, String> {
    let pin = |p: &std::path::Path| {
        p.parent()
            .and_then(|d| std::fs::canonicalize(d.join("..data")).ok())
            .zip(p.file_name())
            .map_or_else(|| p.to_owned(), |(d, f)| d.join(f))
    };
    let build = || -> Result<Box<dyn Server>, String> {
        let (credentials, key) = (pin(&a.credentials), pin(&a.key));
        Ok(match a.tls {
            Feature::Composite => Box::new(composite_tls::Server::new(
                &credentials,
                &key,
                a.client_ca.as_deref(),
            )?),
            Feature::Tai | Feature::Mtc => Box::new(boring_tls::Server::new(
                &credentials,
                &key,
                a.fallback.as_deref().map(pin).as_deref(),
            )?),
        })
    };
    build().or_else(|_| build())
}

fn serve(a: &ServeArgs) -> Result<(), String> {
    load(a)?;
    let listener =
        TcpListener::bind(&a.listen).map_err(|e| format!("listen on {}: {e}", a.listen))?;
    print_line(
        &json!({"event": "listening", "addr": listener.local_addr().map_err(|e| e.to_string())?.to_string()}),
    );
    let mut handles = Vec::new();
    for (n, tcp) in listener.incoming().enumerate() {
        let tcp = tcp.map_err(|e| format!("accept: {e}"))?;
        let server = load(a);
        handles.push(std::thread::spawn(move || {
            let peer = tcp.peer_addr().map(|a| a.to_string()).unwrap_or_default();
            let mut r = match server.and_then(|s| s.handshake(tcp)) {
                Ok(v) => v,
                Err(e) => json!({"ok": false, "error": e}),
            };
            r["event"] = json!("handshake");
            r["peer"] = json!(peer);
            print_line(&r);
        }));
        if a.count.is_some_and(|c| n as u64 + 1 >= c) {
            break;
        }
    }
    for h in handles {
        h.join().map_err(|_| "a connection thread panicked")?;
    }
    Ok(())
}

fn connect(a: &ConnectArgs) -> Value {
    let r = (|| {
        let tcp = TcpStream::connect(&a.addr).map_err(|e| format!("connect to {}: {e}", a.addr))?;
        tcp.set_read_timeout(Some(Duration::from_secs(10)))
            .map_err(|e| e.to_string())?;
        match a.tls {
            Feature::Composite => composite_tls::connect(a, tcp),
            Feature::Tai | Feature::Mtc => boring_tls::connect(a, tcp),
        }
    })();
    match r {
        Ok(mut v) => {
            v["ok"] = json!(true);
            v
        }
        Err(e) => json!({"ok": false, "error": e}),
    }
}

/// Writes "ok" after the handshake and closes, so that the client sees application data.
fn finish_server<S: Read + Write>(mut s: S) -> Result<(), String> {
    s.write_all(b"ok\n")
        .and_then(|()| s.flush())
        .map_err(|e| format!("write: {e}"))
}

/// Reads the server reply until the server closes.
fn finish_client<S: Read>(mut s: S) -> Result<String, String> {
    let mut buf = Vec::new();
    match s.read_to_end(&mut buf) {
        Ok(_) => Ok(String::from_utf8_lossy(&buf).into_owned()),
        // A peer that closes without close_notify still delivered its reply.
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && !buf.is_empty() => {
            Ok(String::from_utf8_lossy(&buf).into_owned())
        }
        Err(e) => Err(format!("read: {e}")),
    }
}
