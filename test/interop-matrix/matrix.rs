// SPDX-License-Identifier: Apache-2.0

//! Handshakes between TLS implementations, and what the probe says about them.
//!
//! The matrix has two parts. Every server meets every client, both as installed, over IPv4: once
//! with an ECDSA chain and once with an ML-DSA-65 chain. Then each peer, in each role, meets each
//! feature once: the partner is an implementation with another TLS library that has the feature.
//! `support.json` holds the expected result of each cell, and the run fails when a cell differs,
//! in either direction.
//!
//! Each cell also compares what both peers print with what the probe reports for both ends.
//!
//! Peers run from the unpacked file systems of pinned images, in the cgroup of a pod. Every cell
//! has its own server address and its own client prefix, so the cells run at the same time and
//! the probe flows of a cell are known by their addresses. `run.sh` starts this as root.

#[path = "../probe/peers.rs"]
mod peers;
#[path = "../probe/rig.rs"]
mod rig;

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::io::{Read, Write as _};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use proto::agility::v1::{FlowCryptoSummary, Role};
use rig::{Rig, T, brief, handshakes, pod, sh, sum, until};
use serde::{Deserialize, Serialize};

const NAME: &str = "wt-suites-interop";
const PORT: u16 = 8443;
const SERVER_UID: &str = "11111111-2222-4333-8444-000000000001";
const CLIENT_UID: &str = "11111111-2222-4333-8444-000000000002";
const SUPPORT: &str = "test/interop-matrix/support.json";

const GROUPS: &[&str] = &[
    "x25519",
    "secp256r1",
    "X25519MLKEM768",
    "SecP256r1MLKEM768",
    "SecP384r1MLKEM1024",
    "MLKEM768",
    "MLKEM1024",
];
const OTHER_FEATURES: &[&str] = &[
    "ML-DSA-44",
    "ML-DSA-65",
    "ML-DSA-87",
    "ML-DSA-65 from an ECDSA CA",
    "ML-DSA-65 before ECDSA",
    "TLS 1.2",
    "TLS 1.3",
    "IPv6",
    "HelloRetryRequest",
    "Resumption TLS 1.2",
    "Resumption TLS 1.3",
    "HTTP/3",
];
const SSH_KEX: &[&str] = &[
    "curve25519-sha256",
    "sntrup761x25519-sha512",
    "mlkem768x25519-sha256",
    "mlkem768nistp256-sha256",
    "mlkem1024nistp384-sha384",
];

#[derive(Serialize, Deserialize)]
struct Support {
    peers: Vec<PeerInfo>,
    /// Paragraphs for the documentation.
    notes: Vec<String>,
    /// Certificate, server, client, result.
    pairs: BTreeMap<String, BTreeMap<String, BTreeMap<String, String>>>,
    /// Peer, role, feature, result.
    features: BTreeMap<String, BTreeMap<String, BTreeMap<String, String>>>,
}

#[derive(Serialize, Deserialize, Clone)]
struct PeerInfo {
    id: String,
    name: String,
    /// Peers with the same library are no evidence for each other.
    library: String,
    roles: Vec<String>,
    /// Empty for a peer that the suite builds, and for OpenSSH of the host.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    image: String,
}

/// What one end of a cell must do.
#[derive(Clone, Default, Debug)]
struct Setup {
    groups: Vec<&'static str>,
    version: Option<&'static str>,
    certs: Vec<&'static str>,
    quic: bool,
    /// Connections; the second one resumes.
    count: usize,
}

struct Cell {
    server: String,
    client: String,
    /// The certificate for a pair with both defaults.
    feature: &'static str,
    /// The role of the peer that the feature is about. Empty for a pair.
    role: &'static str,
}

impl Cell {
    fn name(&self) -> String {
        match (self.feature, self.role) {
            (c, "") => format!("pair {c}/server {}/client {}", self.server, self.client),
            (f, "server") => format!("{f}/server {}/client {}", self.server, self.client),
            (f, _) => format!("{f}/client {}/server {}", self.client, self.server),
        }
    }

    fn setup(&self) -> Setup {
        let mut s = Setup {
            certs: vec!["ECDSA"],
            count: 1,
            ..Default::default()
        };
        match self.feature {
            "ML-DSA-65 before ECDSA" => s.certs = vec!["ML-DSA-65", "ECDSA"],
            "ML-DSA-65 from an ECDSA CA" => s.certs = vec!["mixed"],
            f if f.starts_with("ML-DSA") => s.certs = vec![f],
            // No client sends a key share for this group unasked, and every client offers it.
            "HelloRetryRequest" => (s.groups, s.version) = (vec!["secp256r1"], Some("1.3")),
            "TLS 1.2" => s.version = Some("1.2"),
            "TLS 1.3" => s.version = Some("1.3"),
            "Resumption TLS 1.2" => (s.version, s.count) = (Some("1.2"), 2),
            "Resumption TLS 1.3" => (s.version, s.count) = (Some("1.3"), 2),
            "HTTP/3" => s.quic = true,
            f if GROUPS.contains(&f) => (s.groups, s.version) = (vec![f], Some("1.3")),
            _ => {}
        }
        s
    }
}

/// What a peer prints about a connection.
#[derive(Default, Debug, Clone, PartialEq)]
struct Report {
    version: Option<u16>,
    group: Option<u16>,
    cert: Option<&'static str>,
    resumed: Option<bool>,
}

fn version(s: &str) -> Option<u16> {
    Some(match s.trim() {
        "TLSv1.3" | "0304" => 0x0304,
        "TLSv1.2" | "0303" => 0x0303,
        _ => return None,
    })
}

/// The codepoint of a group in the spelling of any of the peers.
fn group(s: &str) -> Option<u16> {
    let s = s.trim().trim_end_matches(',');
    if let Some(hex) = s.strip_prefix("0x") {
        return u16::from_str_radix(hex, 16).ok();
    }
    registry::groups()
        .iter()
        .find(|g| {
            g.name.eq_ignore_ascii_case(s)
                || g.envoy_name
                    .as_deref()
                    .is_some_and(|n| n.eq_ignore_ascii_case(s))
        })
        .map(|g| g.codepoint)
        .or(match s {
            "prime256v1" | "P-256" => Some(0x0017),
            _ => None,
        })
}

fn certificate(s: &str) -> Option<&'static str> {
    let s = s
        .to_ascii_lowercase()
        .replace(['-', '_'], "")
        .replace("cn=", "");
    ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]
        .into_iter()
        .find(|n| s.contains(&n.to_ascii_lowercase().replace('-', "")))
        .or_else(|| (s.starts_with("ec") || s == "idecpublickey").then_some("ECDSA"))
}

/// The words after `key` up to the end of the line or one of `end`, from the last line that has it.
fn after<'a>(text: &'a str, key: &str, end: &[char]) -> Option<&'a str> {
    text.lines().rev().find_map(|l| {
        let v = &l[l.find(key)? + key.len()..];
        Some(v.split(end).next().unwrap_or(v).trim())
    })
}

/// The line that the peers of this suite and the logs of the proxies print.
fn result_line(text: &str) -> Report {
    let f = |key| after(text, key, &[' ', '"']).filter(|v| !v.is_empty() && *v != "-");
    Report {
        version: f("version=").and_then(version),
        group: f("group=")
            .and_then(|g| group(&format!("0x{g}")).or_else(|| group(g)))
            .filter(|g| *g != 0),
        cert: f("cert=").and_then(certificate),
        resumed: f("resumed=").map(|r| matches!(r, "true" | "r" | "1")),
    }
}

fn s_client_report(text: &str) -> Report {
    let last = &text[text.rfind("CONNECTED(").unwrap_or(0)..];
    Report {
        version: after(last, "New, ", &[','])
            .or(after(last, "Reused, ", &[',']))
            .and_then(version),
        group: after(last, "Negotiated TLS1.3 group: ", &[])
            .or(after(last, "Temp Key: ", &[]).map(|k| {
                k.trim_start_matches("ECDH, ")
                    .split(',')
                    .next()
                    .unwrap_or(k)
            }))
            .and_then(group),
        cert: after(last, "Peer signature type: ", &[]).and_then(certificate),
        resumed: Some(last.contains("Reused, ")),
    }
}

fn curl_report(text: &str) -> Report {
    let l = after(text, "SSL connection using ", &[]).unwrap_or_default();
    let v: Vec<&str> = l.split(" / ").collect();
    Report {
        version: v.first().and_then(|v| version(v)),
        group: v.get(2).and_then(|g| group(g)),
        cert: v.get(3).and_then(|c| certificate(c)),
        resumed: Some(text.contains("SSL reusing session")),
    }
}

// ---------------------------------------------------------------- peers

/// Files of the suite: the certificates, the built peers and the image file systems.
struct Files {
    dir: PathBuf,
    images: BTreeMap<String, PathBuf>,
    exe: String,
    gopeer: String,
}

/// Where the image file systems see `Files::dir`.
const MNT: &str = "/mnt";

/// Names of OpenSSL for the groups. The IANA names of the other groups work there.
fn openssl_groups(s: &Setup) -> String {
    let v: Vec<&str> = s
        .groups
        .iter()
        .map(|g| match *g {
            "secp256r1" => "P-256",
            "secp384r1" => "P-384",
            "x25519" => "X25519",
            g => g,
        })
        .collect();
    v.join(":")
}

impl Files {
    /// `script` in the file system of a peer, with positional arguments.
    fn within(&self, peer: &str, script: &str) -> Vec<String> {
        let root = self.images[peer].display();
        let outer = format!(
            "mount -t proc proc {root}/proc && mount --rbind /dev {root}/dev && mount --bind {} {root}{MNT} && \
             exec chroot {root} \"$@\"",
            self.dir.display()
        );
        // The distroless image has no shell, so its commands are plain words.
        let inner: Vec<String> = if peer == "envoy" {
            script.split_whitespace().map(str::to_owned).collect()
        } else {
            vec!["/bin/sh".into(), "-c".into(), script.to_owned()]
        };
        ["unshare", "-m", "sh", "-c", &outer, "sh"]
            .into_iter()
            .map(str::to_owned)
            .chain(inner)
            .collect()
    }

    /// Writes a configuration file and returns its path inside the file systems.
    fn config(&self, cell: usize, name: &str, text: &str) -> T<String> {
        let file = format!("{cell}-{name}");
        fs::write(self.dir.join(&file), text).map_err(|e| e.to_string())?;
        Ok(format!("{MNT}/{file}"))
    }

    fn server(&self, peer: &str, cell: usize, at: SocketAddr, s: &Setup) -> T<Vec<String>> {
        let d = self.dir.display();
        let (ip, port) = (at.ip(), at.port());
        let curves = openssl_groups(s);
        Ok(match peer {
            "go" => {
                let certs: Vec<String> = s.certs.iter().map(|c| format!("{d}/{c}")).collect();
                words(&[
                    &self.gopeer,
                    "-server",
                    "-addr",
                    &at.to_string(),
                    "-certs",
                    &certs.join(","),
                    "-groups",
                    &s.groups.join(","),
                    "-version",
                    s.version.unwrap_or(""),
                    if s.quic { "-quic" } else { "-quic=false" },
                ])
            }
            "rustls" => {
                let certs: Vec<String> = s.certs.iter().map(|c| format!("{d}/{c}")).collect();
                words(&[
                    &self.exe,
                    "rustls",
                    "server",
                    &at.to_string(),
                    &certs.join(","),
                    &s.groups.join(","),
                    s.version.unwrap_or(""),
                    "",
                ])
            }
            "openssl" | "openssl111" => {
                let mut c = format!(
                    "exec openssl s_server -www -accept {at} -cert {MNT}/{0}.crt -key {MNT}/{0}.key",
                    s.certs[0]
                );
                if let Some(second) = s.certs.get(1) {
                    let _ = write!(c, " -dcert {MNT}/{second}.crt -dkey {MNT}/{second}.key");
                }
                if !curves.is_empty() {
                    let _ = write!(c, " -groups {curves}");
                }
                if let Some(v) = s.version {
                    let _ = write!(c, " -tls{}", v.replace('.', "_"));
                }
                self.within(peer, &c)
            }
            "nginx" => {
                let mut tls = String::new();
                for c in &s.certs {
                    let _ = write!(
                        tls,
                        "ssl_certificate {MNT}/{c}.crt; ssl_certificate_key {MNT}/{c}.key; "
                    );
                }
                if !curves.is_empty() {
                    let _ = write!(tls, "ssl_ecdh_curve {curves}; ");
                }
                if let Some(v) = s.version {
                    let _ = write!(tls, "ssl_protocols TLSv{v}; ");
                }
                let kind = if s.quic { "quic" } else { "ssl" };
                let conf = format!(
                    "daemon off; master_process off; pid /mnt/{cell}-nginx.pid; error_log stderr; events {{}}\n\
                     http {{ log_format r 'RESULT version=$ssl_protocol group=$ssl_curve resumed=$ssl_session_reused';\n\
                     access_log /dev/stdout r;\n\
                     server {{ listen {at} {kind}; {tls} location / {{ return 200 ok; }} }} }}\n"
                );
                let path = self.config(cell, "nginx.conf", &conf)?;
                self.within(peer, &format!("exec nginx -c {path}"))
            }
            "haproxy" => {
                let mut bind = format!("bind {}{at} ssl", if s.quic { "quic4@" } else { "" });
                for c in &s.certs {
                    let _ = write!(bind, " crt {MNT}/{c}.pem");
                }
                if !curves.is_empty() {
                    let _ = write!(bind, " curves {curves}");
                }
                if let Some(v) = s.version {
                    let _ = write!(bind, " ssl-min-ver TLSv{v} ssl-max-ver TLSv{v}");
                }
                if s.quic {
                    bind.push_str(" alpn h3");
                }
                let conf = format!(
                    "global\n log stdout format raw local0\n\
                     defaults\n mode http\n timeout client 10s\n timeout connect 1s\n timeout server 1s\n\
                     frontend f\n {bind}\n log global\n option httpclose\n\
                     log-format \"RESULT version=%sslv group=%[ssl_fc_curve] resumed=%[ssl_fc_is_resumed]\"\n\
                     http-request return status 200 content-type text/plain string ok\n"
                );
                let path = self.config(cell, "haproxy.cfg", &conf)?;
                self.within(peer, &format!("exec haproxy -db -f {path}"))
            }
            "envoy" => {
                let certs: Vec<String> = s
                    .certs
                    .iter()
                    .map(|c| {
                        format!(r#"{{certificate_chain: {{filename: "{MNT}/{c}.crt"}}, private_key: {{filename: "{MNT}/{c}.key"}}}}"#)
                    })
                    .collect();
                let common = format!(
                    "tls_certificates: [{}], {}",
                    certs.join(", "),
                    envoy_params(s)
                );
                let hcm = format!(
                    r#"{{name: hcm, typed_config: {{"@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager,
                      codec_type: {}, stat_prefix: s, http_filters: [{{name: envoy.filters.http.router, typed_config: {{"@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router}}}}],
                      access_log: [{{name: a, typed_config: {{"@type": type.googleapis.com/envoy.extensions.access_loggers.stream.v3.StdoutAccessLog,
                        log_format: {{text_format_source: {{inline_string: "RESULT version=%DOWNSTREAM_TLS_VERSION% group=%DOWNSTREAM_TLS_GROUP%\n"}}}}}}}}],
                      route_config: {{virtual_hosts: [{{name: v, domains: ["*"], routes: [{{match: {{prefix: "/"}}, direct_response: {{status: 200, body: {{inline_string: ok}}}},
                        response_headers_to_add: [{{header: {{key: connection, value: close}}}}]}}]}}]}}}}}}"#,
                    if s.quic { "HTTP3" } else { "AUTO" }
                );
                let downstream = format!(
                    r#""@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext, common_tls_context: {{{common}}}"#
                );
                let (udp, socket) = if s.quic {
                    (
                        "udp_listener_config: {quic_options: {}}, ",
                        format!(
                            r#"{{name: q, typed_config: {{"@type": type.googleapis.com/envoy.extensions.transport_sockets.quic.v3.QuicDownstreamTransport, downstream_tls_context: {{{}}}}}}}"#,
                            downstream.split_once(", ").map_or("", |(_, c)| c)
                        ),
                    )
                } else {
                    ("", format!("{{name: t, typed_config: {{{downstream}}}}}"))
                };
                let conf = format!(
                    r#"{{static_resources: {{listeners: [{{name: l, address: {{socket_address: {{address: "{ip}", port_value: {port}, protocol: {}}}}}, {udp}
                      filter_chains: [{{transport_socket: {socket}, filters: [{hcm}]}}]}}]}}}}"#,
                    if s.quic { "UDP" } else { "TCP" }
                );
                let path = self.config(cell, "envoy.yaml", &conf)?;
                self.within(peer, &envoy_command(&path))
            }
            "jdk27" | "jdk11" => {
                let p12 = format!("{MNT}/{}.p12", s.certs[0]);
                self.within(peer, &java(s, &format!("server {ip} {port}"), &p12))
            }
            _ => return Err(format!("{peer} is no server")),
        })
    }

    fn client(&self, peer: &str, cell: usize, to: SocketAddr, s: &Setup) -> T<Vec<String>> {
        let ca = "ca.crt";
        let d = self.dir.display();
        let (ip, port, count) = (to.ip(), to.port(), s.count.to_string());
        let curves = openssl_groups(s);
        Ok(match peer {
            "go" => words(&[
                &self.gopeer,
                "-addr",
                &to.to_string(),
                "-ca",
                &format!("{d}/{ca}"),
                "-groups",
                &s.groups.join(","),
                "-version",
                s.version.unwrap_or(""),
                "-count",
                &count,
                if s.quic { "-quic" } else { "-quic=false" },
            ]),
            "rustls" => words(&[
                &self.exe,
                "rustls",
                "client",
                &to.to_string(),
                &format!("{d}/{ca}"),
                &s.groups.join(","),
                s.version.unwrap_or(""),
                &count,
            ]),
            "openssl" | "openssl111" => {
                let mut c = format!(
                    "openssl s_client -connect {to} -servername server.test -CAfile {MNT}/{ca} -verify_return_error -ign_eof"
                );
                if !curves.is_empty() {
                    let _ = write!(c, " -groups {curves}");
                }
                if let Some(v) = s.version {
                    let _ = write!(c, " -tls{}", v.replace('.', "_"));
                }
                let session = format!("{MNT}/{cell}-session");
                let script = if s.quic {
                    // The tool speaks no HTTP/3. It ends the connection at the end of its input.
                    format!("sleep 0.3 | {} -quic -alpn h3", c.replace(" -ign_eof", ""))
                } else if s.count == 1 {
                    format!(r"printf 'GET / HTTP/1.0\r\n\r\n' | {c}")
                } else {
                    format!(
                        r"r() {{ printf 'GET / HTTP/1.0\r\n\r\n'; }}; r | {c} -sess_out {session} && r | {c} -sess_in {session}"
                    )
                };
                self.within(peer, &script)
            }
            "curl" => {
                let mut c = format!(
                    "exec curl -sSv --cacert {MNT}/{ca} --resolve server.test:{port}:{ip} -H 'Connection: close'"
                );
                if !curves.is_empty() {
                    let _ = write!(c, " --curves {curves}");
                }
                if let Some(v) = s.version {
                    let _ = write!(c, " --tlsv{v} --tls-max {v}");
                }
                for _ in 0..s.count {
                    let _ = write!(c, " https://server.test:{port}/");
                }
                self.within(peer, &c)
            }
            "envoy" => {
                let port = 20_000 + cell;
                let context = format!(
                    r#""@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext, sni: server.test,
                       common_tls_context: {{validation_context: {{trusted_ca: {{filename: "{MNT}/{ca}"}}}}, {}}}"#,
                    envoy_params(s)
                );
                let (socket, http) = if s.quic {
                    (
                        format!(
                            r#"{{name: envoy.transport_sockets.quic, typed_config: {{"@type": type.googleapis.com/envoy.extensions.transport_sockets.quic.v3.QuicUpstreamTransport, upstream_tls_context: {{{}}}}}}}"#,
                            context.split_once(", ").map_or("", |(_, c)| c)
                        ),
                        "http3_protocol_options: {}",
                    )
                } else {
                    (
                        format!("{{name: t, typed_config: {{{context}}}}}"),
                        "http_protocol_options: {}",
                    )
                };
                let conf = format!(
                    r#"{{static_resources: {{listeners: [{{name: l, address: {{socket_address: {{address: 127.0.0.1, port_value: {port}}}}},
                      filter_chains: [{{filters: [{{name: hcm, typed_config: {{"@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager,
                        stat_prefix: s, http_filters: [{{name: envoy.filters.http.router, typed_config: {{"@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router}}}}],
                        access_log: [{{name: a, typed_config: {{"@type": type.googleapis.com/envoy.extensions.access_loggers.stream.v3.StdoutAccessLog,
                          log_format: {{text_format_source: {{inline_string: "RESULT version=%UPSTREAM_TLS_VERSION% group=%UPSTREAM_TLS_GROUP% cert=%UPSTREAM_PEER_SUBJECT%\n"}}}}}}}}],
                        route_config: {{virtual_hosts: [{{name: v, domains: ["*"], routes: [{{match: {{prefix: "/"}}, route: {{cluster: c}}}}]}}]}}}}}}]}}]}}],
                      clusters: [{{name: c, connect_timeout: 10s, load_assignment: {{cluster_name: c, endpoints: [{{lb_endpoints: [{{endpoint: {{address: {{socket_address: {{address: "{ip}", port_value: {}}}}}}}}}]}}]}},
                        typed_extension_protocol_options: {{envoy.extensions.upstreams.http.v3.HttpProtocolOptions: {{"@type": type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions,
                          common_http_protocol_options: {{max_requests_per_connection: 1}}, explicit_http_config: {{{http}}}}}}},
                        transport_socket: {socket}}}]}}}}"#,
                    to.port()
                );
                let path = self.config(cell, "envoy-client.yaml", &conf)?;
                let mut v = words(&[&self.exe, "through-proxy", &port.to_string(), &count]);
                v.extend(self.within(peer, &envoy_command(&path)));
                v
            }
            "jdk27" | "jdk11" => {
                let args = format!("client {ip} {port}");
                self.within(
                    peer,
                    &format!("{} {count}", java(s, &args, &format!("{MNT}/{ca}"))),
                )
            }
            _ => return Err(format!("{peer} is no client")),
        })
    }
}

/// SIGTERM, so that a server writes its log. It can have ended already.
fn terminate(c: &std::process::Child) {
    let _ = Command::new("kill")
        .arg(c.id().to_string())
        .stderr(Stdio::null())
        .status();
}

fn words(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_owned()).collect()
}

fn envoy_command(config: &str) -> String {
    format!("/usr/local/bin/envoy -c {config} --disable-hot-restart --concurrency 1 -l error")
}

fn envoy_params(s: &Setup) -> String {
    let mut p = Vec::new();
    if !s.groups.is_empty() {
        let names: Vec<&str> = s
            .groups
            .iter()
            .map(|g| {
                registry::group_by_name(g)
                    .and_then(|g| g.envoy_name.as_deref())
                    .unwrap_or(g)
            })
            .collect();
        p.push(format!("ecdh_curves: [{}]", names.join(", ")));
    }
    if let Some(v) = s.version {
        let v = format!("TLSv{}", v.replace('.', "_"));
        p.push(format!(
            "tls_minimum_protocol_version: {v}, tls_maximum_protocol_version: {v}"
        ));
    }
    format!("tls_params: {{{}}}", p.join(", "))
}

fn java(s: &Setup, args: &str, store: &str) -> String {
    let groups = if s.groups.is_empty() {
        String::new()
    } else {
        format!("-Djdk.tls.namedGroups={}", s.groups.join(","))
    };
    let v = s.version.map(|v| format!("TLSv{v}")).unwrap_or_default();
    format!(
        "exec java -XX:TieredStopAtLevel=1 -XX:+UseSerialGC {groups} -cp {MNT} Peer {args} '{v}' {store}"
    )
}

fn report(peer: &str, role: &str, text: &str) -> Report {
    match (peer, role) {
        ("openssl" | "openssl111", "client") => s_client_report(text),
        // s_server prints its page to the client and nothing useful to its log.
        ("openssl" | "openssl111", _) => Report::default(),
        ("curl", _) => curl_report(text),
        _ => result_line(text),
    }
}

// ---------------------------------------------------------------- cells

/// The result of a cell, and every difference between the peers and the probe.
struct Outcome {
    result: String,
    defects: Vec<String>,
    detail: String,
}

fn addresses(cell: usize, v6: bool) -> (IpAddr, String, String) {
    let (hi, lo) = (cell / 256, cell % 256);
    if v6 {
        (
            format!("fd01:0:{cell:x}::1").parse().expect("address"),
            format!("fd01:0:{cell:x}::/48"),
            format!("fd02:0:{cell:x}::/48"),
        )
    } else {
        (
            format!("10.{}.{lo}.1", 100 + hi).parse().expect("address"),
            format!("10.{}.{lo}.0/24", 100 + hi),
            format!("10.{}.{lo}.0/24", 120 + hi),
        )
    }
}

fn links(cells: usize) -> Vec<String> {
    let mut batch = [String::new(), String::new()];
    for i in 0..cells {
        let (hi, lo) = (i / 256, i % 256);
        let _ = write!(
            batch[0],
            "addr add 10.{}.{lo}.1/32 dev lo\naddr add fd01:0:{i:x}::1/128 dev lo nodad\n",
            100 + hi
        );
        let _ = write!(
            batch[1],
            "addr add 10.{0}.{lo}.2/32 dev lo\naddr add fd02:0:{i:x}::2/128 dev lo nodad\n\
             route add 10.{1}.{lo}.1/32 via 10.99.0.1 src 10.{0}.{lo}.2\n\
             route add fd01:0:{i:x}::1/128 via fd99::1 src fd02:0:{i:x}::2\n",
            120 + hi,
            100 + hi
        );
    }
    let (s, c) = (format!("{NAME}-s"), format!("{NAME}-c"));
    vec![
        format!("ip link add eth0 netns {s} type veth peer name eth0 netns {c}"),
        format!(
            "ip -n {s} addr add 10.99.0.1/24 dev eth0 && ip -n {s} addr add fd99::1/64 dev eth0 nodad"
        ),
        format!(
            "ip -n {c} addr add 10.99.0.2/24 dev eth0 && ip -n {c} addr add fd99::2/64 dev eth0 nodad"
        ),
        format!("ip -n {s} link set eth0 up && ip -n {c} link set eth0 up"),
        format!(
            "ip -n {s} route add default via 10.99.0.2 && ip -n {s} -6 route add default via fd99::2"
        ),
        format!("ip -n {s} -batch - <<'E'\n{}E\n", batch[0]) + "true",
        format!("ip -n {c} -batch - <<'E'\n{}E\n", batch[1]) + "true",
    ]
}

fn is_role(role: Role) -> impl Fn(&FlowCryptoSummary) -> bool {
    move |f| f.role == role as i32
}

fn run_cell(rig: &Rig, files: &Files, i: usize, cell: &Cell) -> T<Outcome> {
    let (ip, server_net, client_net) = addresses(i, cell.feature == "IPv6");
    let at = SocketAddr::new(ip, PORT);
    let setup = cell.setup();
    let argv = files.server(&cell.server, i, at, &setup)?;
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    let mut server = rig.spawn(SERVER_UID, "s", &argv)?;
    let proto = if setup.quic { "-u" } else { "-t" };
    let up = until("the server", Duration::from_secs(30), || {
        if server.try_wait().ok()?.is_some() {
            return Some(false);
        }
        listening(at, proto).then_some(true)
    });
    let client = match &up {
        Ok(true) => {
            let mut setup = setup.clone();
            if cell.feature == "HelloRetryRequest" {
                setup.groups.clear();
            }
            let argv = files.client(&cell.client, i, at, &setup)?;
            let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
            Some(rig.run(CLIENT_UID, "c", &argv))
        }
        _ => None,
    };
    // A proxy writes its access log after the response.
    if matches!(client, Some(Ok(_))) && matches!(cell.server.as_str(), "haproxy" | "envoy") {
        std::thread::sleep(Duration::from_millis(50));
    }
    terminate(&server);
    let _ = until("the end of the server", Duration::from_secs(5), || {
        server.try_wait().ok()?
    });
    let _ = server.kill();
    let out = server.wait_with_output().map_err(|e| e.to_string())?;
    let server_text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let Some(client) = client else {
        return match up {
            Ok(_) => Ok(Outcome {
                result: "not configurable".into(),
                defects: vec![],
                detail: server_text,
            }),
            Err(e) => Err(format!("{e}: {server_text}")),
        };
    };
    let (worked, client_text) = match client {
        Ok(t) => (report(&cell.client, "client", &t).version.is_some(), t),
        // OpenSSL 1.1.1 s_server ends without a close_notify. Later clients report that as an
        // error after they read the page.
        Err(t) => {
            let read = t.contains("unexpected eof while reading");
            (
                read && report(&cell.client, "client", &t).version.is_some(),
                t,
            )
        }
    };

    let mine =
        |f: &FlowCryptoSummary| f.peer_identity == client_net || f.peer_identity == server_net;
    let ended = |f: &[FlowCryptoSummary], role: Role| {
        f.iter()
            .filter(|f| is_role(role)(f))
            .map(|f| handshakes(f) + f.outcome_unknown_count)
            .sum::<u64>()
    };
    // A client that refuses its configuration opens no connection. The probe reports each
    // connection at the end of a window; a QUIC connection without an end expires after 10 s.
    let refused = !worked && !client_opened(&client_text, &cell.client);
    let want = if worked {
        setup.count as u64
    } else {
        u64::from(!refused)
    };
    let mut flows = Vec::new();
    let seen = until("the probe flows", rig::WAIT, || {
        flows = rig.flows().into_iter().filter(mine).collect();
        (ended(&flows, Role::Server) >= want && ended(&flows, Role::Client) >= want).then_some(())
    });
    let detail = format!(
        "client: {}\nserver: {}\nprobe: {}",
        client_text.trim(),
        server_text.trim(),
        brief(&flows)
    );
    let mut defects = Vec::new();
    if let Err(e) = seen {
        defects.push(e);
    }
    let reports = [
        ("client", report(&cell.client, "client", &client_text)),
        ("server", report(&cell.server, "server", &server_text)),
    ];
    let result = if worked {
        compare(&reports, &flows, setup.count as u64, &mut defects);
        success(cell, &setup, &reports[0].1, &flows)
    } else if flows.is_empty() {
        "not configurable".into()
    } else {
        failure(&flows, &mut defects)
    };
    Ok(Outcome {
        result,
        defects,
        detail,
    })
}

/// The client reached the network. OpenSSL, curl and the JDK check their options first.
fn client_opened(text: &str, peer: &str) -> bool {
    match peer {
        "openssl" | "openssl111" => text.contains("CONNECTED("),
        "curl" => {
            text.contains("Established connection")
                || text.contains("Connected to")
                || text.contains("TLS connect error")
        }
        "jdk27" | "jdk11" => {
            !text.contains("ExceptionInInitializerError")
                && !text.contains("no usable named groups")
        }
        "go" => !text.contains("no supported key exchange methods"),
        "rustls" => !text.contains("not in this build"),
        _ => !text.contains("the proxy ended"),
    }
}

/// The version, group and resumption that each peer printed against both flows of the probe.
fn compare(
    reports: &[(&str, Report)],
    flows: &[FlowCryptoSummary],
    count: u64,
    defects: &mut Vec<String>,
) {
    for role in [Role::Client, Role::Server] {
        let f: Vec<_> = flows.iter().filter(|f| is_role(role)(f)).cloned().collect();
        if sum(&f, |f| f.handshake_success_count) != count || sum(&f, handshakes) != count {
            defects.push(format!(
                "the peers completed {count} handshakes, the {role:?} probe disagrees"
            ));
        }
        for (who, r) in reports {
            let mut check = |what: &str, same: bool, said: String| {
                if !same {
                    defects.push(format!(
                        "{who} says {what} {said}, the {role:?} probe disagrees"
                    ));
                }
            };
            if let Some(v) = r.version {
                check(
                    "version",
                    f.iter().all(|f| f.tls_version == u32::from(v)),
                    format!("{v:#06x}"),
                );
            }
            // A resumed TLS 1.2 session has no key exchange; some peers print the old group.
            let resumed12 =
                |f: &FlowCryptoSummary| f.tls_version == 0x0303 && f.named_group == 0 && count > 1;
            if let Some(g) = r.group {
                check(
                    "group",
                    f.iter()
                        .all(|f| f.named_group == u32::from(g) || resumed12(f)),
                    format!("{g:#06x}"),
                );
            }
            if let Some(resumed) = r.resumed {
                check(
                    "resumed",
                    (sum(&f, |f| f.psk_resumed_count) > 0) == resumed
                        || f.iter().any(|f| f.tls_version == 0x0303),
                    resumed.to_string(),
                );
            }
        }
        // TLS 1.2 shows the certificate on the wire.
        let cert = reports.iter().find_map(|(_, r)| r.cert);
        for f in f
            .iter()
            .filter(|f| f.tls_version == 0x0303 && f.named_group != 0)
        {
            let seen = registry::x509_oid(&f.cert_sig_oid).map(|_| "ECDSA");
            let seen = seen.or_else(|| {
                f.cert_sig_oid
                    .starts_with("1.2.840.10045.4.")
                    .then_some("ECDSA")
            });
            if cert.is_some() && seen != cert {
                defects.push(format!(
                    "the certificate is {cert:?}, the {role:?} probe reports {}",
                    f.cert_sig_oid
                ));
            }
        }
    }
    if reports.iter().all(|(_, r)| r.version.is_none()) {
        defects.push("no peer printed what it negotiated".into());
    }
}

/// `yes` when the handshake had the feature, and otherwise what it had.
fn success(cell: &Cell, setup: &Setup, client: &Report, flows: &[FlowCryptoSummary]) -> String {
    let server: Vec<_> = flows
        .iter()
        .filter(|f| is_role(Role::Server)(f))
        .cloned()
        .collect();
    let Some(f) = server.first() else {
        return "no flow".into();
    };
    let named = |g: u32| {
        u16::try_from(g)
            .ok()
            .and_then(registry::group)
            .map_or(format!("{g:#06x}"), |g| g.name.clone())
    };
    let yes = |b: bool, other: String| if b { "yes".to_owned() } else { other };
    let resumed = |f: &[FlowCryptoSummary]| sum(f, |f| f.psk_resumed_count) > 0;
    match cell.feature {
        "ECDSA" => named(f.named_group),
        "ML-DSA-65 before ECDSA" => client.cert.unwrap_or("unknown certificate").into(),
        "ML-DSA-65 from an ECDSA CA" => yes(
            client.cert.is_none_or(|got| got == "ML-DSA-65"),
            format!("{:?}", client.cert),
        ),
        c if c.starts_with("ML-DSA") => yes(
            client.cert.is_none_or(|got| got == c),
            format!("{:?}", client.cert),
        ),
        "HelloRetryRequest" => yes(
            sum(&server, |f| f.hello_retry_count) == 1,
            "no retry".into(),
        ),
        // TLS 1.2 tickets do not show in the ServerHello; the client knows.
        "Resumption TLS 1.2" => yes(
            client.resumed == Some(true) || server.iter().any(|f| f.named_group == 0),
            "full handshake".into(),
        ),
        "Resumption TLS 1.3" => yes(resumed(&server), "full handshake".into()),
        g if GROUPS.contains(&g) => yes(named(f.named_group) == g, named(f.named_group)),
        _ => yes(
            setup
                .version
                .is_none_or(|v| f.tls_version == if v == "1.2" { 0x0303 } else { 0x0304 }),
            format!("{:#06x}", f.tls_version),
        ),
    }
}

/// How the handshake ended. Both ends must see the same end.
fn failure(flows: &[FlowCryptoSummary], defects: &mut Vec<String>) -> String {
    let end = |role: Role| {
        let f: Vec<_> = flows.iter().filter(|f| is_role(role)(f)).cloned().collect();
        let kind = if sum(&f, |f| f.abort_client_alert_count) > 0 {
            "client alert"
        } else if sum(&f, |f| f.abort_server_alert_count) > 0 {
            "server alert"
        } else if sum(&f, |f| f.abort_close_count) > 0 {
            "close"
        } else if sum(&f, |f| f.handshake_success_count) > 0 {
            "ok"
        } else {
            "unknown"
        };
        let alert = f.iter().flat_map(|f| f.alert_counts_by_desc.keys()).max();
        match alert {
            Some(255) => format!("{kind} (encrypted)"),
            Some(d) => format!("{kind} {d}"),
            None => kind.to_owned(),
        }
    };
    let (c, s) = (end(Role::Client), end(Role::Server));
    if c != s {
        defects.push(format!(
            "the client probe reports {c} and the server probe {s}"
        ));
    }
    if s == "ok" {
        defects.push("the client failed and the probe reports success".into());
    }
    s
}

// ---------------------------------------------------------------- SSH

fn run_ssh(rig: &Rig, files: &Files, i: usize, kex: &str) -> T<Outcome> {
    let (ip, server_net, client_net) = addresses(i, false);
    let d = files.dir.display();
    let cfg = files.dir.join(format!("{i}-sshd_config"));
    fs::write(
        &cfg,
        format!("Port {PORT}\nListenAddress {ip}\nHostKey {d}/ssh_host\nPidFile none\nUsePAM no\nStrictModes no\nKexAlgorithms {kex}\n"),
    )
    .map_err(|e| e.to_string())?;
    let mut server = rig.spawn(
        SERVER_UID,
        "s",
        &[
            "/usr/sbin/sshd",
            "-D",
            "-e",
            "-f",
            &cfg.display().to_string(),
        ],
    )?;
    let up = until("sshd", Duration::from_secs(10), || {
        if server.try_wait().ok()?.is_some() {
            return Some(false);
        }
        listening(SocketAddr::new(ip, PORT), "-t").then_some(true)
    })?;
    if !up {
        return Ok(Outcome {
            result: "not configurable".into(),
            defects: vec![],
            detail: String::new(),
        });
    }
    let port = PORT.to_string();
    let opts = [
        "BatchMode=yes",
        "StrictHostKeyChecking=no",
        "UserKnownHostsFile=/dev/null",
        &format!("KexAlgorithms={kex}"),
    ];
    let mut argv = vec!["ssh", "-v", "-F", "/dev/null", "-p", &port];
    for o in &opts {
        argv.extend(["-o", o]);
    }
    let to = format!("nobody@{ip}");
    argv.extend([to.as_str(), "true"]);
    // The login fails after the key exchange.
    let text = rig.run(CLIENT_UID, "c", &argv).unwrap_or_else(|e| e);
    let _ = server.kill();
    let _ = server.wait();
    let said = after(&text, "kex: algorithm: ", &[])
        .unwrap_or_default()
        .to_owned();
    let mut flows = Vec::new();
    let seen = until("the probe flows", rig::WAIT, || {
        flows = rig
            .flows()
            .into_iter()
            .filter(|f| f.peer_identity == client_net || f.peer_identity == server_net)
            .collect();
        (flows.len() >= 2).then_some(())
    });
    let mut defects: Vec<String> = seen.err().into_iter().collect();
    if flows
        .iter()
        .any(|f| f.ssh_kex != said || f.handshake_success_count != 1)
    {
        defects.push(format!(
            "ssh says {said}, the probe {:?}",
            flows.iter().map(|f| &f.ssh_kex).collect::<Vec<_>>()
        ));
    }
    Ok(Outcome {
        result: if said == kex {
            "yes".into()
        } else {
            "no agreement".into()
        },
        defects,
        detail: format!("{text}\n{}", brief(&flows)),
    })
}

fn listening(at: SocketAddr, proto: &str) -> bool {
    Command::new("ip")
        .args(["netns", "exec", &format!("{NAME}-s"), "ss", "-Hln", proto])
        .args(["src", &at.to_string()])
        .output()
        .is_ok_and(|o| !o.stdout.is_empty())
}

// ---------------------------------------------------------------- the rustls peer and a proxy client

fn rustls_peer(a: &[String]) -> T {
    use rustls::crypto::aws_lc_rs as aws;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
    let e = |e: rustls::Error| e.to_string();
    let [role, address, files, groups, version, count] = a else {
        return Err(
            "usage: rustls server|client <address> <files> <groups> <version> <count>".into(),
        );
    };
    let mut provider = aws::default_provider();
    if !groups.is_empty() {
        provider.kx_groups = groups
            .split(',')
            .map(|g| {
                aws::ALL_KX_GROUPS
                    .iter()
                    .copied()
                    .find(|k| {
                        registry::group_by_name(g)
                            .is_some_and(|g| g.codepoint == u16::from(k.name()))
                    })
                    .ok_or(format!("group {g} is not in this build"))
            })
            .collect::<T<_>>()?;
    }
    let provider = Arc::new(provider);
    let versions: &[&rustls::SupportedProtocolVersion] = match version.as_str() {
        "1.2" => &[&rustls::version::TLS12],
        "1.3" => &[&rustls::version::TLS13],
        _ => rustls::DEFAULT_VERSIONS,
    };
    let show = |c: &rustls::CommonState, cert: &str| {
        let version = c.protocol_version().map_or(0, u16::from);
        let group = c
            .negotiated_key_exchange_group()
            .map_or(0, |g| u16::from(g.name()));
        let resumed = c.handshake_kind() == Some(rustls::HandshakeKind::Resumed);
        println!("RESULT version={version:04x} group={group:04x} cert={cert} resumed={resumed}");
    };
    let certs = |p: &str| -> T<Vec<CertificateDer<'static>>> {
        CertificateDer::pem_file_iter(p)
            .map_err(|e| e.to_string())?
            .collect::<Result<_, _>>()
            .map_err(|e| e.to_string())
    };
    if role == "server" {
        let b = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(versions)
            .map_err(e)?
            .with_no_client_auth();
        let mut keys = Vec::new();
        for p in files.split(',') {
            let key =
                PrivateKeyDer::from_pem_file(format!("{p}.key")).map_err(|e| e.to_string())?;
            keys.push(Arc::new(
                rustls::sign::CertifiedKey::from_der(certs(&format!("{p}.crt"))?, key, &provider)
                    .map_err(e)?,
            ));
        }
        let mut config = b.with_cert_resolver(Arc::new(FirstUsable(keys)));
        config.ticketer = aws::Ticketer::new().map_err(e)?;
        let config = Arc::new(config);
        for tcp in std::net::TcpListener::bind(address)
            .map_err(|e| e.to_string())?
            .incoming()
        {
            let mut tcp = tcp.map_err(|e| e.to_string())?;
            let mut tls = rustls::ServerConnection::new(config.clone()).map_err(e)?;
            let mut s = rustls::Stream::new(&mut tls, &mut tcp);
            if s.read(&mut [0; 4096]).is_ok()
                && s.write_all(b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .is_ok()
            {
                show(&tls, "");
                tls.send_close_notify();
                let _ = tls.write_tls(&mut tcp);
                // The peer closes first, so its last records meet no reset.
                let _ = tcp.shutdown(std::net::Shutdown::Write);
                let _ = tcp.read_to_end(&mut Vec::new());
            }
        }
        return Ok(());
    }
    let mut roots = rustls::RootCertStore::empty();
    for c in certs(files)? {
        roots.add(c).map_err(e)?;
    }
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .map_err(e)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let config = Arc::new(config);
    for _ in 0..count.parse::<usize>().map_err(|e| e.to_string())? {
        let name = "server.test".try_into().map_err(|_| "name")?;
        let mut tls = rustls::ClientConnection::new(config.clone(), name).map_err(e)?;
        let mut tcp = TcpStream::connect(address).map_err(|e| e.to_string())?;
        tcp.set_read_timeout(Some(Duration::from_secs(10)))
            .map_err(|e| e.to_string())?;
        let mut s = rustls::Stream::new(&mut tls, &mut tcp);
        s.write_all(b"GET / HTTP/1.0\r\nHost: server.test\r\n\r\n")
            .map_err(|e| e.to_string())?;
        let mut page = Vec::new();
        match s.read_to_end(&mut page) {
            Err(e) if page.is_empty() => return Err(e.to_string()),
            _ => {}
        }
        let leaf = tls.peer_certificates().and_then(|c| c.first());
        let alg = leaf
            .and_then(|c| wire::x509::CertSummary::from_der(c).ok())
            .and_then(|c| c.key_algorithm().map(|a| a.name.clone()))
            .unwrap_or_default();
        show(&tls, &alg);
    }
    Ok(())
}

/// Serves the first certificate whose key fits the signature schemes of the client.
#[derive(Debug)]
struct FirstUsable(Vec<Arc<rustls::sign::CertifiedKey>>);

impl rustls::server::ResolvesServerCert for FirstUsable {
    fn resolve(
        &self,
        hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        let usable = |k: &&Arc<rustls::sign::CertifiedKey>| {
            k.key.choose_scheme(hello.signature_schemes()).is_some()
        };
        self.0.iter().find(usable).cloned()
    }
}

/// Starts the proxy command, requests a page `count` times through its local port and ends it.
fn through_proxy(a: &[String]) -> T {
    let [port, count, command @ ..] = a else {
        return Err("usage: through-proxy <port> <count> <command...>".into());
    };
    let port: u16 = port.parse().map_err(|_| "port")?;
    let mut proxy = Command::new(&command[0])
        .args(&command[1..])
        .stdin(Stdio::null())
        .spawn()
        .map_err(|e| e.to_string())?;
    let connect = |proxy: &mut std::process::Child| {
        until("the proxy", Duration::from_secs(20), || {
            match proxy.try_wait() {
                Ok(None) => TcpStream::connect(("127.0.0.1", port)).ok().map(Ok),
                _ => Some(Err("the proxy ended".to_owned())),
            }
        })?
    };
    let result = (0..count.parse::<usize>().map_err(|_| "count")?).try_for_each(|_| {
        let mut s = connect(&mut proxy)?;
        let mut page = String::new();
        s.write_all(b"GET / HTTP/1.1\r\nHost: server.test\r\nConnection: close\r\n\r\n")
            .and_then(|()| s.read_to_string(&mut page))
            .map_err(|e| e.to_string())?;
        if page.starts_with("HTTP/1.1 200") {
            Ok(())
        } else {
            Err(page)
        }
    });
    terminate(&proxy);
    let _ = proxy.wait();
    result
}

// ---------------------------------------------------------------- the run

fn certificates(dir: &Path) -> T {
    let d = dir.display();
    let mut cmds = vec![format!("cd {d}")];
    for (name, alg) in [
        ("ECDSA", "ec -pkeyopt ec_paramgen_curve:P-256"),
        ("ML-DSA-44", "ML-DSA-44"),
        ("ML-DSA-65", "ML-DSA-65"),
        ("ML-DSA-87", "ML-DSA-87"),
    ] {
        // crypto/tls reads an ML-DSA key only as its seed.
        let new = format!(
            "openssl req -x509 -provparam ml-dsa.output_formats=seed-only -nodes -days 2 -newkey {alg}"
        );
        cmds.push(format!(
            "{new} -subj '/CN={name} CA' -keyout {name}-ca.key -out {name}-ca.crt -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign"
        ));
        cmds.push(format!(
            "{new} -subj /CN={name} -keyout {name}.key -out {name}.crt -CA {name}-ca.crt -CAkey {name}-ca.key \
             -addext subjectAltName=DNS:server.test -addext basicConstraints=critical,CA:FALSE -addext keyUsage=critical,digitalSignature"
        ));
        cmds.push(format!("cat {name}.crt {name}.key >{name}.pem"));
        cmds.push(format!("openssl pkcs12 -export -in {name}.crt -inkey {name}.key -name {name} -passout pass:changeit -out {name}.p12"));
        cmds.push(format!("cat {name}-ca.crt >>ca.crt"));
    }
    cmds.push(
        "openssl req -x509 -provparam ml-dsa.output_formats=seed-only -nodes -days 2 -newkey ML-DSA-65 \
         -subj /CN=ML-DSA-65 -keyout mixed.key -out mixed.crt -CA ECDSA-ca.crt -CAkey ECDSA-ca.key \
         -addext subjectAltName=DNS:server.test -addext basicConstraints=critical,CA:FALSE -addext keyUsage=critical,digitalSignature \
         && cat mixed.crt mixed.key >mixed.pem \
         && openssl pkcs12 -export -in mixed.crt -inkey mixed.key -name mixed -passout pass:changeit -out mixed.p12".into(),
    );
    cmds.push("ssh-keygen -q -t ed25519 -N '' -f ssh_host && mkdir -p /run/sshd".into());
    cmds.push("chmod 0644 *.key *.pem *.p12 && chmod 0600 ssh_host".into());
    sh(&format!("({}) 2>/dev/null", cmds.join(" && ")))
}

fn cells(s: &Support) -> Vec<Cell> {
    let with = |role: &'static str| {
        s.peers
            .iter()
            .filter(move |p| p.roles.iter().any(|r| r == role))
    };
    let mut out = Vec::new();
    for feature in ["ECDSA", "ML-DSA-65"] {
        for server in with("server") {
            for client in with("client") {
                out.push(Cell {
                    server: server.id.clone(),
                    client: client.id.clone(),
                    feature,
                    role: "",
                });
            }
        }
    }
    for role in ["server", "client"] {
        for p in with(role) {
            for (n, feature) in GROUPS.iter().chain(OTHER_FEATURES).copied().enumerate() {
                let quic = feature == "HTTP/3";
                if quic && !p.roles.iter().any(|r| r == &format!("{role} HTTP/3")) {
                    continue;
                }
                let candidates: &[&str] = match (feature, role) {
                    ("HTTP/3", "server") => &["go", "envoy", "openssl"],
                    ("HTTP/3", _) => &["nginx", "haproxy", "go"],
                    // The others have no MLKEM768.
                    ("MLKEM768", _) => &["rustls", "openssl"],
                    // A Go client gets no ML-DSA chain from OpenSSL. The pairs show it.
                    (f, _) if f.starts_with("ML-DSA") => &["rustls", "openssl"],
                    _ => &["go", "openssl", "rustls"],
                };
                let library = |id: &str| {
                    let p = s.peers.iter().find(|p| p.id == id);
                    p.map(|p| p.library.as_str())
                };
                // The other features take turns.
                let first = if feature.starts_with("ML-DSA") { 0 } else { n };
                let partner = (0..candidates.len())
                    .map(|k| candidates[(first + k) % candidates.len()])
                    .find(|c| library(c) != Some(&p.library));
                let Some(partner) = partner else {
                    continue;
                };
                let (server, client) = if role == "server" {
                    (p.id.as_str(), partner)
                } else {
                    (partner, p.id.as_str())
                };
                out.push(Cell {
                    server: server.into(),
                    client: client.into(),
                    feature,
                    role,
                });
            }
        }
    }
    out
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let done = match args.first().map(String::as_str) {
        Some("rustls") => rustls_peer(&args[1..]),
        Some("through-proxy") => through_proxy(&args[1..]),
        _ => matrix(&args),
    };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

fn matrix(args: &[String]) -> T {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    let update = args.iter().any(|a| a == "-update");
    let verbose = args.iter().any(|a| a == "-v");
    let filter = args
        .iter()
        .find(|a| !a.starts_with('-'))
        .cloned()
        .unwrap_or_default();
    let mut support: Support =
        serde_json::from_slice(&fs::read(SUPPORT).map_err(|e| e.to_string())?)
            .map_err(|e| format!("{SUPPORT}: {e}"))?;
    let all = cells(&support);
    let total = all.len() + SSH_KEX.len();
    let pods = [
        pod(SERVER_UID, "server-0", "server", "", &[]),
        pod(CLIENT_UID, "client-0", "client", "", &[]),
    ];
    let mut rig = Rig::new(NAME, &links(total), &pods)?;
    let images = std::env::var("VALENCE_IMAGES").map_err(|_| "VALENCE_IMAGES is not set")?;
    let files = Files {
        dir: rig.dir.path().to_owned(),
        images: support
            .peers
            .iter()
            .filter(|p| !p.image.is_empty())
            .map(|p| (p.id.clone(), Path::new(&images).join(&p.id)))
            .collect(),
        exe: std::env::current_exe()
            .map_err(|e| e.to_string())?
            .display()
            .to_string(),
        gopeer: std::env::var("VALENCE_GOPEER").map_err(|_| "VALENCE_GOPEER is not set")?,
    };
    certificates(&files.dir)?;
    fs::copy(
        Path::new(&images).join("Peer.class"),
        files.dir.join("Peer.class"),
    )
    .map_err(|e| format!("Peer.class: {e}"))?;
    rig.start_probe(pods.to_vec(), Vec::new(), 4096)?;

    let start = Instant::now();
    let next = AtomicUsize::new(0);
    let results: Mutex<BTreeMap<usize, (String, T<Outcome>)>> = Mutex::default();
    let workers = 2 * std::thread::available_parallelism().map_or(4, |n| n.get());
    std::thread::scope(|sc| {
        for _ in 0..workers {
            sc.spawn(|| {
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let (name, r) = if let Some(c) = all.get(i) {
                        let name = c.name();
                        if !name.contains(&filter) {
                            continue;
                        }
                        (name, run_cell(&rig, &files, i, c))
                    } else if let Some(kex) = i.checked_sub(all.len()).and_then(|k| SSH_KEX.get(k))
                    {
                        let name = format!("ssh/{kex}");
                        if !name.contains(&filter) {
                            continue;
                        }
                        (name, run_ssh(&rig, &files, i, kex))
                    } else {
                        return;
                    };
                    results.lock().unwrap().insert(i, (name, r));
                }
            });
        }
    });

    let results = results.into_inner().unwrap();
    let (mut changed, mut defects) = (0, 0);
    for (i, (name, r)) in &results {
        let o = match r {
            Ok(o) => o,
            Err(e) => {
                println!("FAIL {name}: {e}");
                defects += 1;
                continue;
            }
        };
        let slot = match all.get(*i) {
            Some(c) if c.role.is_empty() => support
                .pairs
                .entry(c.feature.into())
                .or_default()
                .entry(c.server.clone())
                .or_default()
                .entry(c.client.clone())
                .or_default(),
            Some(c) => {
                let id = if c.role == "server" {
                    &c.server
                } else {
                    &c.client
                };
                support
                    .features
                    .entry(id.clone())
                    .or_default()
                    .entry(c.role.into())
                    .or_default()
                    .entry(c.feature.into())
                    .or_default()
            }
            None => support
                .features
                .entry("openssh".into())
                .or_default()
                .entry("server and client".into())
                .or_default()
                .entry(SSH_KEX[i - all.len()].into())
                .or_default(),
        };
        let same = *slot == o.result;
        let mark = if !o.defects.is_empty() {
            "FAIL"
        } else if same {
            "ok  "
        } else {
            "DIFF"
        };
        println!(
            "{mark} {name}: {}{}",
            o.result,
            if same {
                String::new()
            } else {
                format!(" (expected {slot:?})")
            }
        );
        for d in &o.defects {
            println!("     {d}");
        }
        if verbose || !o.defects.is_empty() || !same {
            println!(
                "{}",
                o.detail
                    .lines()
                    .map(|l| format!("     | {l}\n"))
                    .collect::<String>()
            );
        }
        defects += usize::from(!o.defects.is_empty());
        changed += usize::from(!same);
        if update {
            *slot = o.result.clone();
        }
    }
    println!(
        "interop: {} cells in {:.0} s, {changed} differ from {SUPPORT}, {defects} with a defect",
        results.len(),
        start.elapsed().as_secs_f64()
    );
    if update {
        let text = serde_json::to_string_pretty(&support).map_err(|e| e.to_string())? + "\n";
        fs::write(SUPPORT, text).map_err(|e| e.to_string())?;
    }
    if results.is_empty() {
        return Err(format!("no cell matches {filter:?}"));
    }
    if defects > 0 || (changed > 0 && !update) {
        return Err("the matrix differs from the expected results".into());
    }
    Ok(())
}
