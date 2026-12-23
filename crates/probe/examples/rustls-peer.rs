// SPDX-License-Identifier: Apache-2.0

//! The rustls peer of the uprobe tests: `rustls-peer server <address> <chain> <key>` serves TLS
//! 1.3 until it ends, and `rustls-peer client <address> <ca> <count>` makes handshakes.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn main() -> Result<()> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let args: Vec<String> = std::env::args().collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args[1..] {
        ["server", address, chain, key] => {
            let chain: std::result::Result<Vec<_>, _> =
                CertificateDer::pem_file_iter(chain)?.collect();
            let config = rustls::ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])?
                .with_no_client_auth()
                .with_single_cert(chain?, PrivateKeyDer::from_pem_file(key)?)?;
            let config = Arc::new(config);
            for tcp in TcpListener::bind(address)?.incoming() {
                let (mut tcp, config) = (tcp?, config.clone());
                std::thread::spawn(move || -> Option<()> {
                    let mut tls = rustls::ServerConnection::new(config).ok()?;
                    let mut b = [0; 4];
                    let mut s = rustls::Stream::new(&mut tls, &mut tcp);
                    s.read_exact(&mut b).ok()?;
                    s.write_all(&b).ok()
                });
            }
        }
        ["client", address, ca, count] => {
            let mut roots = rustls::RootCertStore::empty();
            for c in CertificateDer::pem_file_iter(ca)? {
                roots.add(c?)?;
            }
            let mut config = rustls::ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])?
                .with_root_certificates(roots)
                .with_no_client_auth();
            // A resumed connection has no certificate.
            config.resumption = rustls::client::Resumption::disabled();
            let config = Arc::new(config);
            for _ in 0..count.parse::<u32>()? {
                let name = "server.test".try_into()?;
                let mut tls = rustls::ClientConnection::new(config.clone(), name)?;
                let mut tcp = TcpStream::connect(address)?;
                let mut s = rustls::Stream::new(&mut tls, &mut tcp);
                s.write_all(b"ping")?;
                s.read_exact(&mut [0; 4])?;
            }
            println!("ok {count} fail 0");
        }
        _ => return Err("usage: rustls-peer server|client ...".into()),
    }
    Ok(())
}
