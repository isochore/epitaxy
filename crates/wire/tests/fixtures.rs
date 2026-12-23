// SPDX-License-Identifier: Apache-2.0

//! Tests against real flights in testdata/. testdata/README.md says how each was made.

use registry::GroupClass;
use wire::quic::{QuicFlow, VERSION_1, VERSION_2};
use wire::x509::{self, CertSummary};
use wire::{Dir, Error, Outcome, QuicDir, TcpCapture, TlsHandshake};

/// Records of a fixture: direction (0 client to server) and bytes.
fn load(name: &str) -> Vec<(usize, Vec<u8>)> {
    let path = format!("{}/testdata/{name}", env!("CARGO_MANIFEST_DIR"));
    let b = std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let mut out = Vec::new();
    let mut rest = &b[..];
    while let [dir, a, b, tail @ ..] = rest {
        let n = usize::from(u16::from_be_bytes([*a, *b]));
        out.push((usize::from(*dir), tail[..n].to_vec()));
        rest = &tail[n..];
    }
    out
}

fn streams(name: &str) -> [Vec<u8>; 2] {
    let mut s = [Vec::new(), Vec::new()];
    for (dir, b) in load(name) {
        s[dir].extend_from_slice(&b);
    }
    s
}

const DIRS: [Dir; 2] = [Dir::C2s, Dir::S2c];

fn capture(s: &[Vec<u8>; 2]) -> TcpCapture {
    let mut c = TcpCapture::new();
    for (dir, b) in DIRS.iter().zip(s) {
        c.push(*dir, 0, b);
    }
    c
}

fn tls(name: &str) -> TlsHandshake {
    let hs = capture(&streams(name)).tls();
    assert_eq!((hs.client_error, hs.server_error), (None, None), "{name}");
    hs
}

fn class(group: Option<u16>) -> Option<GroupClass> {
    group.and_then(registry::group).map(|g| g.class)
}

#[test]
fn tls13_groups() {
    use GroupClass::*;
    for (name, group, class_) in [
        ("tls13-x25519mlkem768.bin", 0x11EC, HybridMlkem),
        ("tls13-secp256r1mlkem768.bin", 0x11EB, HybridMlkem),
        ("tls13-secp384r1mlkem1024.bin", 0x11ED, HybridMlkem),
        ("tls13-mlkem1024.bin", 0x0202, PureMlkem),
        ("openssl-mlkem768.bin", 0x0201, PureMlkem),
        ("tls13-x25519.bin", 0x001D, Classical),
    ] {
        let hs = tls(name);
        let [ch] = &hs.client_hellos[..] else {
            panic!("{name}: {:?}", hs.client_hellos)
        };
        let sh = hs.server_hello.as_ref().expect(name);
        assert_eq!(
            (sh.version, sh.selected_group),
            (0x0304, Some(group)),
            "{name}"
        );
        assert_eq!(class(sh.selected_group), Some(class_), "{name}");
        assert!(ch.supported_versions.contains(&0x0304), "{name}");
        assert!(ch.supported_groups.contains(&group), "{name}");
        assert_eq!(ch.key_share_groups, [group], "{name}");
        assert!(hs.hello_retry.is_none() && !sh.psk_ke() && !sh.downgrade_sentinel);
        assert!(!ch.signature_algorithms.is_empty(), "{name}");
    }
    let hs = tls("tls13-x25519mlkem768.bin");
    let ch = &hs.client_hellos[0];
    assert_eq!(ch.alpn, [b"h2".to_vec(), b"http/1.1".to_vec()]);
    assert_eq!(
        ch.server_name.as_ref().map(|s| s.local_only()),
        Some("server.valence.test")
    );
    assert!(
        !format!("{hs:?}").contains("valence.test"),
        "Debug shows the SNI"
    );
    // Go 1.27 offers ML-DSA signature schemes.
    assert!(
        ch.signature_algorithms
            .starts_with(&[0x0904, 0x0905, 0x0906])
    );
    let ch = &tls("openssl-mlkem768.bin").client_hellos[0];
    assert_eq!(ch.compress_certificate, [1, 3]);
}

#[test]
fn hello_retry_with_and_without_ccs() {
    for (name, first_share, group) in [
        ("tls13-hrr-ccs.bin", 0x11EC, 0x11ED),
        ("openssl-hrr-no-ccs.bin", 0x001D, 0x11EB),
    ] {
        let hs = tls(name);
        let hrr = hs.hello_retry.as_ref().expect(name);
        assert_eq!(hrr.selected_group, Some(group), "{name}");
        let shares: Vec<_> = hs
            .client_hellos
            .iter()
            .map(|c| c.key_share_groups.clone())
            .collect();
        assert_eq!(shares, [vec![first_share], vec![group]], "{name}");
        assert_eq!(
            hs.server_hello.as_ref().and_then(|s| s.selected_group),
            Some(group)
        );
    }
    // The Go client sends ChangeCipherSpec between the two ClientHello messages; the
    // OpenSSL client with -no_middlebox does not.
    let ccs_before_second = |name| {
        let [c, _] = streams(name);
        c[5 + usize::from(u16::from_be_bytes([c[3], c[4]]))] == 20
    };
    assert!(ccs_before_second("tls13-hrr-ccs.bin"));
    assert!(!ccs_before_second("openssl-hrr-no-ccs.bin"));
}

#[test]
fn psk_resumption() {
    let hs = tls("tls13-resume-psk-dhe.bin");
    let (ch, sh) = (&hs.client_hellos[0], hs.server_hello.unwrap());
    assert!(ch.pre_shared_key && ch.psk_key_exchange_modes == [1]);
    assert_eq!(
        (sh.selected_psk_identity, sh.selected_group),
        (Some(0), Some(0x11EC))
    );
    assert!(!sh.psk_ke());

    let hs = tls("openssl-resume-psk-ke.bin");
    let (ch, sh) = (&hs.client_hellos[0], hs.server_hello.unwrap());
    assert!(ch.pre_shared_key && ch.psk_key_exchange_modes.contains(&0));
    assert_eq!(
        (sh.selected_psk_identity, sh.selected_group),
        (Some(0), None)
    );
    assert!(sh.psk_ke());
}

#[test]
fn tls12_chains() {
    let pem = |name: &str| {
        let path = format!("{}/testdata/certs/{name}", env!("CARGO_MANIFEST_DIR"));
        x509::from_pem(&std::fs::read(path).unwrap())
    };
    let hs = tls("tls12-ecdsa-mutual.bin");
    let sh = hs.server_hello.as_ref().unwrap();
    assert_eq!(sh.version, 0x0303);
    let ske = hs.server_key_exchange.unwrap();
    assert_eq!(
        (ske.named_curve, ske.signature_algorithm),
        (Some(0x0018), Some(0x0403))
    );
    // The wire chain is the leaf and the intermediate of the PEM bundle from the same run.
    assert_eq!(hs.server_certificates, pem("ecdsa-chain.pem")[..2]);
    let client: Vec<_> = hs
        .client_certificates
        .iter()
        .map(|c| c.as_ref().unwrap())
        .collect();
    assert_eq!(client.len(), 2);
    assert_eq!(client[0].subject, "CN=client.valence.test,O=Valence test");
    assert_eq!(
        client[1].subject,
        "CN=Valence test intermediate,O=Valence test"
    );

    let hs = tls("tls12-rsa.bin");
    let ske = hs.server_key_exchange.unwrap();
    assert_eq!(
        (ske.named_curve, ske.signature_algorithm),
        (Some(0x0017), Some(0x0804))
    );
    assert_eq!(hs.server_certificates, pem("rsa-chain.pem")[..1]);
    let leaf = hs.server_certificates[0].as_ref().unwrap();
    assert_eq!(
        leaf.key_algorithm().map(|a| a.id.as_str()),
        Some("rsa-2048")
    );
}

#[test]
fn certificates() {
    let pem = |name: &str| -> Vec<CertSummary> {
        let path = format!("{}/testdata/certs/{name}", env!("CARGO_MANIFEST_DIR"));
        x509::from_pem(&std::fs::read(path).unwrap())
            .into_iter()
            .collect::<Result<_, _>>()
            .unwrap()
    };
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02X}")).collect::<String>();

    // Reference values from openssl x509 -nameopt RFC2253.
    let ec = pem("ecdsa-chain.pem");
    let [leaf, inter, root] = &ec[..] else {
        panic!()
    };
    assert_eq!(leaf.subject, "CN=server.valence.test,O=Valence test");
    assert_eq!(leaf.issuer, "CN=Valence test intermediate,O=Valence test");
    assert_eq!(hex(&leaf.serial), "08013AEDE8B063FD");
    assert_eq!(
        hex(&leaf.sha256),
        "72B1513E2238B0839318AD2295DEFEFA5C1B9DF432EED806634F12906EB5052B"
    );
    assert_eq!((leaf.not_before, leaf.not_after), (1767225600, 2082758400));
    assert_eq!(leaf.signature_algorithm_oid, "1.2.840.10045.4.3.2");
    assert_eq!(inter.signature_algorithm_oid, "1.2.840.10045.4.3.3");
    assert_eq!(
        leaf.public_key_curve_oid.as_deref(),
        Some("1.2.840.10045.3.1.7")
    );
    assert_eq!(
        leaf.key_algorithm().map(|a| a.id.as_str()),
        Some("ecdsa-p256")
    );
    assert_eq!(
        root.key_algorithm().map(|a| a.id.as_str()),
        Some("ecdsa-p384")
    );
    assert_eq!((leaf.key_usage, leaf.is_ca), (Some(0x01), false));
    assert_eq!((root.key_usage, root.is_ca), (Some(0x61), true));

    let rsa = pem("rsa-chain.pem");
    assert_eq!(
        rsa.iter().map(|c| c.rsa_modulus_bits).collect::<Vec<_>>(),
        [Some(2048), Some(3072)]
    );
    assert_eq!(hex(&rsa[0].serial), "142856AEF791CDF6");

    for (name, alg, oid) in [
        ("mldsa44-go.pem", "ml-dsa-44", "2.16.840.1.101.3.4.3.17"),
        ("mldsa65-go.pem", "ml-dsa-65", "2.16.840.1.101.3.4.3.18"),
        ("mldsa87-go.pem", "ml-dsa-87", "2.16.840.1.101.3.4.3.19"),
        (
            "mldsa65-openssl.pem",
            "ml-dsa-65",
            "2.16.840.1.101.3.4.3.18",
        ),
        (
            "slh-dsa-sha2-128s-openssl.pem",
            "slh-dsa-sha2-128s",
            "2.16.840.1.101.3.4.3.20",
        ),
    ] {
        for c in pem(name) {
            assert_eq!(
                c.key_algorithm().map(|a| a.id.as_str()),
                Some(alg),
                "{name}"
            );
            assert_eq!(
                (&*c.signature_algorithm_oid, &*c.public_key_algorithm_oid),
                (oid, oid)
            );
            assert_eq!((c.public_key_curve_oid, c.rsa_modulus_bits), (None, None));
        }
    }
    let mldsa = &pem("mldsa65-openssl.pem")[0];
    assert_eq!(mldsa.subject, "O=Valence test,CN=mldsa65.valence.test");
    assert_eq!(
        hex(&mldsa.sha256),
        "1C06A655B1B2E6503F02A6D9DB2F230E3C2C06B35D81BDF9282617A13F99ED93"
    );
    assert!(mldsa.is_ca);
}

#[test]
fn ssh_key_exchange() {
    for (name, kex, class_) in [
        (
            "ssh-mlkem768x25519.bin",
            "mlkem768x25519-sha256",
            GroupClass::HybridMlkem,
        ),
        (
            "ssh-curve25519.bin",
            "curve25519-sha256",
            GroupClass::Classical,
        ),
    ] {
        let [c, s] = streams(name);
        let hs = capture(&[c.clone(), s.clone()]).ssh();
        assert_eq!(hs.errors, [None, None], "{name}");
        assert_eq!(hs.client_dir, Some(Dir::C2s));
        assert_eq!(hs.kex.as_deref(), Some(kex));
        assert_eq!(registry::ssh_kex(kex).map(|k| k.class), Some(class_));
        assert_eq!(hs.host_key_algorithm.as_deref(), Some("ssh-ed25519"));
        assert!(
            hs.banners
                .iter()
                .all(|b| b.as_ref().unwrap().starts_with("SSH-2.0-OpenSSH_10"))
        );
        assert_eq!(hs.outcome(true), Outcome::Ok);

        // The kernel C2S direction is the first banner, which can be the server.
        let swapped = capture(&[s.clone(), c.clone()]).ssh();
        assert_eq!(
            (swapped.client_dir, &swapped.kex),
            (Some(Dir::S2c), &hs.kex)
        );

        // Ciphertext follows NEWKEYS in the fixture. Garbage there changes nothing.
        let mut garbage = capture(&[c.clone(), s.clone()]);
        garbage.push(Dir::C2s, c.len() as u32, &[0xff; 64]);
        assert_eq!(garbage.ssh(), hs);

        let mut cut = TcpCapture::new();
        cut.push(Dir::C2s, 0, &c[..c.len() / 4]);
        cut.push(Dir::S2c, 0, &s);
        let cut = cut.ssh();
        assert_eq!(
            (cut.outcome(true), cut.outcome(false)),
            (Outcome::AbortClose, Outcome::Unknown)
        );
        assert!(matches!(cut.errors[0], Some(Error::Truncated(_))));
    }
}

/// Splits `data` at `at`, then delivers the second piece, an overlap, the first piece
/// and the first piece again.
fn deliver_split(c: &mut TcpCapture, dir: Dir, data: &[u8], at: usize) {
    let (a, b) = data.split_at(at);
    c.push(dir, at as u32, b);
    let o = at / 2..(at + 7).min(data.len());
    c.push(dir, o.start as u32, &data[o]);
    c.push(dir, 0, a);
    c.push(dir, 0, a);
}

struct Rng(u64);

impl Rng {
    fn next(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }
}

const TCP: [&str; 14] = [
    "tls13-x25519mlkem768.bin",
    "tls13-secp256r1mlkem768.bin",
    "tls13-secp384r1mlkem1024.bin",
    "tls13-mlkem1024.bin",
    "tls13-x25519.bin",
    "tls13-hrr-ccs.bin",
    "tls13-resume-psk-dhe.bin",
    "tls12-ecdsa-mutual.bin",
    "tls12-rsa.bin",
    "openssl-hrr-no-ccs.bin",
    "openssl-mlkem768.bin",
    "openssl-resume-psk-ke.bin",
    "ssh-mlkem768x25519.bin",
    "ssh-curve25519.bin",
];

#[test]
fn tcp_chunking_does_not_change_the_result() {
    for name in TCP {
        let s = streams(name).map(|mut b| {
            b.truncate(TcpCapture::CAP);
            b
        });
        let parse = |c: &TcpCapture| (c.tls(), c.ssh());
        let want = parse(&capture(&s));
        for d in 0..2 {
            for at in 0..=s[d].len() {
                let mut c = TcpCapture::new();
                deliver_split(&mut c, DIRS[d], &s[d], at);
                c.push(DIRS[1 - d], 0, &s[1 - d]);
                assert!(parse(&c) == want, "{name}: direction {d}, split at {at}");
            }
        }
        let mut rng = Rng(0x9e3779b97f4a7c15);
        for _ in 0..20 {
            let mut chunks = Vec::new();
            for (d, b) in s.iter().enumerate() {
                let mut off = 0;
                while off < b.len() {
                    let n = 1 + rng.next(300).min(b.len() - off - 1);
                    chunks.push((d, off, n));
                    off += n;
                }
            }
            for i in (1..chunks.len()).rev() {
                chunks.swap(i, rng.next(i + 1));
            }
            let dups: Vec<_> = (0..chunks.len() / 4)
                .map(|_| chunks[rng.next(chunks.len())])
                .collect();
            let mut c = TcpCapture::new();
            for (d, off, n) in chunks.into_iter().chain(dups) {
                c.push(DIRS[d], off as u32, &s[d][off..off + n]);
            }
            assert!(parse(&c) == want, "{name}: random chunks");
        }
    }
}

fn quic(name: &str, client: QuicDir) -> QuicFlow {
    let server = match client {
        QuicDir::Ingress => QuicDir::Egress,
        QuicDir::Egress => QuicDir::Ingress,
    };
    let mut f = QuicFlow::new(0);
    for (dir, b) in load(name) {
        f.push(if dir == 0 { client } else { server }, &b);
    }
    f
}

#[test]
fn quic_flights() {
    for (name, version, retry) in [
        ("quic-v1.bin", VERSION_1, false),
        ("quic-v2.bin", VERSION_2, false),
        ("quic-v1-retry.bin", VERSION_1, true),
    ] {
        for client in [QuicDir::Egress, QuicDir::Ingress] {
            let r = quic(name, client).poll(0).expect(name);
            assert_eq!(r.outcome, Outcome::Ok, "{name}");
            assert_eq!(r.client_dir, Some(client), "{name}");
            assert_eq!(
                (r.original_version, r.negotiated_version),
                (Some(version), Some(version))
            );
            assert_eq!(r.retry, retry, "{name}");
            assert_eq!(
                (r.undecrypted_packets, r.malformed_packets),
                (0, 0),
                "{name}"
            );
            let ch = &r.tls.client_hellos[0];
            assert_eq!(ch.key_share_groups[0], 0x11EC, "{name}");
            assert_eq!(ch.alpn, [b"valence".to_vec()]);
            let sh = r.tls.server_hello.as_ref().unwrap();
            assert_eq!(
                (sh.version, sh.selected_group),
                (0x0304, Some(0x11EC)),
                "{name}"
            );
        }
        // The X25519MLKEM768 ClientHello spans more than one Initial datagram.
        let first = load(name).into_iter().find(|r| r.0 == 0).unwrap();
        let mut f = QuicFlow::new(0);
        f.push(QuicDir::Egress, &first.1);
        let r = f.poll(u64::MAX).unwrap();
        assert!(r.tls.client_hellos.is_empty(), "{name}");
        assert!(
            matches!(r.tls.client_error, Some(Error::Truncated(_))),
            "{name}"
        );
        assert_eq!(r.outcome, Outcome::AbortClose);
    }
}

#[test]
fn quic_known_answers() {
    // RFC 9001 and RFC 9369 appendix A: the same ClientHello and ServerHello.
    for (rfc, version) in [("rfc9001", VERSION_1), ("rfc9369", VERSION_2)] {
        let r = quic(&format!("quic-{rfc}-initial.bin"), QuicDir::Egress)
            .poll(u64::MAX)
            .unwrap();
        assert_eq!(r.client_dir, Some(QuicDir::Egress), "{rfc}");
        assert_eq!(
            (r.original_version, r.negotiated_version),
            (Some(version), Some(version))
        );
        assert_eq!(r.outcome, Outcome::AbortClose, "no short header");
        let ch = &r.tls.client_hellos[0];
        assert_eq!(ch.supported_groups, [0x001d, 0x0017, 0x0018]);
        assert_eq!(ch.key_share_groups, [0x001d]);
        assert_eq!(ch.supported_versions, [0x0304]);
        assert_eq!(ch.alpn, [b"alpn".to_vec()]);
        assert_eq!(ch.psk_key_exchange_modes, [1]);
        assert_eq!(
            ch.signature_algorithms,
            [0x0403, 0x0503, 0x0603, 0x0203, 0x0804, 0x0805, 0x0806]
        );
        assert_eq!(ch.server_name.as_ref().unwrap().local_only(), "example.com");
        let sh = r.tls.server_hello.unwrap();
        assert_eq!(
            (sh.cipher_suite, sh.selected_group, sh.version),
            (0x1301, Some(0x001d), 0x0304)
        );

        let r = quic(&format!("quic-{rfc}-retry.bin"), QuicDir::Egress)
            .poll(u64::MAX)
            .unwrap();
        assert!(r.retry, "{rfc} Retry integrity tag");
        assert_eq!(r.undecrypted_packets, 0);
    }
    // A Retry tag that does not match the ODCID is rejected.
    let mut recs = load("quic-rfc9001-retry.bin");
    *recs[1].1.last_mut().unwrap() ^= 1;
    let mut f = QuicFlow::new(0);
    for (d, b) in &recs {
        f.push(
            if *d == 0 {
                QuicDir::Egress
            } else {
                QuicDir::Ingress
            },
            b,
        );
    }
    let r = f.poll(u64::MAX).unwrap();
    assert!(!r.retry);
    assert_eq!(r.undecrypted_packets, 1);
}

#[test]
fn quic_datagram_order_does_not_change_the_result() {
    for name in [
        "quic-v1.bin",
        "quic-v2.bin",
        "quic-v1-retry.bin",
        "quic-rfc9001-initial.bin",
        "quic-rfc9369-retry.bin",
    ] {
        let recs = load(name);
        let want = quic(name, QuicDir::Ingress).poll(u64::MAX);
        let mut rng = Rng(0x2545f4914f6cdd1d);
        let mut order: Vec<usize> = (0..recs.len()).collect();
        for round in 0..300 {
            if round == 0 {
                order.reverse();
            } else {
                for i in (1..order.len()).rev() {
                    order.swap(i, rng.next(i + 1));
                }
            }
            let mut f = QuicFlow::new(0);
            for &i in &order {
                let (dir, b) = &recs[i];
                f.push(
                    if *dir == 0 {
                        QuicDir::Ingress
                    } else {
                        QuicDir::Egress
                    },
                    b,
                );
            }
            assert!(f.poll(u64::MAX) == want, "{name}: order {order:?}");
        }
    }
}
