// SPDX-License-Identifier: Apache-2.0

//! Parsers for the handshake bytes that the Valence kernel sensor captures.
//! The crate does no I/O.
//!
//! All input is untrusted network data. The parsers do not panic, check every length
//! against the remaining input and stay inside these bounds:
//!
//! | Type | Input | Memory bound |
//! | :--- | :--- | :--- |
//! | [`TcpCapture`] | capture chunks of one TCP connection | 16 KiB of data and a 2 KiB bitmap per direction |
//! | [`QuicFlow`] | sampled datagrams of one QUIC flow | 16 KiB of CRYPTO data per direction, 32 KiB of packets that wait for keys, 4 key candidates |
//! | [`x509`] | one DER certificate or a PEM bundle | proportional to the input |
//!
//! Work is linear in the input. A parse reads all input so far, so call
//! [`TcpCapture::tls`] or [`TcpCapture::ssh`] once, when the kernel summary of the
//! connection arrives.
//!
//! The crate holds no codepoint, OID or level tables. Classification goes through
//! `registry`.

mod buf;
pub mod quic;
pub mod ssh;
pub mod tls;
pub mod x509;

use buf::Reassembler;
use std::fmt;

pub use quic::{QuicDir, QuicFlow, QuicResult};
pub use ssh::SshHandshake;
pub use tls::TlsHandshake;

/// A parse failure. The value names the field that failed, for example
/// `client_hello.extensions.key_share`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The input ends inside the field. This is normal at the capture cap.
    Truncated(&'static str),
    /// The field has a value that the protocol does not allow.
    Invalid(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Truncated(field) => write!(f, "{field}: the input ends inside the field"),
            Error::Invalid(field) => write!(f, "{field}: the value is not valid"),
        }
    }
}

impl std::error::Error for Error {}

/// The capture direction of a TCP connection, as `enum valence_dir` of the kernel ABI.
/// For TLS, C2S is the direction of the ClientHello. For SSH it is the direction of the
/// first banner that the kernel saw, which is not always the client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Dir {
    C2s = 0,
    S2c = 1,
}

/// The connection outcome that user space decides for QUIC and SSH.
/// The kernel decides it for TLS over TCP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Ok,
    AbortClientAlert,
    AbortServerAlert,
    AbortClose,
    /// Never counts as a failure.
    Unknown,
}

/// The capture of one TCP connection, filled from `struct valence_capture_chunk` records.
///
/// Chunks can arrive in any order, more than once and with gaps. Each direction keeps the
/// first 16 KiB of stream bytes. The first copy of a byte wins. The parsers read only the
/// bytes before the first gap.
pub struct TcpCapture {
    dirs: [Reassembler; 2],
}

impl TcpCapture {
    /// Bytes kept per direction. The kernel caps are 8 KiB and 16 KiB.
    pub const CAP: usize = 16 * 1024;

    pub fn new() -> Self {
        TcpCapture {
            dirs: [Reassembler::new(Self::CAP), Reassembler::new(Self::CAP)],
        }
    }

    /// Adds the chunk bytes at `stream_off` in direction `dir`. Bytes past [`Self::CAP`]
    /// are dropped.
    pub fn push(&mut self, dir: Dir, stream_off: u32, data: &[u8]) {
        self.dirs[dir as usize].insert(stream_off.into(), data);
    }

    /// Parses the TLS records of both directions.
    pub fn tls(&self) -> TlsHandshake {
        tls::from_records(self.dirs[0].bytes(), self.dirs[1].bytes())
    }

    /// Parses the SSH banners and binary packets of both directions.
    pub fn ssh(&self) -> SshHandshake {
        ssh::parse([self.dirs[0].bytes(), self.dirs[1].bytes()])
    }
}

impl Default for TcpCapture {
    fn default() -> Self {
        Self::new()
    }
}
