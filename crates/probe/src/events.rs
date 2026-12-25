// SPDX-License-Identifier: Apache-2.0

//! Ring buffer records as typed values.

use crate::abi::{self, CaptureChunk, ConnSummary, QuicDatagram};
use crate::{Context, Result};
use libbpf_rs::{MapCore, RingBuffer, RingBufferBuilder};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::Duration;
use std::{fmt, mem};

/// One ring buffer record. Capture chunks and QUIC datagrams are large, so they are boxed.
#[derive(Debug, Clone)]
pub enum Event {
    /// The single outcome of a TCP connection.
    Summary(ConnSummary),
    /// Plaintext handshake bytes of one direction.
    Chunk(Box<CaptureChunk>),
    /// One sampled QUIC datagram.
    Quic(Box<QuicDatagram>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EventError {
    Short(usize),
    Kind(u16),
    AbiVersion(u16),
    Length { kind: u16, len: u32 },
    Field(&'static str),
}

impl fmt::Display for EventError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Short(n) => write!(f, "record of {n} bytes is shorter than its header"),
            Self::Kind(k) => write!(f, "unknown record kind {k}"),
            Self::AbiVersion(v) => write!(f, "record ABI version {v}, expected {}", abi::VERSION),
            Self::Length { kind, len } => write!(f, "record kind {kind} has length {len}"),
            Self::Field(name) => write!(f, "record field {name} is out of range"),
        }
    }
}

impl std::error::Error for EventError {}

impl Event {
    /// Parses one record and checks its header and the bounded length fields.
    pub fn parse(b: &[u8]) -> Result<Self, EventError> {
        if b.len() < 8 {
            return Err(EventError::Short(b.len()));
        }
        let kind = u16::from_ne_bytes([b[0], b[1]]);
        let version = u16::from_ne_bytes([b[2], b[3]]);
        let len = u32::from_ne_bytes([b[4], b[5], b[6], b[7]]);
        if version != abi::VERSION {
            return Err(EventError::AbiVersion(version));
        }
        let want = match abi::EventKind(u32::from(kind)) {
            abi::EventKind::EPITAXY_EV_CONN_SUMMARY => mem::size_of::<ConnSummary>(),
            abi::EventKind::EPITAXY_EV_CAPTURE_CHUNK => mem::size_of::<CaptureChunk>(),
            abi::EventKind::EPITAXY_EV_QUIC_DGRAM => mem::size_of::<QuicDatagram>(),
            _ => return Err(EventError::Kind(kind)),
        };
        if len as usize != want || b.len() < want {
            return Err(EventError::Length { kind, len });
        }
        let short = || EventError::Short(b.len());
        Ok(match abi::EventKind(u32::from(kind)) {
            abi::EventKind::EPITAXY_EV_CONN_SUMMARY => {
                Self::Summary(abi::from_bytes(b).ok_or_else(short)?)
            }
            abi::EventKind::EPITAXY_EV_CAPTURE_CHUNK => {
                let c: CaptureChunk = abi::from_bytes(b).ok_or_else(short)?;
                if c.data_len == 0 || usize::from(c.data_len) > c.data.len() {
                    return Err(EventError::Field("data_len"));
                }
                Self::Chunk(Box::new(c))
            }
            _ => {
                let q: QuicDatagram = abi::from_bytes(b).ok_or_else(short)?;
                if usize::from(q.copied_len) > q.data.len() {
                    return Err(EventError::Field("copied_len"));
                }
                Self::Quic(Box::new(q))
            }
        })
    }
}

/// The address on the wire. The close hook of a dual-stack socket reports an IPv4 peer as an
/// IPv4-mapped address, and the packet hooks report it as IPv4. Envoy also unmaps the peer of a
/// dual-stack listener before it hashes it, so one client always has one text form and cohort.
fn addr(family: u8, raw: &[u8; 16], port: u16) -> SocketAddr {
    let ip = if i32::from(family) == libc::AF_INET6 {
        Ipv6Addr::from(*raw).to_canonical()
    } else {
        IpAddr::V4(Ipv4Addr::new(raw[0], raw[1], raw[2], raw[3]))
    };
    SocketAddr::new(ip, port)
}

impl ConnSummary {
    pub fn local(&self) -> SocketAddr {
        addr(self.family, &self.local_addr, self.local_port)
    }

    pub fn remote(&self) -> SocketAddr {
        addr(self.family, &self.remote_addr, self.remote_port)
    }

    pub fn has(&self, f: abi::Flag) -> bool {
        self.flags & f.0 != 0
    }
}

impl CaptureChunk {
    pub fn data(&self) -> &[u8] {
        &self.data[..usize::from(self.data_len).min(self.data.len())]
    }
}

impl QuicDatagram {
    pub fn data(&self) -> &[u8] {
        &self.data[..usize::from(self.copied_len).min(self.data.len())]
    }

    pub fn peer(&self) -> SocketAddr {
        addr(self.key.family, &self.key.peer, self.key.peer_port)
    }

    pub fn local(&self) -> SocketAddr {
        addr(self.key.family, &self.local_addr, self.local_port)
    }
}

/// Reads all three ring buffers. The kernel submits without wakeup until a ring
/// holds 2 MiB, so [`Events::poll`] also drains the rings when it times out.
pub struct Events {
    rb: RingBuffer<'static>,
    rx: Receiver<Result<Event, EventError>>,
}

impl Events {
    pub(crate) fn new(
        events: &dyn MapCore,
        capture: &dyn MapCore,
        quic: &dyn MapCore,
    ) -> Result<Self> {
        let (tx, rx) = channel();
        let mut b = RingBufferBuilder::new();
        for map in [events, capture, quic] {
            let tx: Sender<_> = tx.clone();
            b.add(map, move |data: &[u8]| {
                // The receiver lives as long as the ring buffer, so a send cannot fail.
                let _ = tx.send(Event::parse(data));
                0
            })
            .ctx(|| "add ring buffer".into())?;
        }
        let rb = b.build().ctx(|| "build ring buffer".into())?;
        Ok(Self { rb, rx })
    }

    /// Waits up to `timeout` for records and appends every available record to `out`.
    pub fn poll(&mut self, timeout: Duration, out: &mut Vec<Event>) -> Result<()> {
        match self.rb.poll(timeout) {
            Err(e) if e.kind() != libbpf_rs::ErrorKind::Interrupted => {
                return Err(e).ctx(|| "poll ring buffers".into());
            }
            _ => {}
        }
        self.rb.consume().ctx(|| "consume ring buffers".into())?;
        for r in self.rx.try_iter() {
            out.push(r.map_err(|e| crate::Error::Io {
                context: "ring buffer record".into(),
                source: std::io::Error::new(std::io::ErrorKind::InvalidData, e),
            })?);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record<T: abi::Pod>(mut v: T, kind: abi::EventKind, edit: impl FnOnce(&mut T)) -> Vec<u8> {
        edit(&mut v);
        let mut b = abi::bytes(&v).to_vec();
        b[0..2].copy_from_slice(&(kind.0 as u16).to_ne_bytes());
        b[2..4].copy_from_slice(&abi::VERSION.to_ne_bytes());
        let len = b.len() as u32;
        b[4..8].copy_from_slice(&len.to_ne_bytes());
        b
    }

    #[test]
    fn a_dual_stack_peer_has_one_address() {
        let v4 = |b: [u8; 4]| std::array::from_fn(|i| if i < 4 { b[i] } else { 0 });
        let mapped = Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped().octets();
        let want: SocketAddr = "192.0.2.1:7".parse().unwrap();
        assert_eq!(addr(libc::AF_INET as u8, &v4([192, 0, 2, 1]), 7), want);
        assert_eq!(addr(libc::AF_INET6 as u8, &mapped, 7), want);
        let v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
        assert_eq!(
            addr(libc::AF_INET6 as u8, &v6.octets(), 7),
            SocketAddr::new(v6.into(), 7)
        );
    }

    #[test]
    fn parse_checks_headers_and_lengths() {
        let s = record(
            ConnSummary::default(),
            abi::EventKind::EPITAXY_EV_CONN_SUMMARY,
            |s| s.local_port = 443,
        );
        assert!(matches!(Event::parse(&s), Ok(Event::Summary(x)) if x.local_port == 443));
        assert_eq!(Event::parse(&s[..7]).unwrap_err(), EventError::Short(7));
        assert_eq!(
            Event::parse(&s[..100]).unwrap_err(),
            EventError::Length { kind: 1, len: 112 }
        );
        let mut bad = s.clone();
        bad[2] ^= 0xff;
        assert!(matches!(Event::parse(&bad), Err(EventError::AbiVersion(_))));
        bad = s.clone();
        bad[0] = 9;
        assert_eq!(Event::parse(&bad).unwrap_err(), EventError::Kind(9));
        // A chunk record with a summary length.
        bad = s.clone();
        bad[0] = 2;
        assert!(matches!(Event::parse(&bad), Err(EventError::Length { .. })));

        let kind = abi::EventKind::EPITAXY_EV_CAPTURE_CHUNK;
        let c = record(CaptureChunk::default(), kind, |c| c.data_len = 3);
        assert!(matches!(Event::parse(&c), Ok(Event::Chunk(x)) if x.data().len() == 3));
        let c = record(CaptureChunk::default(), kind, |c| c.data_len = 2049);
        assert_eq!(Event::parse(&c).unwrap_err(), EventError::Field("data_len"));
        let c = record(CaptureChunk::default(), kind, |c| c.data_len = 0);
        assert_eq!(Event::parse(&c).unwrap_err(), EventError::Field("data_len"));

        let kind = abi::EventKind::EPITAXY_EV_QUIC_DGRAM;
        let q = record(QuicDatagram::default(), kind, |q| q.copied_len = 1537);
        assert_eq!(
            Event::parse(&q).unwrap_err(),
            EventError::Field("copied_len")
        );
    }
}
