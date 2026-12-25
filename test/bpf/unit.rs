// SPDX-License-Identifier: Apache-2.0

//! eBPF unit tests. They run the production record
//! cursor, ServerHello parser, outcome rules, capture and QUIC sampling through
//! BPF_PROG_TEST_RUN on the state wrapper in test/bpf/test.bpf.c.
//! They need root. Run them with `make test-bpf`; an argument filters by name.

#![allow(unsafe_code)]

#[allow(clippy::all, unused_imports)]
mod skel {
    include!(concat!(env!("OUT_DIR"), "/epitaxy_test.skel.rs"));
}

use libbpf_rs::skel::{OpenSkel, SkelBuilder};
use libbpf_rs::{MapCore, MapFlags, ProgramInput, RingBufferBuilder};
use probe::Event;
use probe::abi::{self, Conn, ConnSummary, Counter, Flag, Outcome};
use skel::{EpitaxyTestSkel, EpitaxyTestSkelBuilder};
use std::cell::RefCell;
use std::mem::MaybeUninit;
use std::rc::Rc;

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

fn f(x: Flag) -> u32 {
    x.0
}

fn out(x: Outcome) -> u8 {
    x.0 as u8
}

// ---------------------------------------------------------------- TLS bytes

fn rec(t: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![t, 3, 3, (body.len() >> 8) as u8, body.len() as u8];
    v.extend_from_slice(body);
    v
}

fn hs(t: u8, body: &[u8]) -> Vec<u8> {
    let n = body.len();
    let mut v = vec![t, (n >> 16) as u8, (n >> 8) as u8, n as u8];
    v.extend_from_slice(body);
    v
}

fn ext(t: u16, body: &[u8]) -> Vec<u8> {
    let mut v = t.to_be_bytes().to_vec();
    v.extend_from_slice(&(body.len() as u16).to_be_bytes());
    v.extend_from_slice(body);
    v
}

fn sv(v: u16) -> Vec<u8> {
    ext(43, &v.to_be_bytes())
}

fn key_len(group: u16) -> usize {
    match group {
        0x11ec => 1120,
        0x11eb => 1153,
        0x11ed => 1665,
        0x0201 => 1088,
        0x001d => 32,
        _ => 65,
    }
}

fn ks(group: u16) -> Vec<u8> {
    let n = key_len(group);
    let mut b = group.to_be_bytes().to_vec();
    b.extend_from_slice(&(n as u16).to_be_bytes());
    b.extend(std::iter::repeat_n(0x5a, n));
    ext(51, &b)
}

const HRR_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

struct Sh {
    legacy: u16,
    random: [u8; 32],
    sid: usize,
    cipher: u16,
    exts: Option<Vec<u8>>,
}

impl Sh {
    fn tls13(group: u16) -> Self {
        let mut exts = sv(0x0304);
        exts.extend(ks(group));
        Self {
            legacy: 0x0303,
            random: [7; 32],
            sid: 32,
            cipher: 0x1301,
            exts: Some(exts),
        }
    }

    fn tls12() -> Self {
        Self {
            legacy: 0x0303,
            random: [7; 32],
            sid: 32,
            cipher: 0xc02f,
            exts: Some(ext(0xff01, &[0])),
        }
    }

    fn msg(&self) -> Vec<u8> {
        let mut b = self.legacy.to_be_bytes().to_vec();
        b.extend_from_slice(&self.random);
        b.push(self.sid as u8);
        b.extend(std::iter::repeat_n(0x11, self.sid));
        b.extend_from_slice(&self.cipher.to_be_bytes());
        b.push(0);
        if let Some(e) = &self.exts {
            b.extend_from_slice(&(e.len() as u16).to_be_bytes());
            b.extend_from_slice(e);
        }
        hs(2, &b)
    }

    fn rec(&self) -> Vec<u8> {
        rec(22, &self.msg())
    }
}

fn hrr(group: u16) -> Vec<u8> {
    let mut exts = sv(0x0304);
    exts.extend(ext(51, &group.to_be_bytes()));
    Sh {
        legacy: 0x0303,
        random: HRR_RANDOM,
        sid: 32,
        cipher: 0x1301,
        exts: Some(exts),
    }
    .rec()
}

fn ch(len: usize) -> Vec<u8> {
    rec(22, &hs(1, &vec![0xab; len]))
}

fn ccs() -> Vec<u8> {
    rec(20, &[1])
}

fn enc(len: usize) -> Vec<u8> {
    rec(23, &vec![0xee; len])
}

fn alert(level: u8, desc: u8) -> Vec<u8> {
    rec(21, &[level, desc])
}

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

/// A TLS 1.3 server first flight in middlebox compatibility mode.
fn server_flight13(group: u16) -> Vec<u8> {
    cat(&[
        &Sh::tls13(group).rec(),
        &ccs(),
        &enc(30),
        &enc(1200),
        &enc(100),
        &enc(53),
    ])
}

// ---------------------------------------------------------------- test rig

const ISN_C: u32 = 0xfffff000; // wraps during the tests
const SKB_MAX: usize = 3000;
const ISN_S: u32 = 0x10000000;

struct Rig {
    skel: EpitaxyTestSkel<'static>,
    events: Rc<RefCell<Vec<Event>>>,
    rb: libbpf_rs::RingBuffer<'static>,
    /// The local socket is the client: C2S is egress.
    client: bool,
    /// The socket exists before the cgroup becomes strict.
    existing: bool,
    /// The next segments are not the first of their stream.
    head_lost: bool,
    cookie: u64,
}

impl Rig {
    fn new() -> Self {
        let storage = Box::leak(Box::new(MaybeUninit::uninit()));
        let mut open = EpitaxyTestSkelBuilder::default()
            .open(storage)
            .expect("open test object");
        // A small ring lets the tests fill it and check the retry path.
        open.maps
            .events
            .set_max_entries(4096)
            .expect("resize events");
        let skel = open.load().expect("load test object");
        for g in registry::groups() {
            skel.maps
                .group_class
                .update(&g.codepoint.to_ne_bytes(), &[g.class as u8], MapFlags::ANY)
                .expect("group_class");
        }
        let events = Rc::new(RefCell::new(Vec::new()));
        let mut b = RingBufferBuilder::new();
        for m in [&skel.maps.events, &skel.maps.capture, &skel.maps.quic] {
            let ev = events.clone();
            b.add(m, move |d: &[u8]| {
                ev.borrow_mut().push(Event::parse(d).expect("valid record"));
                0
            })
            .expect("ring");
        }
        let rb = b.build().expect("ring buffer");
        Self {
            skel,
            events,
            rb,
            client: true,
            existing: false,
            head_lost: false,
            cookie: 1,
        }
    }

    fn reset(&mut self, client: bool) {
        self.client = client;
        self.cookie += 1;
        self.set_conn(&Conn::default());
        let _ = self.drain();
    }

    fn set_conn(&self, c: &Conn) {
        self.skel
            .maps
            .test_conn
            .update(&0u32.to_ne_bytes(), abi::bytes(c), MapFlags::ANY)
            .expect("set conn");
    }

    fn conn(&self) -> Conn {
        let v = self
            .skel
            .maps
            .test_conn
            .lookup(&0u32.to_ne_bytes(), MapFlags::ANY)
            .expect("get conn");
        abi::from_bytes(&v.expect("conn")).expect("conn size")
    }

    fn set_strict(&self, min_tls_version: u16, min_class: u8) {
        let mut v = [0u8; 8];
        v[..2].copy_from_slice(&min_tls_version.to_ne_bytes());
        v[2] = min_class;
        // The wrapper uses cgroup id 1.
        self.skel
            .maps
            .strict_cgroups
            .update(&1u64.to_ne_bytes(), &v, MapFlags::ANY)
            .expect("strict");
    }

    fn clear_strict(&self) {
        let _ = self.skel.maps.strict_cgroups.delete(&1u64.to_ne_bytes());
    }

    /// Runs one IPv4 TCP skb through the wrapper and returns the verdict.
    fn tcp(&self, egress: bool, seq: u32, payload: &[u8]) -> u32 {
        let (src, dst, sport, dport) = if egress == self.client {
            ([10, 0, 0, 1], [10, 0, 0, 2], 40000u16, 443u16)
        } else {
            ([10, 0, 0, 2], [10, 0, 0, 1], 443, 40000)
        };
        let mut p = eth_ip(src, dst, 6, 20 + payload.len());
        p.extend_from_slice(&sport.to_be_bytes());
        p.extend_from_slice(&dport.to_be_bytes());
        p.extend_from_slice(&seq.to_be_bytes());
        p.extend_from_slice(&[0, 0, 0, 1, 0x50, 0x18, 0xff, 0xff, 0, 0, 0, 0]);
        p.extend_from_slice(payload);
        self.run(&p, egress, None)
    }

    fn run(&self, pkt: &[u8], egress: bool, gso: Option<(u32, u32)>) -> u32 {
        let mut tin = [0u8; 24];
        tin[16] = self.head_lost.into();
        tin[..8].copy_from_slice(&self.cookie.to_ne_bytes());
        tin[8..12].copy_from_slice(&u32::from(egress).to_ne_bytes());
        if !self.client && !self.existing {
            tin[12..16].copy_from_slice(&ISN_S.to_ne_bytes());
        }
        self.skel
            .maps
            .test_in
            .update(&0u32.to_ne_bytes(), &tin, MapFlags::ANY)
            .expect("test_in");
        let mut ctx = vec![0u8; size_of::<skel::types::__sk_buff>()];
        if let Some((segs, size)) = gso {
            let sk = std::mem::offset_of!(skel::types::__sk_buff, gso_segs);
            ctx[sk..sk + 4].copy_from_slice(&segs.to_ne_bytes());
            let sz = std::mem::offset_of!(skel::types::__sk_buff, gso_size);
            ctx[sz..sz + 4].copy_from_slice(&size.to_ne_bytes());
        }
        let input = ProgramInput {
            data_in: Some(pkt),
            context_in: gso.map(|_| &mut ctx[..]),
            ..Default::default()
        };
        self.skel
            .progs
            .epitaxy_test_skb
            .test_run(input)
            .expect("test run")
            .return_value
    }

    /// BPF_PROG_TEST_RUN takes at most one page of packet data, so a longer
    /// payload goes in skbs of SKB_MAX bytes.
    fn feed(&self, egress: bool, isn: u32, off: u32, b: &[u8]) -> u32 {
        let mut v = 1;
        for (i, part) in b.chunks(SKB_MAX).enumerate() {
            v = self.tcp(egress, isn.wrapping_add(off + (i * SKB_MAX) as u32), part);
        }
        if b.is_empty() {
            self.tcp(egress, isn.wrapping_add(off), b)
        } else {
            v
        }
    }

    fn c2s(&self, off: u32, b: &[u8]) -> u32 {
        self.feed(self.client, ISN_C, off, b)
    }

    fn s2c(&self, off: u32, b: &[u8]) -> u32 {
        self.feed(!self.client, ISN_S, off, b)
    }

    fn close(&self) {
        let mut p = eth_ip([10, 0, 0, 1], [10, 0, 0, 2], 6, 20);
        p.extend_from_slice(&[0; 20]);
        let input = ProgramInput {
            data_in: Some(&p),
            ..Default::default()
        };
        self.skel
            .progs
            .epitaxy_test_close
            .test_run(input)
            .expect("close run");
    }

    fn drain(&self) -> Vec<Event> {
        self.rb.consume().expect("consume");
        std::mem::take(&mut *self.events.borrow_mut())
    }

    fn summaries(&self) -> Vec<ConnSummary> {
        self.drain()
            .into_iter()
            .filter_map(|e| {
                if let Event::Summary(s) = e {
                    Some(s)
                } else {
                    None
                }
            })
            .collect()
    }

    fn chunks(&self) -> Vec<abi::CaptureChunk> {
        self.drain()
            .into_iter()
            .filter_map(|e| {
                if let Event::Chunk(c) = e {
                    Some(*c)
                } else {
                    None
                }
            })
            .collect()
    }

    fn counter(&self, c: Counter) -> u64 {
        let v = self
            .skel
            .maps
            .counters
            .lookup_percpu(&c.0.to_ne_bytes(), MapFlags::ANY)
            .expect("counters")
            .unwrap_or_default();
        v.iter()
            .map(|b| u64::from_ne_bytes(b[..8].try_into().unwrap()))
            .sum()
    }

    /// Client hello then the given server bytes as one skb.
    fn hello(&self, server: &[u8]) {
        let c = ch(300);
        self.c2s(0, &c);
        self.s2c(0, server);
    }
}

fn eth_ip(src: [u8; 4], dst: [u8; 4], proto: u8, l4_len: usize) -> Vec<u8> {
    let mut p = vec![0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0x08, 0x00];
    let tot = (20 + l4_len) as u16;
    p.extend_from_slice(&[0x45, 0]);
    p.extend_from_slice(&tot.to_be_bytes());
    p.extend_from_slice(&[0, 0, 0x40, 0, 64, proto, 0, 0]);
    p.extend_from_slice(&src);
    p.extend_from_slice(&dst);
    p
}

fn has(c: &Conn, x: Flag) -> bool {
    c.flags & x.0 != 0
}

/// The connection state without the fields that carry time, and without the
/// scratch bytes of the ServerHello field buffer. The capture can
/// hold up to 4 bytes of a stop record header that straddles two skbs, because
/// the cursor learns the record type only when the header is complete.
fn shape(mut c: Conn) -> Vec<u8> {
    c.start_ns = 0;
    c.outcome_ns = 0;
    c.sh.buf = [0; 4];
    for d in &mut c.dir {
        d.cap_off = 0;
    }
    abi::bytes(&c).to_vec()
}

fn same(a: &Conn, b: &Conn) -> bool {
    shape(*a) == shape(*b)
        && a.dir
            .iter()
            .zip(&b.dir)
            .all(|(x, y)| x.cap_off.abs_diff(y.cap_off) <= 4)
}

fn one_summary(r: &Rig) -> Result<ConnSummary, String> {
    let s = r.summaries();
    if s.len() != 1 {
        return Err(format!("{} summaries, want 1", s.len()));
    }
    Ok(s[0])
}

// ---------------------------------------------------------------- cursor

fn split_every_position(r: &mut Rig) -> T {
    let flight = cat(&[&server_flight13(0x11ec), &enc(250)]);
    let c = ch(500);
    // Reference: the whole flight in one skb, as TSO or GRO deliver it.
    r.reset(true);
    r.c2s(0, &c);
    r.s2c(0, &flight);
    let whole = r.conn();
    eq!(whole.dir[1].nrec, 7);
    eq!(whole.selected_group, 0x11ec);
    check!(has(&whole, Flag::EPITAXY_F_SH_SEEN) && has(&whole, Flag::EPITAXY_F_TLS13));
    check!(whole.flags & (f(Flag::EPITAXY_F_DESYNC) | f(Flag::EPITAXY_F_MALFORMED)) == 0);
    for k in 1..flight.len() {
        r.reset(true);
        r.c2s(0, &c);
        r.s2c(0, &flight[..k]);
        r.s2c(k as u32, &flight[k..]);
        if !same(&r.conn(), &whole) {
            return Err(format!(
                "split at {k} differs:\n{:?}\nwhole:\n{:?}",
                r.conn(),
                whole
            ));
        }
    }
    // Every split of the client hello, with the server flight after it.
    for k in 1..c.len() {
        r.reset(false);
        r.c2s(0, &c[..k.max(6)]);
        r.c2s(k.max(6) as u32, &c[k.max(6)..]);
        r.s2c(0, &flight);
        eq!(r.conn().dir[0].nrec, 1);
        check!(has(&r.conn(), Flag::EPITAXY_F_SH_SEEN));
    }
    Ok(())
}

fn three_way_splits_in_server_hello(r: &mut Rig) -> T {
    let flight = server_flight13(0x001d);
    r.reset(true);
    r.hello(&flight);
    let whole = r.conn();
    let sh_end = Sh::tls13(0x001d).rec().len() + 6;
    for i in 1..sh_end {
        for j in (i + 1)..sh_end {
            r.reset(true);
            r.c2s(0, &ch(300));
            r.s2c(0, &flight[..i]);
            r.s2c(i as u32, &flight[i..j]);
            r.s2c(j as u32, &flight[j..]);
            if !same(&r.conn(), &whole) {
                return Err(format!("split at {i},{j} differs"));
            }
        }
    }
    Ok(())
}

fn retransmit_and_overlap(r: &mut Rig) -> T {
    let flight = server_flight13(0x11ec);
    r.reset(true);
    r.hello(&flight);
    let whole = r.conn();
    r.reset(true);
    r.c2s(0, &ch(300));
    r.c2s(0, &ch(300)); // duplicate client hello
    r.s2c(0, &flight[..700]);
    r.s2c(0, &flight[..700]); // full retransmission
    r.s2c(300, &flight[300..1500]); // partial overlap
    r.s2c(100, &flight[100..200]); // old bytes only
    r.s2c(1500, &flight[1500..]);
    check!(same(&r.conn(), &whole));
    Ok(())
}

fn hole_desyncs(r: &mut Rig) -> T {
    let flight = server_flight13(0x11ec);
    let before = r.counter(Counter::EPITAXY_CNT_DESYNC);
    r.reset(true);
    r.c2s(0, &ch(300));
    r.s2c(0, &flight[..100]);
    r.s2c(200, &flight[200..]);
    let c = r.conn();
    check!(c.dir[1].flags & 0x02 != 0);
    check!(has(&c, Flag::EPITAXY_F_DESYNC));
    eq!(c.outcome, out(Outcome::EPITAXY_OUT_UNKNOWN));
    eq!(r.counter(Counter::EPITAXY_CNT_DESYNC), before + 1);
    eq!(one_summary(r)?.outcome, out(Outcome::EPITAXY_OUT_UNKNOWN));
    Ok(())
}

fn step_limit(r: &mut Rig) -> T {
    let before = r.counter(Counter::EPITAXY_CNT_STEP_LIMIT);
    let sh = Sh::tls13(0x001d).rec();
    let n = sh.len() as u32;
    // An empty record costs one step: 64 of them fit in one skb, 65 do not.
    for (count, limited) in [(64usize, false), (65, true)] {
        r.reset(true);
        r.hello(&sh);
        let b: Vec<u8> = (0..count).flat_map(|_| enc(0)).collect();
        r.s2c(n, &b);
        let c = r.conn();
        eq!(has(&c, Flag::EPITAXY_F_STEP_LIMIT), limited);
        eq!(c.outcome == out(Outcome::EPITAXY_OUT_UNKNOWN), limited);
        if !limited {
            eq!(c.dir[1].nrec, 65);
        }
    }
    eq!(r.counter(Counter::EPITAXY_CNT_STEP_LIMIT), before + 1);
    Ok(())
}

fn stream_limits(r: &mut Rig) -> T {
    let before = r.counter(Counter::EPITAXY_CNT_STREAM_LIMIT);
    // 513 records in one direction.
    r.reset(false);
    let mut off = 0u32;
    let first = ch(10);
    r.c2s(0, &first);
    off += first.len() as u32;
    for _ in 0..52 {
        let b: Vec<u8> = (0..10).flat_map(|_| ccs()).collect();
        r.c2s(off, &b);
        off += b.len() as u32;
    }
    check!(has(&r.conn(), Flag::EPITAXY_F_STREAM_LIMIT));
    eq!(r.conn().dir[0].nrec, 513);
    // A record that starts at stream offset 65,536.
    r.reset(false);
    let mut off = 0u32;
    let first = ch(10);
    r.c2s(0, &first);
    off += first.len() as u32;
    // Three 16,384-byte records and one that ends at offset 65,536.
    for body in [16379usize, 16379, 16379, 65536 - 19 - 3 * 16384 - 5] {
        let b = rec(22, &vec![0; body]);
        r.c2s(off, &b);
        off += b.len() as u32;
    }
    eq!(off, 65536);
    check!(!has(&r.conn(), Flag::EPITAXY_F_STREAM_LIMIT));
    r.c2s(off, &ccs());
    check!(has(&r.conn(), Flag::EPITAXY_F_STREAM_LIMIT));
    eq!(r.counter(Counter::EPITAXY_CNT_STREAM_LIMIT), before + 2);
    Ok(())
}

fn malformed_headers(r: &mut Rig) -> T {
    let before = r.counter(Counter::EPITAXY_CNT_MALFORMED);
    let bad: [&[u8]; 4] = [
        &[19, 3, 3, 0, 1, 0],       // content type 19
        &[23, 3, 5, 0, 1, 0],       // version 0x0305
        &[23, 2, 0, 0, 1, 0],       // version 0x0200
        &[23, 3, 3, 0x48, 0x01, 0], // 18,433 bytes
    ];
    for b in bad {
        r.reset(true);
        r.hello(&Sh::tls12().rec());
        r.s2c(Sh::tls12().rec().len() as u32, b);
        check!(has(&r.conn(), Flag::EPITAXY_F_MALFORMED));
        eq!(r.conn().outcome, out(Outcome::EPITAXY_OUT_UNKNOWN));
    }
    // TLS 1.3 records stop at 16,640 bytes; 18,432 is valid for TLS 1.2.
    r.reset(true);
    r.hello(&Sh::tls13(0x001d).rec());
    r.s2c(
        Sh::tls13(0x001d).rec().len() as u32,
        &[23, 3, 3, 0x41, 0x01],
    );
    check!(has(&r.conn(), Flag::EPITAXY_F_MALFORMED));
    r.reset(true);
    r.hello(&Sh::tls12().rec());
    r.s2c(Sh::tls12().rec().len() as u32, &[23, 3, 3, 0x48, 0x00]);
    check!(!has(&r.conn(), Flag::EPITAXY_F_MALFORMED));
    eq!(r.counter(Counter::EPITAXY_CNT_MALFORMED), before + 5);
    Ok(())
}

fn server_sync(r: &mut Rig) -> T {
    // A server that does not speak TLS.
    r.reset(true);
    r.hello(b"HTTP/1.1 400 Bad Request\r\n\r\n");
    check!(has(&r.conn(), Flag::EPITAXY_F_DESYNC));
    eq!(one_summary(r)?.outcome, out(Outcome::EPITAXY_OUT_UNKNOWN));
    // A server that rejects the client hello with a plaintext alert.
    r.reset(true);
    r.hello(&alert(2, 40));
    let s = one_summary(r)?;
    eq!(s.outcome, out(Outcome::EPITAXY_OUT_ABORT_SERVER_ALERT));
    eq!((s.alert_from, s.alert_desc), (2, 40));
    check!(s.has(Flag::EPITAXY_F_ALERT_PLAINTEXT));
    // A first server segment of one byte still synchronizes.
    r.reset(true);
    let flight = server_flight13(0x11ec);
    r.c2s(0, &ch(300));
    r.s2c(0, &flight[..1]);
    r.s2c(1, &flight[1..]);
    check!(has(&r.conn(), Flag::EPITAXY_F_SH_SEEN));
    Ok(())
}

fn alert_straddle(r: &mut Rig) -> T {
    let a = alert(2, 42);
    let sh = Sh::tls12().rec();
    let n = sh.len() as u32;
    for k in 1..a.len() {
        r.reset(true);
        r.hello(&sh);
        r.s2c(n, &a[..k]);
        r.s2c(n + k as u32, &a[k..]);
        let s = one_summary(r)?;
        eq!(
            (s.outcome, s.alert_from, s.alert_desc),
            (out(Outcome::EPITAXY_OUT_ABORT_SERVER_ALERT), 2, 42)
        );
    }
    // A warning alert decides nothing.
    r.reset(true);
    r.hello(&cat(&[&sh, &alert(1, 0)]));
    eq!(r.conn().outcome, 0);
    check!(has(&r.conn(), Flag::EPITAXY_F_ALERT_PLAINTEXT));
    Ok(())
}

// ---------------------------------------------------------------- ServerHello parser

fn sh_fields(r: &mut Rig) -> T {
    let mut sh = Sh::tls13(0x11ed);
    sh.cipher = 0x1302;
    sh.random = std::array::from_fn(|i| i as u8);
    r.reset(true);
    r.hello(&sh.rec());
    let c = r.conn();
    eq!(
        (
            c.tls_version,
            c.cipher_suite,
            c.selected_group,
            c.group_class
        ),
        (0x0304, 0x1302, 0x11ed, 2)
    );
    eq!(c.sh.random, sh.random);
    eq!(c.sh.phase, 12);
    // Extensions in another order, with unknown ones between them.
    let mut exts = ext(0x1234, &[1, 2, 3]);
    exts.extend(ks(0x0201));
    exts.extend(ext(0, &[]));
    exts.extend(sv(0x0304));
    let sh = Sh {
        exts: Some(exts),
        sid: 0,
        ..Sh::tls13(0)
    };
    r.reset(true);
    r.hello(&sh.rec());
    let c = r.conn();
    eq!(
        (c.tls_version, c.selected_group, c.group_class),
        (0x0304, 0x0201, 3)
    );
    // TLS 1.2 without extensions ends after the compression method.
    let sh = Sh {
        exts: None,
        ..Sh::tls12()
    };
    r.reset(true);
    r.hello(&sh.rec());
    let c = r.conn();
    check!(has(&c, Flag::EPITAXY_F_SH_SEEN) && !has(&c, Flag::EPITAXY_F_TLS13));
    eq!(
        (c.tls_version, c.cipher_suite, c.group_class),
        (0x0303, 0xc02f, 0)
    );
    Ok(())
}

fn sh_group_classes(r: &mut Rig) -> T {
    for g in registry::groups() {
        r.reset(true);
        r.hello(&Sh::tls13(g.codepoint).rec());
        let c = r.conn();
        eq!(c.group_class, g.class as u8);
        check!(!has(&c, Flag::EPITAXY_F_GROUP_UNKNOWN));
    }
    r.reset(true);
    r.hello(&Sh::tls13(0x2a2a).rec());
    let c = r.conn();
    check!(has(&c, Flag::EPITAXY_F_GROUP_UNKNOWN));
    eq!(c.group_class, 0);
    Ok(())
}

fn sh_malformed(r: &mut Rig) -> T {
    let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();
    // Handshake type 11 in place of 2.
    let mut m = Sh::tls13(0x001d).msg();
    m[0] = 11;
    cases.push(("type", rec(22, &m)));
    // Message length above 8,192.
    let mut m = Sh::tls13(0x001d).msg();
    m[1..4].copy_from_slice(&[0, 0x20, 0x01]);
    cases.push(("length", rec(22, &m)));
    // Session id of 33 bytes.
    cases.push((
        "sid",
        Sh {
            sid: 33,
            ..Sh::tls13(0x001d)
        }
        .rec(),
    ));
    // Extension block longer than the message.
    let mut m = Sh::tls13(0x001d).msg();
    let at = 4 + 2 + 32 + 1 + 32 + 2 + 1;
    let total = u16::from_be_bytes([m[at], m[at + 1]]) + 1;
    m[at..at + 2].copy_from_slice(&total.to_be_bytes());
    cases.push(("ext total", rec(22, &m)));
    // Extension longer than the block.
    let mut m = Sh::tls13(0x001d).msg();
    m[at + 4..at + 6].copy_from_slice(&0x4000u16.to_be_bytes());
    cases.push(("ext length", rec(22, &m)));
    // supported_versions with one byte.
    let sh = Sh {
        exts: Some(ext(43, &[3])),
        ..Sh::tls13(0)
    };
    cases.push(("sv length", sh.rec()));
    for (name, b) in cases {
        r.reset(true);
        r.hello(&b);
        if !has(&r.conn(), Flag::EPITAXY_F_MALFORMED) {
            return Err(format!("{name}: not malformed: {:?}", r.conn()));
        }
    }
    Ok(())
}

fn hello_retry(r: &mut Rig) -> T {
    for with_ccs in [true, false] {
        r.reset(true);
        let c1 = ch(300);
        r.c2s(0, &c1);
        let h = hrr(0x11ec);
        let mut s2c = h.clone();
        if with_ccs {
            s2c.extend(ccs());
        }
        r.s2c(0, &s2c);
        let c = r.conn();
        eq!(c.hrr_count, 1);
        check!(!has(&c, Flag::EPITAXY_F_SH_SEEN));
        eq!(c.sh.phase, 0);
        let mut c2 = if with_ccs { ccs() } else { vec![] };
        c2.extend(ch(1400));
        r.c2s(c1.len() as u32, &c2);
        let sh = server_flight13(0x11ec);
        r.s2c(s2c.len() as u32, &sh);
        let c = r.conn();
        check!(has(&c, Flag::EPITAXY_F_SH_SEEN));
        check!(!has(&c, Flag::EPITAXY_F_FIN_C2S));
        eq!(
            (c.hrr_count, c.selected_group, c.group_class),
            (1, 0x11ec, 2)
        );
        // The capture holds both client hellos, and the CCS between them.
        let caps = r.chunks();
        let c2s: Vec<u8> = caps
            .iter()
            .filter(|k| k.dir == 0)
            .flat_map(|k| k.data().to_vec())
            .collect();
        eq!(c2s, cat(&[&c1, &c2]));
        let s2c_cap: Vec<u8> = caps
            .iter()
            .filter(|k| k.dir == 1)
            .flat_map(|k| k.data().to_vec())
            .collect();
        let sh_len = Sh::tls13(0x11ec).rec().len();
        eq!(s2c_cap, cat(&[&s2c, &sh[..sh_len]]));
    }
    Ok(())
}

fn downgrade_sentinel(r: &mut Rig) -> T {
    for last in [0u8, 1] {
        let mut random = [9u8; 32];
        random[24..].copy_from_slice(&[0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, last]);
        r.reset(true);
        r.hello(
            &Sh {
                random,
                ..Sh::tls12()
            }
            .rec(),
        );
        check!(has(&r.conn(), Flag::EPITAXY_F_DOWNGRADE_SENTINEL));
    }
    let mut random = [9u8; 32];
    random[24..].copy_from_slice(&[0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 2]);
    r.reset(true);
    r.hello(
        &Sh {
            random,
            ..Sh::tls12()
        }
        .rec(),
    );
    check!(!has(&r.conn(), Flag::EPITAXY_F_DOWNGRADE_SENTINEL));
    Ok(())
}

fn psk_modes(r: &mut Rig) -> T {
    // psk_ke: pre_shared_key without key_share.
    let mut exts = sv(0x0304);
    exts.extend(ext(41, &[0, 0]));
    r.reset(true);
    r.hello(
        &Sh {
            exts: Some(exts),
            ..Sh::tls13(0)
        }
        .rec(),
    );
    let c = r.conn();
    check!(has(&c, Flag::EPITAXY_F_PSK_SELECTED));
    eq!((c.selected_group, c.group_class), (0, 0));
    check!(!has(&c, Flag::EPITAXY_F_GROUP_UNKNOWN));
    // psk_dhe_ke: both.
    let mut exts = ext(41, &[0, 0]);
    exts.extend(sv(0x0304));
    exts.extend(ks(0x11ec));
    r.reset(true);
    r.hello(
        &Sh {
            exts: Some(exts),
            ..Sh::tls13(0)
        }
        .rec(),
    );
    let c = r.conn();
    check!(has(&c, Flag::EPITAXY_F_PSK_SELECTED));
    eq!(c.group_class, 2);
    Ok(())
}

fn sh_across_records(r: &mut Rig) -> T {
    // A ServerHello fragmented over two handshake records, the split inside the random.
    let m = Sh::tls13(0x11ec).msg();
    let b = cat(&[&rec(22, &m[..20]), &rec(22, &m[20..])]);
    r.reset(true);
    r.hello(&b);
    let c = r.conn();
    eq!((c.selected_group, c.tls_version), (0x11ec, 0x0304));
    // TLS 1.2: ServerHello, Certificate, ServerKeyExchange and ServerHelloDone in one record.
    let body = cat(&[
        &Sh::tls12().msg(),
        &hs(11, &[0; 3000]),
        &hs(12, &[0; 300]),
        &hs(14, &[]),
    ]);
    r.reset(true);
    r.hello(&rec(22, &body));
    let c = r.conn();
    check!(has(&c, Flag::EPITAXY_F_SH_SEEN));
    eq!((c.tls_version, c.dir[1].nrec, c.sh.phase), (0x0303, 1, 12));
    Ok(())
}

fn kernel_guard(r: &mut Rig) -> T {
    let before = r.counter(Counter::EPITAXY_CNT_GUARD_BLOCKED);
    // Server role, strict class 2, classical group.
    r.set_strict(0x0304, 2);
    r.reset(false);
    r.hello(&server_flight13(0x001d));
    let c = r.conn();
    eq!((c.state, c.outcome), (3, out(Outcome::EPITAXY_OUT_BLOCKED)));
    check!(has(&c, Flag::EPITAXY_F_STRICT));
    let s = one_summary(r)?;
    eq!(
        (s.outcome, s.selected_group, s.tls_version),
        (out(Outcome::EPITAXY_OUT_BLOCKED), 0x001d, 0x0304)
    );
    let oc = ch(300).len() as u32;
    eq!(r.c2s(oc, &enc(53)), 0); // ingress drops
    eq!(r.s2c(3000, &enc(53)), 1); // egress passes
    eq!(r.counter(Counter::EPITAXY_CNT_GUARD_BLOCKED), before + 1);
    // TLS version below the floor.
    r.reset(false);
    r.hello(&Sh::tls12().rec());
    eq!(r.conn().outcome, out(Outcome::EPITAXY_OUT_BLOCKED));
    // psk_ke has no key exchange group.
    let mut exts = sv(0x0304);
    exts.extend(ext(41, &[0, 0]));
    r.reset(false);
    r.hello(
        &Sh {
            exts: Some(exts),
            ..Sh::tls13(0)
        }
        .rec(),
    );
    eq!(r.conn().outcome, out(Outcome::EPITAXY_OUT_BLOCKED));
    // Hybrid passes. A client socket is never blocked.
    r.reset(false);
    r.hello(&server_flight13(0x11ec));
    eq!(r.conn().state, 1);
    eq!(r.c2s(oc, &ccs()), 1);
    r.reset(true);
    r.hello(&server_flight13(0x001d));
    eq!(r.conn().state, 1);
    r.clear_strict();
    r.reset(false);
    r.hello(&server_flight13(0x001d));
    eq!(r.conn().state, 1);
    eq!(r.counter(Counter::EPITAXY_CNT_GUARD_BLOCKED), before + 3);
    Ok(())
}

/// Client segments as stream offset and bytes.
type Segments = Vec<(u32, Vec<u8>)>;

/// What arrives from the client must not decide the guard: TCP can split it, reorder it, or
/// drop a segment that the program already saw.
fn guard_client_segments(r: &mut Rig) -> T {
    let hello = ch(300);
    let end = hello.len() as u32;
    let mut cases: Vec<(String, Segments)> = (1..=5)
        .map(|n| {
            let parts = vec![(0, hello[..n].to_vec()), (n as u32, hello[n..].to_vec())];
            (format!("split after {n}"), parts)
        })
        .collect();
    let mut add = |name: &str, parts: Segments| cases.push((name.to_owned(), parts));
    add("nothing", vec![]);
    add(
        "one byte per segment",
        hello
            .iter()
            .enumerate()
            .map(|(i, b)| (i as u32, vec![*b]))
            .collect(),
    );
    add(
        "out of order",
        vec![(100, hello[100..].to_vec()), (0, hello[..100].to_vec())],
    );
    add(
        "hole",
        vec![(0, hello[..100].to_vec()), (200, hello[200..].to_vec())],
    );
    add("step limit", vec![(0, cat(&[&hello, &ccs().repeat(100)]))]);
    add(
        "stream limit",
        vec![
            (0, cat(&[&hello, &rec(22, &[]).repeat(400)])),
            (end + 2000, rec(22, &[]).repeat(400)),
        ],
    );
    add(
        "malformed record",
        vec![(0, hello.clone()), (end, b"GET / HTTP/1.1".to_vec())],
    );
    add("alert", vec![(0, hello.clone()), (end, alert(2, 40))]);
    add(
        "alert of a wrong length",
        vec![(0, hello.clone()), (end, rec(21, &[2, 40, 0]))],
    );
    add("alert only", vec![(0, alert(2, 40)), (0, hello.clone())]);
    add(
        "segment that TCP drops",
        vec![(1 << 20, ch(40)), (0, hello.clone())],
    );
    add(
        "SSH banner that TCP drops",
        vec![(0, b"SSH-2.0-x\r\n".to_vec()), (0, hello.clone())],
    );
    r.set_strict(0x0304, 2);
    for (name, parts) in &cases {
        for (group, state) in [(0x001d, 3), (0x11ec, 1)] {
            for existing in [false, true] {
                // The guard of an existing socket starts at its ClientHello.
                let starts = parts
                    .iter()
                    .any(|(_, b)| b.len() > 5 && b.starts_with(&[22, 3]))
                    && !name.contains("SSH");
                if existing && !starts {
                    continue;
                }
                let before = r.counter(Counter::EPITAXY_CNT_GUARD_BLOCKED);
                r.existing = existing;
                r.reset(false);
                for (off, b) in parts {
                    r.c2s(*off, b);
                }
                r.s2c(0, &server_flight13(group));
                r.existing = false;
                let verdict = r.c2s(1 << 21, &enc(53));
                let s = r.summaries();
                let blocked = r.counter(Counter::EPITAXY_CNT_GUARD_BLOCKED) - before;
                let got = (verdict, blocked, r.conn().state == 3);
                let want = if state == 3 {
                    (0, 1, true)
                } else {
                    (1, 0, false)
                };
                if got != want {
                    return Err(format!(
                        "{name}, group {group:#x}, existing {existing}: {got:?}, want {want:?}"
                    ));
                }
                if state == 3 {
                    eq!(s.len(), 1);
                    eq!(
                        (s[0].outcome, s[0].selected_group, s[0].cgroup_id),
                        (out(Outcome::EPITAXY_OUT_BLOCKED), group, 1)
                    );
                }
            }
        }
    }
    Ok(())
}

/// The client controls the size of the segments that the server sends.
fn guard_server_segments(r: &mut Rig) -> T {
    let blocked = out(Outcome::EPITAXY_OUT_BLOCKED);
    let bytes = |r: &Rig, from: usize, b: &[u8]| {
        for (i, x) in b.iter().enumerate() {
            r.s2c((from + i) as u32, &[*x]);
        }
    };
    r.set_strict(0x0304, 2);
    for (group, state) in [(0x001d, 3), (0x11ec, 1)] {
        let sh = Sh::tls13(group).rec();
        for hello in [ch(300), Vec::new()] {
            r.reset(false);
            r.c2s(0, &hello);
            bytes(r, 0, &sh);
            eq!(
                r.conn().state,
                if hello.is_empty() && state == 1 {
                    2
                } else {
                    state
                }
            );
            // After a retry request, and with a warning alert first.
            for first in [cat(&[&hrr(group), &ccs()]), alert(1, 112)] {
                r.reset(false);
                r.c2s(0, &hello);
                bytes(r, 0, &cat(&[&first, &sh]));
                eq!(
                    r.conn().state,
                    if hello.is_empty() && state == 1 {
                        2
                    } else {
                        state
                    }
                );
            }
        }
        // Text before STARTTLS, also when the retransmission joins it with the ServerHello.
        for text in [
            &[&b"S"[..]][..],
            &[b"220 ready\r\n"],
            &[b"* OK\r\n", b"SSH-2.0-x OK\r\n"],
        ] {
            for joined in [false, true] {
                r.reset(false);
                let mut at = 0;
                for part in text {
                    r.s2c(at, part);
                    at += part.len() as u32;
                }
                r.c2s(0, &ch(300)[..3]);
                r.c2s(3, &ch(300)[3..]);
                if joined {
                    r.s2c(0, &cat(&[&text.concat(), &sh]));
                } else {
                    r.s2c(at, &sh);
                }
                let c = r.conn();
                if (c.state == 3) != (state == 3) || !has(&c, Flag::EPITAXY_F_SH_SEEN) {
                    return Err(format!("{text:?}, joined {joined}: {c:?}"));
                }
            }
        }
    }
    // A ServerHello that the parser cannot follow to its end does not pass.
    let sh = Sh::tls13(0x11ec).rec();
    let mut bad = sh.clone();
    bad[5 + 4 + 34] = 33; // the length of the session id
    let mut long = sv(0x0304);
    long.extend(ext(0xff01, &[]).repeat(80));
    let long = Sh {
        exts: Some(long),
        ..Sh::tls13(0)
    }
    .rec();
    for flight in [
        vec![(0, bad)],
        vec![(0, long)],
        vec![(0, sh[..60].to_vec()), (80, sh[80..].to_vec())],
    ] {
        r.reset(false);
        for (off, b) in &flight {
            r.s2c(*off, b);
        }
        eq!(one_summary(r)?.outcome, blocked);
        eq!(r.c2s(0, &enc(53)), 0);
    }
    Ok(())
}

/// A strict server that does not speak TLS works and causes no event.
fn guard_plaintext(r: &mut Rig) -> T {
    r.set_strict(0x0304, 2);
    let http = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok".to_vec();
    let not_hello = rec(22, &[9; 60]);
    let not_version = rec(22, &hs(2, &[9; 60]));
    let binary = cat(&[
        &rec(21, &[7; 40]),
        &rec(23, &[2; 40]),
        &[22, 3, 9, 0, 40, 2, 0, 0, 36],
    ]);
    for reply in [&http, &not_hello, &not_version, &binary, &b"22".to_vec()] {
        for step in [1, 7, reply.len()] {
            r.reset(false);
            eq!(r.c2s(0, b"GET / HTTP/1.1\r\n\r\n"), 1);
            for (i, b) in reply.chunks(step).enumerate() {
                eq!(r.s2c((i * step) as u32, b), 1);
            }
            eq!(r.c2s(18, b"GET / HTTP/1.1\r\n\r\n"), 1);
            r.close();
            eq!(r.summaries().len(), 0);
        }
    }
    // A TLS client of a plaintext server, and a client that rejects the handshake.
    for (server, client, want) in [
        (&http[..], &[][..], Outcome::EPITAXY_OUT_UNKNOWN),
        (&[], &[], Outcome::EPITAXY_OUT_ABORT_CLOSE),
        (&[], &alert(2, 40), Outcome::EPITAXY_OUT_ABORT_CLIENT_ALERT),
        (
            &hrr(0x11ec),
            &alert(2, 40),
            Outcome::EPITAXY_OUT_ABORT_CLIENT_ALERT,
        ),
        (&alert(2, 40), &[], Outcome::EPITAXY_OUT_ABORT_SERVER_ALERT),
    ] {
        r.reset(false);
        r.c2s(0, &ch(300));
        r.s2c(0, server);
        r.c2s(ch(300).len() as u32, client);
        r.close();
        eq!(one_summary(r)?.outcome, out(want));
    }
    // SSH keeps its directions: 0 is what the local socket sends.
    let (mut a, mut b) = (
        b"SSH-2.0-server\r\n".to_vec(),
        b"SSH-2.0-client\r\n".to_vec(),
    );
    a.extend([0x11; 9000]);
    b.extend([0x22; 9000]);
    for client_first in [false, true] {
        r.reset(false);
        for server in [client_first, !client_first] {
            if server {
                r.s2c(0, &a);
            } else {
                r.c2s(0, &b);
            }
        }
        let ev = r.drain();
        let chunks: Vec<_> = ev
            .iter()
            .filter_map(|e| {
                if let Event::Chunk(c) = e {
                    Some(**c)
                } else {
                    None
                }
            })
            .collect();
        eq!(collect(&chunks, 0), a[..8192].to_vec());
        eq!(collect(&chunks, 1), b[..8192].to_vec());
        check!(
            ev.iter()
                .any(|e| matches!(e, Event::Summary(s) if s.transport == 3 && s.role == 0))
        );
    }
    Ok(())
}

// ---------------------------------------------------------------- outcome rules

/// Client hello, server flight, then the given (client, server) record sequences, then close.
fn tls13_case(
    r: &mut Rig,
    client: bool,
    steps: &[(bool, Vec<u8>)],
    close: bool,
) -> Result<ConnSummary, String> {
    r.reset(client);
    let c = ch(300);
    let flight = server_flight13(0x11ec);
    r.c2s(0, &c);
    r.s2c(0, &flight);
    let (mut oc, mut os) = (c.len() as u32, flight.len() as u32);
    for (c2s, b) in steps {
        if *c2s {
            r.c2s(oc, b);
            oc += b.len() as u32;
        } else {
            r.s2c(os, b);
            os += b.len() as u32;
        }
    }
    if close {
        r.close();
    }
    one_summary(r)
}

fn c(b: Vec<u8>) -> (bool, Vec<u8>) {
    (true, b)
}

fn s(b: Vec<u8>) -> (bool, Vec<u8>) {
    (false, b)
}

fn outcomes13(r: &mut Rig) -> T {
    use Outcome as O;
    let fin = || cat(&[&ccs(), &enc(53)]);
    for client in [true, false] {
        // A ticket after the client flight decides OK at once.
        let x = tls13_case(r, client, &[c(fin()), s(enc(250))], false)?;
        eq!((x.outcome, x.alert_from), (out(O::EPITAXY_OUT_OK), 0));
        check!(x.has(Flag::EPITAXY_F_DECIDED) && x.has(Flag::EPITAXY_F_C_FLIGHT));
        // A graceful close_notify from both sides after the ticket stays OK.
        let x = tls13_case(
            r,
            client,
            &[c(fin()), s(enc(250)), c(enc(19)), s(enc(19))],
            true,
        )?;
        eq!(x.outcome, out(O::EPITAXY_OUT_OK));
        // The client rejects the server flight with an encrypted alert.
        let x = tls13_case(r, client, &[c(cat(&[&ccs(), &enc(19)]))], true)?;
        eq!(
            (x.outcome, x.alert_from, x.alert_desc),
            (out(O::EPITAXY_OUT_ABORT_CLIENT_ALERT), 1, 255)
        );
        check!(!x.has(Flag::EPITAXY_F_C_FLIGHT));
        // The client cannot parse the ServerHello: plaintext fatal alert, decided at once.
        let x = tls13_case(r, client, &[c(alert(2, 47))], false)?;
        eq!(
            (x.outcome, x.alert_from, x.alert_desc),
            (out(O::EPITAXY_OUT_ABORT_CLIENT_ALERT), 1, 47)
        );
        // The server rejects the client certificate after the client Finished.
        let mtls = cat(&[&ccs(), &enc(1500), &enc(300), &enc(53)]);
        let x = tls13_case(r, client, &[c(mtls.clone()), c(enc(100)), s(enc(19))], true)?;
        eq!(
            (x.outcome, x.alert_from, x.alert_desc),
            (out(O::EPITAXY_OUT_ABORT_SERVER_ALERT), 2, 255)
        );
        // A short request is alert-sized: 18 bytes of HTTP make a 35-byte record.
        let x = tls13_case(r, client, &[c(mtls.clone()), c(enc(35)), s(enc(19))], true)?;
        eq!(x.outcome, out(O::EPITAXY_OUT_ABORT_SERVER_ALERT));
        // No client certificate: an empty Certificate (25 bytes) and Finished, then certificate_required.
        let empty = cat(&[&ccs(), &enc(25), &enc(53)]);
        let x = tls13_case(r, client, &[c(empty), s(enc(19))], true)?;
        eq!(x.outcome, out(O::EPITAXY_OUT_ABORT_SERVER_ALERT));
        // Client Finished, then close_notify from both sides with no server record between.
        let x = tls13_case(r, client, &[c(fin()), c(enc(19)), s(enc(19))], true)?;
        eq!((x.outcome, x.alert_from), (out(O::EPITAXY_OUT_UNKNOWN), 0));
        // Stated limit: 0.5-RTT data that the server starts after the client
        // flight, followed by a rejection of the client certificate, reads as OK.
        // rustls sends no 0.5-RTT data when it requests a client certificate
        // (bpf-net test tls13/half_rtt).
        let x = tls13_case(
            r,
            client,
            &[c(mtls.clone()), s(enc(3000)), s(enc(19))],
            true,
        )?;
        eq!(x.outcome, out(O::EPITAXY_OUT_OK));
        // A ticket in the first server flight is not an OK candidate.
        let x = tls13_case(r, client, &[s(enc(250)), c(fin())], true)?;
        eq!(x.outcome, out(O::EPITAXY_OUT_UNKNOWN));
        check!(x.outcome != out(O::EPITAXY_OUT_OK));
        // Server-first protocol: the first server record after the client flight.
        let x = tls13_case(r, client, &[c(fin()), s(enc(60))], false)?;
        eq!(x.outcome, out(O::EPITAXY_OUT_OK));
        // The server gives up after its ServerHello, for example without a usable certificate.
        let x = tls13_case(r, client, &[s(enc(19))], true)?;
        eq!(
            (x.outcome, x.alert_from, x.alert_desc),
            (out(O::EPITAXY_OUT_ABORT_SERVER_ALERT), 2, 255)
        );
        // The client sends nothing after the ServerHello.
        let x = tls13_case(r, client, &[], true)?;
        eq!(x.outcome, out(O::EPITAXY_OUT_ABORT_CLOSE));
        let x = tls13_case(r, client, &[c(ccs())], true)?;
        eq!(x.outcome, out(O::EPITAXY_OUT_ABORT_CLOSE));
    }
    // No ServerHello at all.
    r.reset(true);
    r.c2s(0, &ch(300));
    r.close();
    eq!(one_summary(r)?.outcome, out(O::EPITAXY_OUT_ABORT_CLOSE));
    // One summary for a plaintext alert followed by a close.
    r.reset(true);
    r.hello(&alert(2, 40));
    r.close();
    eq!(r.summaries().len(), 1);
    Ok(())
}

fn alert_and_finished_sizes(r: &mut Rig) -> T {
    use Outcome as O;
    for (cipher, alert_len, fin_len) in [
        (0x1301u16, 19, 53),
        (0x1302, 19, 69),
        (0x1303, 19, 53),
        (0x1304, 19, 53),
        (0x1305, 11, 45),
    ] {
        let flight = |r: &mut Rig| {
            let mut sh = Sh::tls13(0x11ec);
            sh.cipher = cipher;
            let fl = cat(&[&sh.rec(), &ccs(), &enc(1300)]);
            r.c2s(0, &ch(300));
            r.s2c(0, &fl);
            (ch(300).len() as u32, fl.len() as u32)
        };
        // An alert-sized client record is an alert, not a client flight.
        r.reset(true);
        let (oc, _) = flight(r);
        r.c2s(oc, &enc(alert_len));
        r.close();
        eq!(
            one_summary(r)?.outcome,
            out(O::EPITAXY_OUT_ABORT_CLIENT_ALERT)
        );
        // A Finished is never alert-sized.
        r.reset(true);
        let (oc, os) = flight(r);
        r.c2s(oc, &enc(fin_len));
        check!(has(&r.conn(), Flag::EPITAXY_F_C_FLIGHT));
        r.s2c(os, &enc(alert_len));
        r.close();
        eq!(
            one_summary(r)?.outcome,
            out(O::EPITAXY_OUT_ABORT_SERVER_ALERT)
        );
    }
    // A short server response after the client flight, then close_notify, is no server alert.
    for (len, outcome) in [
        (19usize, O::EPITAXY_OUT_ABORT_SERVER_ALERT),
        (20, O::EPITAXY_OUT_OK),
        (24, O::EPITAXY_OUT_OK),
        (35, O::EPITAXY_OUT_OK),
    ] {
        let fl = cat(&[&Sh::tls13(0x11ec).rec(), &ccs(), &enc(1300)]);
        r.reset(true);
        r.c2s(0, &ch(300));
        r.s2c(0, &fl);
        r.c2s(ch(300).len() as u32, &enc(53));
        r.s2c(fl.len() as u32, &enc(len));
        r.s2c((fl.len() + 5 + len) as u32, &enc(19));
        r.close();
        eq!(one_summary(r)?.outcome, out(outcome));
    }
    // Size class bounds.
    for (len, cipher, sized) in [
        (18usize, 0x1301u16, false),
        (19, 0x1301, true),
        (35, 0x1301, true),
        (36, 0x1301, false),
        (11, 0x1301, false),
        (11, 0x1305, true),
    ] {
        let mut sh = Sh::tls13(0x11ec);
        sh.cipher = cipher;
        let fl = cat(&[&sh.rec(), &ccs()]);
        r.reset(true);
        r.c2s(0, &ch(300));
        r.s2c(0, &fl);
        r.c2s(ch(300).len() as u32, &enc(len));
        if has(&r.conn(), Flag::EPITAXY_F_C_FLIGHT) == sized {
            return Err(format!(
                "record of {len} bytes with suite {cipher:#06x}: alert-sized must be {sized}"
            ));
        }
    }
    Ok(())
}

fn outcomes12(r: &mut Rig) -> T {
    use Outcome as O;
    let s_full = rec(
        22,
        &cat(&[
            &Sh::tls12().msg(),
            &hs(11, &[0; 2000]),
            &hs(12, &[0; 300]),
            &hs(14, &[]),
        ]),
    );
    let c_full = cat(&[&rec(22, &hs(16, &[0; 66])), &ccs(), &rec(22, &[0; 40])]);
    let s_fin = cat(&[&ccs(), &rec(22, &[0; 40])]);
    for client in [true, false] {
        // Full handshake: client CCS and Finished first.
        r.reset(client);
        let c1 = ch(300);
        r.c2s(0, &c1);
        r.s2c(0, &s_full);
        r.c2s(c1.len() as u32, &c_full);
        eq!(r.conn().outcome, 0);
        r.s2c(s_full.len() as u32, &s_fin);
        let x = one_summary(r)?;
        eq!(x.outcome, out(O::EPITAXY_OUT_OK));
        check!(
            x.has(Flag::EPITAXY_F_FIN_C2S)
                && x.has(Flag::EPITAXY_F_FIN_S2C)
                && !x.has(Flag::EPITAXY_F_TLS13)
        );
        // Abbreviated handshake: server CCS and Finished first, with a ticket.
        r.reset(client);
        let sh = cat(&[&Sh::tls12().rec(), &rec(22, &hs(4, &[0; 200])), &s_fin]);
        r.c2s(0, &c1);
        r.s2c(0, &sh);
        eq!(r.conn().outcome, 0);
        r.c2s(c1.len() as u32, &s_fin);
        eq!(one_summary(r)?.outcome, out(O::EPITAXY_OUT_OK));
        // Encrypted alerts: 26 bytes with AES-GCM, 18 with ChaCha20-Poly1305.
        for len in [26usize, 18] {
            r.reset(client);
            r.c2s(0, &c1);
            r.s2c(0, &s_full);
            r.c2s(c1.len() as u32, &c_full);
            r.s2c(
                s_full.len() as u32,
                &cat(&[&ccs(), &rec(21, &vec![0; len])]),
            );
            let x = one_summary(r)?;
            eq!(
                (x.outcome, x.alert_from, x.alert_desc),
                (out(O::EPITAXY_OUT_ABORT_SERVER_ALERT), 2, 255)
            );
        }
        // The client rejects the certificate with a plaintext alert.
        r.reset(client);
        r.c2s(0, &c1);
        r.s2c(0, &s_full);
        r.c2s(c1.len() as u32, &alert(2, 48));
        let x = one_summary(r)?;
        eq!(
            (x.outcome, x.alert_from, x.alert_desc),
            (out(O::EPITAXY_OUT_ABORT_CLIENT_ALERT), 1, 48)
        );
        // Close before both Finished messages.
        r.reset(client);
        r.c2s(0, &c1);
        r.s2c(0, &s_full);
        r.c2s(c1.len() as u32, &c_full);
        r.close();
        eq!(one_summary(r)?.outcome, out(O::EPITAXY_OUT_ABORT_CLOSE));
    }
    Ok(())
}

fn summary_retry(r: &mut Rig) -> T {
    let before = r.counter(Counter::EPITAXY_CNT_RB_DROP_EVENTS);
    let mut pending = None;
    for i in 0..100 {
        r.reset_keep_events(true);
        r.hello(&alert(2, 40));
        if r.conn().event_pending == 1 {
            pending = Some(i);
            break;
        }
    }
    check!(pending.is_some());
    eq!(r.counter(Counter::EPITAXY_CNT_RB_DROP_EVENTS), before + 1);
    let n = r.summaries().len();
    check!(n > 10);
    // The next hook call for the socket, here a pure ACK, emits the summary.
    r.s2c(100, &[]);
    eq!(r.conn().event_pending, 0);
    eq!(one_summary(r)?.alert_desc, 40);
    Ok(())
}

/// The hook of the other direction, on another CPU, read the pending event before the first hook
/// cleared it.
fn summary_once(r: &mut Rig) -> T {
    r.reset(true);
    r.hello(&alert(2, 40));
    let s = one_summary(r)?;
    eq!(s.flags & f(Flag::EPITAXY_F_EMITTED), 0);
    let mut c = r.conn();
    eq!(c.event_pending, 0);
    c.event_pending = 1;
    r.set_conn(&c);
    r.s2c(100, &[]);
    eq!(r.summaries().len(), 0);
    Ok(())
}

/// The report of a lost first segment does not change the state, which the hook of the other
/// direction can use at the same time.
fn head_lost_keeps_the_state(r: &mut Rig) -> T {
    r.reset(true);
    r.hello(&alert(2, 40));
    eq!(one_summary(r)?.alert_desc, 40);
    for pending in [0, 1] {
        let mut c = r.conn();
        c.event_pending = pending;
        c.flags &= !f(Flag::EPITAXY_F_EMITTED);
        r.set_conn(&c);
        r.head_lost = true;
        r.s2c(100, &[1]);
        r.head_lost = false;
        eq!(one_summary(r)?.flags, f(Flag::EPITAXY_F_HEAD_LOST));
        check!(abi::bytes(&r.conn()) == abi::bytes(&c));
    }
    r.s2c(100, &[]);
    eq!(one_summary(r)?.alert_desc, 40);
    Ok(())
}

impl Rig {
    fn reset_keep_events(&mut self, client: bool) {
        self.client = client;
        self.cookie += 1;
        self.set_conn(&Conn::default());
    }
}

// ---------------------------------------------------------------- capture

fn collect(chunks: &[abi::CaptureChunk], dir: u8) -> Vec<u8> {
    let mut v = Vec::new();
    for k in chunks.iter().filter(|k| k.dir == dir) {
        assert_eq!(k.stream_off as usize, v.len());
        v.extend_from_slice(k.data());
    }
    v
}

fn capture_ranges(r: &mut Rig) -> T {
    // TLS 1.3: the client hello, and the ServerHello up to the CCS.
    r.reset(true);
    let c1 = ch(1000);
    let fl = server_flight13(0x11ec);
    r.c2s(0, &c1);
    r.s2c(0, &fl[..900]);
    r.s2c(900, &fl[900..]);
    r.c2s(c1.len() as u32, &cat(&[&ccs(), &enc(53)]));
    let k = r.chunks();
    eq!(collect(&k, 0), c1);
    eq!(collect(&k, 1), Sh::tls13(0x11ec).rec());
    check!(
        k.iter()
            .all(|c| c.sock_cookie == r.cookie && c.cgroup_id == 1)
    );
    // The stop record in the same skb sets the last flag.
    check!(k.iter().any(|c| c.dir == 1 && c.flags == 1));
    // TLS 1.2: ServerHello, Certificate, ServerKeyExchange, ServerHelloDone; stop at CCS.
    r.reset(false);
    let s_full = rec(
        22,
        &cat(&[
            &Sh::tls12().msg(),
            &hs(11, &[3; 5000]),
            &hs(12, &[4; 300]),
            &hs(14, &[]),
        ]),
    );
    r.c2s(0, &c1);
    r.s2c(0, &cat(&[&s_full, &ccs(), &rec(22, &[0; 40])]));
    let k = r.chunks();
    eq!(collect(&k, 1), s_full);
    // Chunks of at most 2,048 bytes, per skb.
    let sizes: Vec<u16> = k
        .iter()
        .filter(|c| c.dir == 1)
        .map(|c| c.data_len)
        .collect();
    eq!(sizes, vec![2048, 952, 2048, (s_full.len() - 5048) as u16]);
    Ok(())
}

fn capture_caps(r: &mut Rig) -> T {
    let before = r.counter(Counter::EPITAXY_CNT_CAPTURE_TRUNCATED);
    // C2S cap 8,192: a client hello of two records over three skbs.
    r.reset(true);
    let big = cat(&[&ch(6000), &rec(22, &[1; 4000])]);
    r.c2s(0, &big[..3000]);
    r.c2s(3000, &big[3000..7000]);
    r.c2s(7000, &big[7000..]);
    let k = r.chunks();
    eq!(collect(&k, 0), big[..8192].to_vec());
    check!(k.last().map(|c| c.flags) == Some(3));
    check!(has(&r.conn(), Flag::EPITAXY_F_CAPTURE_TRUNC));
    // S2C cap 16,384. The 8-chunk limit of one TSO skb needs real sockets (net tests).
    r.reset(true);
    r.c2s(0, &ch(300));
    let s = rec(
        22,
        &cat(&[
            &Sh::tls12().msg(),
            &hs(11, &[3; 16000]),
            &hs(11, &[3; 2000]),
        ]),
    );
    r.s2c(0, &s);
    let k = r.chunks();
    eq!(collect(&k, 1), s[..16384].to_vec());
    check!(k.iter().filter(|c| c.dir == 1).all(|c| c.data_len <= 2048));
    check!(k.last().map(|c| c.flags) == Some(3));
    eq!(
        r.counter(Counter::EPITAXY_CNT_CAPTURE_TRUNCATED),
        before + 2
    );
    Ok(())
}

fn ssh_capture(r: &mut Rig) -> T {
    r.reset(true);
    let mut a = b"SSH-2.0-OpenSSH_9.9\r\n".to_vec();
    a.extend(vec![0x11; 9000]);
    let mut b = b"SSH-2.0-dropbear\r\n".to_vec();
    b.extend(vec![0x22; 9000]);
    r.c2s(0, &a[..5000]);
    r.s2c(0, &b);
    eq!(r.conn().transport, 3);
    r.c2s(5000, &a[5000..]);
    let ev = r.drain();
    let k: Vec<_> = ev
        .iter()
        .filter_map(|e| {
            if let Event::Chunk(c) = e {
                Some(**c)
            } else {
                None
            }
        })
        .collect();
    eq!(collect(&k, 0), a[..8192].to_vec());
    eq!(collect(&k, 1), b[..8192].to_vec());
    let s: Vec<_> = ev
        .iter()
        .filter_map(|e| {
            if let Event::Summary(s) = e {
                Some(*s)
            } else {
                None
            }
        })
        .collect();
    eq!(s.len(), 1);
    eq!(
        (s[0].transport, s[0].role, s[0].outcome),
        (3, 0, out(Outcome::EPITAXY_OUT_UNKNOWN))
    );
    // Without the caps the summary comes at close.
    r.reset(false);
    r.c2s(0, b"SSH-2.0-x\r\n");
    r.close();
    eq!(one_summary(r)?.transport, 3);
    Ok(())
}

// ---------------------------------------------------------------- QUIC

fn udp(r: &Rig, egress: bool, payload: &[u8], gso: Option<(u32, u32)>) {
    // The key of a flow has the port, so each reset gives a new flow.
    let port = 50000 + r.cookie as u16;
    let (src, dst, sport, dport) = if egress {
        ([10, 0, 0, 1], [10, 0, 0, 2], port, 443u16)
    } else {
        ([10, 0, 0, 2], [10, 0, 0, 1], 443, port)
    };
    let mut p = eth_ip(src, dst, 17, 8 + payload.len());
    p.extend_from_slice(&sport.to_be_bytes());
    p.extend_from_slice(&dport.to_be_bytes());
    p.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    p.extend_from_slice(&[0, 0]);
    p.extend_from_slice(payload);
    r.run(&p, egress, gso);
}

fn long(version: u32, ty: u8, len: usize) -> Vec<u8> {
    let mut v = vec![0xc0 | (ty << 4)];
    v.extend_from_slice(&version.to_be_bytes());
    v.resize(len, 0x33);
    v
}

fn dgrams(r: &Rig) -> Vec<abi::QuicDatagram> {
    r.drain()
        .into_iter()
        .filter_map(|e| {
            if let Event::Quic(q) = e {
                Some(*q)
            } else {
                None
            }
        })
        .collect()
}

fn quic_sampling(r: &mut Rig) -> T {
    use abi::QuicPkt as Q;
    let v2 = 0x6b3343cf;
    r.reset(true);
    // Version 1: Retry, 0-RTT and Handshake of an unknown flow create nothing.
    udp(r, true, &long(1, 3, 100), None);
    udp(r, true, &long(1, 1, 100), None);
    eq!(dgrams(r).len(), 0);
    // Initial creates the flow; 1,600 bytes copy 1,500.
    udp(r, true, &long(1, 0, 1600), None);
    let q = dgrams(r);
    eq!(q.len(), 1);
    eq!(
        (
            q[0].pkt_type,
            q[0].version,
            q[0].dgram_len,
            q[0].copied_len,
            q[0].dir
        ),
        (Q::EPITAXY_QUIC_INITIAL.0 as u8, 1, 1600, 1500, 1)
    );
    eq!(q[0].data(), &long(1, 0, 1600)[..1500]);
    // Handshake and 0-RTT are skipped; Retry and version negotiation are kept.
    udp(r, false, &long(1, 2, 300), None);
    udp(r, false, &long(1, 1, 300), None);
    udp(r, false, &long(1, 3, 300), None);
    udp(r, false, &long(0, 0, 300), None);
    let t: Vec<u8> = dgrams(r).iter().map(|q| q.pkt_type).collect();
    eq!(
        t,
        vec![Q::EPITAXY_QUIC_RETRY.0 as u8, Q::EPITAXY_QUIC_VN.0 as u8]
    );
    // Eight datagrams per direction.
    for _ in 0..9 {
        udp(r, true, &long(1, 0, 1200), None);
    }
    eq!(dgrams(r).len(), 7);
    // A short header ends the direction once.
    udp(r, false, &[0x40, 1, 2, 3, 4, 5], None);
    udp(r, false, &[0x40, 1, 2, 3, 4, 5], None);
    udp(r, false, &long(1, 0, 1200), None);
    let q = dgrams(r);
    eq!(q.len(), 1);
    eq!(
        (q[0].pkt_type, q[0].copied_len),
        (Q::EPITAXY_QUIC_SHORT.0 as u8, 0)
    );
    // Version 2 type bits, with the fixed bit clear (RFC 9287).
    r.reset(true);
    let mut i2 = long(v2, 1, 1250);
    i2[0] &= !0x40;
    udp(r, true, &i2, None);
    udp(r, false, &long(v2, 0, 200), None);
    udp(r, false, &long(v2, 3, 200), None);
    let t: Vec<(u8, u32)> = dgrams(r).iter().map(|q| (q.pkt_type, q.version)).collect();
    eq!(
        t,
        vec![
            (Q::EPITAXY_QUIC_INITIAL.0 as u8, v2),
            (Q::EPITAXY_QUIC_RETRY.0 as u8, v2)
        ]
    );
    // A GSO skb of six 500-byte datagrams: at most four are examined. One
    // test-run skb holds one page, so the net tests cover 1,200-byte segments.
    r.reset(true);
    let batch: Vec<u8> = (0..6).flat_map(|_| long(1, 0, 500)).collect();
    udp(r, true, &batch, Some((6, 500)));
    let q = dgrams(r);
    eq!(q.len(), 4);
    check!(q.iter().all(|q| q.dgram_len == 500 && q.gso_size == 500));
    eq!(q[3].data(), &long(1, 0, 500)[..]);
    // A GRO skb whose last datagram is shorter.
    r.reset(true);
    let mut batch: Vec<u8> = (0..2).flat_map(|_| long(1, 0, 1300)).collect();
    batch.extend(long(1, 0, 700));
    udp(r, false, &batch, Some((3, 1300)));
    let l: Vec<u16> = dgrams(r).iter().map(|q| q.dgram_len).collect();
    eq!(l, vec![1300, 1300, 700]);
    Ok(())
}

/// A client port that a new connection uses again starts a new flow. A late packet of the earlier
/// connection does not.
fn quic_port_reuse(r: &mut Rig) -> T {
    use abi::QuicStart as S;
    const NONE: u8 = S::EPITAXY_QUIC_START_NONE.0 as u8;
    const NEW: u8 = S::EPITAXY_QUIC_START_NEW.0 as u8;
    const REUSE: u8 = S::EPITAXY_QUIC_START_REUSE.0 as u8;
    const SHORT: [u8; 6] = [0x40, 1, 2, 3, 4, 5];
    let pkt = |ty: u8, dcid: &[u8], scid: &[u8]| {
        let mut v = vec![0xc0 | (ty << 4), 0, 0, 0, 1, dcid.len() as u8];
        v.extend_from_slice(dcid);
        v.push(scid.len() as u8);
        v.extend_from_slice(scid);
        v.resize(100, 0);
        v
    };
    let send = |r: &mut Rig, egress: bool, p: &[u8]| -> Vec<u8> {
        udp(r, egress, p, None);
        dgrams(r).iter().map(|q| q.start).collect()
    };
    let (a, b, c, s) = ([0xa; 8], [0xb; 18], [0xc; 8], [0x5; 20]);
    for client in [&c[..], &[]] {
        r.reset(true);
        eq!(send(r, false, &pkt(0, &a, client)), vec![NEW]);
        eq!(send(r, true, &pkt(0, client, &s)), vec![NONE]);
        eq!(send(r, false, &pkt(0, &s, client)), vec![NONE]);
        for egress in [false, true] {
            eq!(send(r, egress, &SHORT), vec![NONE]);
        }
        for late in [&a[..], &s] {
            eq!(send(r, false, &pkt(0, late, client)), Vec::<u8>::new());
        }
        eq!(send(r, false, &pkt(0, &b, client)), vec![REUSE]);
        eq!(send(r, false, &pkt(0, &b, client)), vec![NONE]);
        eq!(send(r, true, &SHORT), vec![NONE]);
    }
    // The earlier connection has no result and used all its samples.
    r.reset(true);
    for _ in 0..9 {
        send(r, false, &pkt(0, &a, &c));
    }
    eq!(send(r, false, &pkt(0, &b, &c)), vec![REUSE]);
    // A server that keeps no state sends one Retry for each copy of the first packet.
    r.reset(true);
    let (r1, r2) = ([0x11; 16], [0x12; 16]);
    eq!(send(r, false, &pkt(0, &a, &c)), vec![NEW]);
    eq!(send(r, true, &pkt(3, &c, &r1)), vec![NONE]);
    eq!(send(r, false, &pkt(0, &a, &c)), vec![NONE]);
    eq!(send(r, true, &pkt(3, &c, &r2)), vec![NONE]);
    eq!(send(r, false, &pkt(0, &r1, &c)), vec![NONE]);
    eq!(send(r, true, &pkt(0, &c, &s)), vec![NONE]);
    for id in [&r1[..], &a, &s] {
        eq!(send(r, false, &pkt(0, id, &c)), vec![NONE]);
    }
    for egress in [false, true] {
        eq!(send(r, egress, &SHORT), vec![NONE]);
    }
    eq!(send(r, false, &pkt(0, &b, &c)), vec![REUSE]);
    Ok(())
}

/// The first short header packet can follow a Handshake packet in its datagram.
fn quic_coalesced_short(r: &mut Rig) -> T {
    const SHORT: u8 = abi::QuicPkt::EPITAXY_QUIC_SHORT.0 as u8;
    let v2 = 0x6b3343cfu32;
    // A Handshake packet of 60 bytes after its length field, then `rest`.
    let handshake = |version: u32, length: &[u8], rest: &[u8]| {
        let first = if version == 1 { 0xe0 } else { 0xf0 };
        let mut v = vec![first];
        v.extend_from_slice(&version.to_be_bytes());
        v.extend_from_slice(&[4, 1, 2, 3, 4, 0]);
        v.extend_from_slice(length);
        v.resize(v.len() + 60, 0xff);
        v.extend_from_slice(rest);
        v
    };
    let short = [0x41; 30];
    let two = [0x40, 60];
    for (version, initial) in [(1, 0), (v2, 1)] {
        for length in [
            &[60][..],
            &two,
            &[0x80, 0, 0, 60],
            &[0xc0, 0, 0, 0, 0, 0, 0, 60],
        ] {
            r.reset(true);
            udp(r, true, &long(version, initial, 1200), None);
            udp(r, true, &handshake(version, length, &[]), None);
            udp(r, true, &handshake(version, length, &[0; 30]), None);
            eq!(dgrams(r).len(), 1);
            for _ in 0..2 {
                udp(r, true, &handshake(version, length, &short), None);
            }
            udp(r, true, &short, None);
            let t: Vec<u8> = dgrams(r).iter().map(|q| q.pkt_type).collect();
            eq!(t, vec![SHORT]);
        }
    }
    // A length after the end of the datagram, and a datagram that ends in the length.
    r.reset(true);
    udp(r, true, &long(1, 0, 1200), None);
    udp(r, true, &handshake(1, &[0xff; 8], &short), None);
    udp(r, true, &handshake(1, &two, &short)[..12], None);
    eq!(dgrams(r).len(), 1);
    // A Handshake packet creates no flow.
    r.reset(true);
    udp(r, true, &handshake(1, &two, &short), None);
    eq!(dgrams(r).len(), 0);
    Ok(())
}

/// The capabilities of the probe DaemonSet: CAP_NET_ADMIN and CAP_BPF. Without CAP_PERFMON the
/// verifier has stricter rules and explores more states.
const PROBE_CAPS: u64 = 1 << 12 | 1 << 39;
/// The capabilities of deep discovery: CAP_SYS_PTRACE, CAP_PERFMON and CAP_BPF.
const DEEP_CAPS: u64 = 1 << 19 | 1 << 38 | 1 << 39;

/// Leaves the calling thread with `caps` only.
fn drop_to_caps(caps: u64) -> T {
    const V3: u32 = 0x2008_0522;
    let caps = [caps as u32, (caps >> 32) as u32];
    let header = [V3, 0];
    let data = caps.map(|c| [c, c, 0]);
    // SAFETY: capset reads the header and two data records of three words; pid 0 is this thread.
    let r = unsafe { libc::syscall(libc::SYS_capset, header.as_ptr(), data.as_ptr()) };
    if r != 0 {
        return Err(format!("capset: {}", std::io::Error::last_os_error()));
    }
    Ok(())
}

/// A client splits its ClientHello inside the record header, and a strict server answers over real
/// sockets.
fn split_hello_is_blocked(probe: &probe::Probe, cgroup: &str) -> T {
    use std::io::{Read, Write};
    use std::os::unix::fs::MetadataExt;
    let e = |e: std::io::Error| e.to_string();
    let cg = std::fs::metadata(cgroup).map_err(e)?.ino();
    let min = abi::Strict {
        min_tls_version: 0x0304,
        min_class: 2,
        ..Default::default()
    };
    // The load exempts the cgroup of the probe, which is this one.
    probe
        .set_cgroup_skip(cg, false)
        .map_err(|e| e.to_string())?;
    probe.set_strict(cg, Some(min)).map_err(|e| e.to_string())?;
    for (group, want) in [(0x001d, Some(libc::ETIMEDOUT)), (0x11ec, None)] {
        let l = std::net::TcpListener::bind("127.0.0.1:0").map_err(e)?;
        let mut c = std::net::TcpStream::connect(l.local_addr().map_err(e)?).map_err(e)?;
        let (mut s, _) = l.accept().map_err(e)?;
        c.set_nodelay(true).map_err(e)?;
        let hello = ch(300);
        let mut b = vec![0; hello.len()];
        c.write_all(&hello[..3]).map_err(e)?;
        s.read_exact(&mut b[..3]).map_err(e)?;
        c.write_all(&hello[3..]).map_err(e)?;
        s.read_exact(&mut b[3..]).map_err(e)?;
        s.write_all(&server_flight13(group)).map_err(e)?;
        c.read_exact(&mut [0; 60]).map_err(e)?;
        c.write_all(&enc(53)).map_err(e)?;
        let got = s
            .read_exact(&mut [0; 58])
            .err()
            .and_then(|e| e.raw_os_error());
        println!("     split ClientHello, group {group:#06x}: the server reads {got:?}");
        eq!(got, want);
    }
    Ok(())
}

/// Loads the production object, attaches it to a test cgroup, prints the
/// verifier cost, and runs the kernel guard self-test. The
/// kernel matrix runs this on every kernel. The
/// load runs with the capabilities of the DaemonSet.
fn production_load(_: &mut Rig) -> T {
    const CG: &str = "/sys/fs/cgroup/epitaxy-test-bpf-unit";
    const PINS: &str = "/sys/fs/bpf/epitaxy-test-bpf-unit";
    let orig = std::fs::read_to_string("/proc/self/cgroup")
        .map_err(|e| e.to_string())?
        .lines()
        .find_map(|l| l.strip_prefix("0::").map(str::to_owned))
        .ok_or("no cgroup v2")?;
    let _ = std::fs::remove_dir_all(PINS);
    std::fs::create_dir_all(CG).map_err(|e| format!("{CG}: {e}"))?;
    std::fs::write(format!("{CG}/cgroup.procs"), "0").map_err(|e| format!("join {CG}: {e}"))?;
    // Capabilities belong to a thread, so only this thread loses them.
    let res = std::thread::spawn(|| -> T {
        drop_to_caps(PROBE_CAPS)?;
        let probe = probe::Probe::load(&probe::Options {
            cgroup: CG.into(),
            pin_root: PINS.into(),
            skip_own_cgroup: true,
        })
        .map_err(|e| e.to_string())?;
        for v in probe.verified_insns().map_err(|e| e.to_string())? {
            println!("     verified_insns {} {}", v.program, v.verified_insns);
        }
        let d = probe.guard_self_test().map_err(|e| e.to_string())?;
        println!("     kernel guard self-test: abort after {d:?}");
        split_hello_is_blocked(&probe, CG)
    })
    .join()
    .map_err(|_| "the load thread panicked".to_owned())
    .flatten()
    .and_then(|()| detach_after_the_probe(CG, PINS));
    let _ = probe::detach(PINS.as_ref());
    let _ = std::fs::write(format!("/sys/fs/cgroup{orig}/cgroup.procs"), "0");
    let _ = std::fs::remove_dir(CG);
    res
}

/// The programs outlive their probe, and the cleanup after an uninstall detaches them without a
/// capability.
fn detach_after_the_probe(cgroup: &str, pins: &'static str) -> T {
    use std::os::unix::fs::MetadataExt;
    let id = std::fs::metadata(cgroup).map_err(|e| e.to_string())?.ino();
    let attached = || {
        libbpf_rs::query::LinkInfoIter::default()
            .filter(|l| matches!(l.info, libbpf_rs::query::LinkTypeInfo::Cgroup(ref c) if c.cgroup_id == id))
            .count()
    };
    eq!(attached(), 3);
    std::thread::spawn(move || {
        drop_to_caps(0)?;
        probe::detach(pins.as_ref()).map_err(|e| e.to_string())?;
        // A second call finds nothing to remove.
        probe::detach(pins.as_ref()).map_err(|e| e.to_string())
    })
    .join()
    .map_err(|_| "the cleanup thread panicked".to_owned())
    .flatten()?;
    check!(!std::path::Path::new(pins).exists());
    // The kernel frees the links in a work queue.
    let end = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while attached() != 0 && std::time::Instant::now() < end {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    eq!(attached(), 0);
    Ok(())
}

/// Loads the uprobe object with the capabilities of deep discovery and reads the certificate that
/// a real OpenSSL server sends in TLS 1.3 to an OpenSSL client.
fn uprobes_on_openssl(_: &mut Rig) -> T {
    use probe::inventory::{Assembler, Kind};
    use probe::uprobes::{Record, Uprobes};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};
    const ADDR: &str = "127.0.0.1:18444";
    let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
    let file = |n: &str| dir.path().join(n).display().to_string();
    let (crt, key) = (file("tls.crt"), file("tls.key"));
    let run = |args: &[&str]| {
        let out = Command::new("openssl")
            .args(args)
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("openssl: {e}"))?;
        Ok::<_, String>(String::from_utf8_lossy(&out.stdout).into_owned())
    };
    run(&[
        "req",
        "-x509",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:P-256",
        "-nodes",
        "-subj",
        "/CN=unit",
        "-keyout",
        &key,
        "-out",
        &crt,
    ])?;
    let args = [
        "s_server", "-tls1_3", "-accept", ADDR, "-cert", &crt, "-key", &key, "-www",
    ];
    let mut server = Command::new("openssl")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("openssl s_server: {e}"))?;
    let end = Instant::now() + Duration::from_secs(30);
    while std::net::TcpStream::connect(ADDR).is_err() && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(50));
    }
    let pid = server.id() as i32;
    let found = std::thread::scope(|s| {
        s.spawn(|| -> Result<Vec<String>, String> {
            drop_to_caps(DEEP_CAPS)?;
            let mut u = Uprobes::load().map_err(|e| e.to_string())?;
            u.track(&[pid].into(), Instant::now());
            if u.libraries().get(&("openssl", "kernel_too_old")) == Some(&1) {
                // uprobe_multi links came with Linux 6.6. The kernel names the attach type in its
                // BTF, so the probe and the BTF must agree.
                let btf = std::fs::read("/sys/kernel/btf/vmlinux").map_err(|e| e.to_string())?;
                let name = b"BPF_TRACE_UPROBE_MULTI";
                check!(!btf.windows(name.len()).any(|w| w == name));
                println!("     uprobes: the kernel is too old");
                return Ok(vec!["CN=unit".into()]);
            }
            if u.libraries().get(&("openssl", "attached")) != Some(&1) {
                return Err(format!("not attached: {:?}", u.libraries()));
            }
            run(&["s_client", "-tls1_3", "-connect", ADDR])?;
            let mut records = Vec::new();
            for _ in 0..4 {
                u.poll(Duration::from_millis(250), &mut records)
                    .map_err(|e| e.to_string())?;
            }
            let mut a = Assembler::default();
            Ok(records
                .into_iter()
                .filter_map(|r| match r {
                    Record::Certificate {
                        task,
                        kind: Kind::Own,
                        index,
                        der,
                        ..
                    } => a.push(task, Kind::Own, index, &der, Instant::now()),
                    _ => None,
                })
                .map(|(_, chain)| chain[0].subject.clone())
                .collect())
        })
        .join()
        .map_err(|_| "the uprobe thread panicked".to_owned())
        .flatten()
    });
    let alive = matches!(server.try_wait(), Ok(None));
    let _ = server.kill();
    let _ = server.wait();
    eq!(found?, ["CN=unit"]);
    check!(alive);
    Ok(())
}

/// A guest of hack/test-kernels.sh.
fn in_guest() -> Result<bool, String> {
    let cmdline = std::fs::read_to_string("/proc/cmdline").map_err(|e| e.to_string())?;
    Ok(cmdline.contains("EPITAXY_GUEST=1"))
}

/// The programs of bpf/uprobe.bpf.c.
const UPROBE_PROGRAMS: usize = 7;

/// The programs of the uprobe object must keep their frame on the stack of the task (see
/// `no_programs` in bpf/uprobe.bpf.c). The JITed prologue shows where the frame is.
fn uprobes_task_stack(_: &mut Rig) -> T {
    use libbpf_rs::query::{ProgInfoIter, ProgInfoQueryOptions};
    let list = || -> Vec<(u32, String, Vec<u8>)> {
        let opts = ProgInfoQueryOptions::default().include_jited_prog_insns(true);
        ProgInfoIter::with_query_opts(opts)
            .map(|p| {
                (
                    p.id,
                    p.name.to_string_lossy().into_owned(),
                    p.jited_prog_insns,
                )
            })
            .collect()
    };
    // The frame pointer of BPF comes from a per-CPU address: add x25, x27, #n on arm64, and
    // add r9, gs:[offset] on x86-64.
    let private = |code: &[u8]| {
        if cfg!(target_arch = "aarch64") {
            code.as_chunks()
                .0
                .iter()
                .any(|w| u32::from_le_bytes(*w) & 0xffc0_03ff == 0x9100_0379)
        } else {
            code.windows(5).any(|w| w == [0x65, 0x4c, 0x03, 0x0c, 0x25])
        }
    };
    let before: std::collections::HashSet<u32> = list().iter().map(|p| p.0).collect();
    let _uprobes = probe::uprobes::Uprobes::load().map_err(|e| e.to_string())?;
    let new: Vec<_> = list()
        .into_iter()
        .filter(|p| !before.contains(&p.0) && p.1.starts_with("epitaxy_"))
        .collect();
    check!(new.len() == UPROBE_PROGRAMS);
    for (_, name, code) in &new {
        check!(!code.is_empty());
        if private(code) {
            return Err(format!(
                "{name} has a stack per CPU: a preempted run can panic the kernel"
            ));
        }
    }
    // The check itself: these kernels give a program without the tail call such a stack. Only the
    // pinned kernels must, because a distribution can have a fix.
    let control = list()
        .iter()
        .filter(|p| before.contains(&p.0) && p.1 == "epitaxy_test_pr")
        .any(|p| private(&p.2));
    let release =
        std::fs::read_to_string("/proc/sys/kernel/osrelease").map_err(|e| e.to_string())?;
    println!(
        "     Linux {}: a uprobe program without a tail call has a stack per CPU: {control}",
        release.trim()
    );
    let mut n = release.split('.').map(|v| v.parse::<u32>().unwrap_or(0));
    let version = (n.next().unwrap_or(0), n.next().unwrap_or(0));
    let since = if cfg!(target_arch = "aarch64") {
        (6, 17)
    } else {
        (6, 13)
    };
    if in_guest()? && version <= (7, 2) && control != (version >= since) {
        return Err("this test no longer sees a stack per CPU, or the kernel rule changed: read bpf_enable_priv_stack() in kernel/bpf/verifier.c".into());
    }
    Ok(())
}

/// Stands for `d2i_X509(X509 **a, const unsigned char **in, long len)` of a static library.
#[unsafe(no_mangle)]
#[inline(never)]
extern "C" fn epitaxy_unit_d2i(_: usize, input: &*const u8, len: usize) -> usize {
    std::hint::black_box(input.addr() ^ len)
}

/// The chain state belongs to one thread for its whole life. An LRU map gives the element of one
/// thread to another one when many threads use TLS, and a preempted run then writes into the
/// chain of the other thread.
fn uprobes_thread_state(_: &mut Rig) -> T {
    #[allow(clippy::all, clippy::pedantic, unsafe_code, unused_imports, dead_code)]
    mod skel {
        include!(concat!(env!("OUT_DIR"), "/epitaxy_uprobe.skel.rs"));
    }
    const THREADS: usize = 20_000;
    let err = |e: libbpf_rs::Error| e.to_string();
    // Two DER sequences of 260 bytes with the distance of a TLS 1.2 Certificate message.
    let mut flight = vec![7u8; 600];
    for at in [0, 263] {
        flight[at..at + 4].copy_from_slice(&[0x30, 0x82, 1, 0]);
    }
    let der = |at: usize| flight[at..].as_ptr();
    let mut storage = std::mem::MaybeUninit::uninit();
    let mut open = skel::EpitaxyUprobeSkelBuilder::default()
        .open(&mut storage)
        .map_err(err)?;
    let pidns = std::fs::metadata("/proc/self/ns/pid").map_err(|e| e.to_string())?;
    let pidns = std::os::unix::fs::MetadataExt::ino(&pidns) as u32;
    open.maps
        .rodata_data
        .as_deref_mut()
        .ok_or("rodata")?
        .ep_pidns = pidns;
    let skel = open.load().map_err(err)?;
    let pid = std::process::id();
    let any_caller = [0; 16];
    skel.maps
        .procs
        .update(&pid.to_ne_bytes(), &any_caller, libbpf_rs::MapFlags::ANY)
        .map_err(err)?;
    let opts = libbpf_rs::UprobeOpts {
        func_name: Some("epitaxy_unit_d2i".into()),
        ..Default::default()
    };
    let _link = skel
        .progs
        .epitaxy_ossl_d2i
        .attach_uprobe_with_opts(pid as i32, "/proc/self/exe", 0, opts)
        .map_err(err)?;
    let index = std::cell::RefCell::new(Vec::new());
    let mut b = libbpf_rs::RingBufferBuilder::new();
    b.add(&skel.maps.certs, |d: &[u8]| {
        index.borrow_mut().push(d[21]);
        0
    })
    .map_err(err)?;
    let ring = b.build().map_err(err)?;
    epitaxy_unit_d2i(0, &der(0), 263);
    for _ in 0..THREADS {
        // Not a certificate, so the thread has a state and sends nothing.
        std::thread::spawn(|| epitaxy_unit_d2i(0, &[1u8; 8].as_ptr(), 8))
            .join()
            .map_err(|_| "thread")?;
    }
    epitaxy_unit_d2i(0, &der(263), 260);
    ring.consume().map_err(err)?;
    eq!(*index.borrow(), [0, 1]);
    Ok(())
}

/// Many TLS processes on one CPU, some of them with real-time priority, so that a uprobe run often
/// preempts another run of the same program. A run that lost its stack reads a wrong pointer: it
/// counts an invalid certificate, reports a wrong one, or panics the kernel. The case runs only in
/// a guest of hack/test-kernels.sh, for EPITAXY_STRESS_SECS seconds:
///
///   hack/test-kernels.sh -k 7.2 -- env EPITAXY_STRESS_SECS=600 EPITAXY_GOPEER=... bpf-unit uprobes/stress
fn uprobes_stress(_: &mut Rig) -> T {
    use probe::uprobes::{Record, Uprobes};
    use std::collections::HashSet;
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};
    let secs = std::env::var("EPITAXY_STRESS_SECS")
        .ok()
        .and_then(|s| s.parse().ok());
    let (Some(secs), true) = (secs, in_guest()?) else {
        println!(
            "     skipped: it can panic the kernel, so it needs a guest and EPITAXY_STRESS_SECS"
        );
        return Ok(());
    };
    let peer = std::env::var("EPITAXY_GOPEER").map_err(|_| "EPITAXY_GOPEER is not set")?;
    let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
    let file = |n: String| dir.path().join(n).display().to_string();
    let mut children: Vec<Child> = Vec::new();
    let mut known = HashSet::new();
    let mut start = |realtime: bool, args: &[&str]| -> Result<i32, String> {
        let mut c = Command::new("taskset");
        c.args(["-c", "0"]);
        if realtime {
            c.args(["chrt", "-f", "10"]);
        }
        let c = c
            .arg(&peer)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| e.to_string())?;
        let pid = c.id() as i32;
        children.push(c);
        Ok(pid)
    };
    let mut pids = HashSet::new();
    const PAIRS: u16 = 6;
    for i in 0..PAIRS {
        let (crt, key) = (file(format!("{i}.crt")), file(format!("{i}.key")));
        let st = Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
            ])
            .args([
                "-nodes",
                "-subj",
                "/CN=stress",
                "-keyout",
                &key,
                "-out",
                &crt,
            ])
            .stderr(Stdio::null())
            .status()
            .map_err(|e| e.to_string())?;
        check!(st.success());
        let pem = std::fs::read(&crt).map_err(|e| e.to_string())?;
        known.insert(
            wire::x509::from_pem(&pem)
                .remove(0)
                .map_err(|e| e.to_string())?
                .sha256,
        );
        let addr = format!("127.0.0.1:{}", 18_500 + i);
        let realtime = i % 2 == 1;
        pids.insert(start(
            realtime,
            &[
                "-mode",
                "tls-server",
                "-addr",
                &addr,
                "-cert",
                &crt,
                "-key",
                &key,
            ],
        )?);
        let end = Instant::now() + Duration::from_secs(30);
        while std::net::TcpStream::connect(&addr).is_err() && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(50));
        }
        let duration = format!("{}s", secs + 60);
        pids.insert(start(
            realtime,
            &[
                "-mode",
                "tls-client",
                "-insecure",
                "-addr",
                &addr,
                "-rate",
                "400",
                "-duration",
                &duration,
            ],
        )?);
    }
    let mut u = Uprobes::load().map_err(|e| e.to_string())?;
    u.track(&pids, Instant::now());
    println!("     {:?}", u.libraries());
    let (mut records, mut good, mut wrong) = (Vec::new(), 0u64, 0u64);
    let (begin, mut next) = (Instant::now(), 0);
    while begin.elapsed().as_secs() < secs {
        u.poll(Duration::from_millis(100), &mut records)
            .map_err(|e| e.to_string())?;
        for r in records.drain(..) {
            if let Record::Certificate { der, .. } = r {
                let sum = wire::x509::CertSummary::from_der(&der)
                    .ok()
                    .map(|c| c.sha256);
                if sum.is_some_and(|s| known.contains(&s)) {
                    good += 1
                } else {
                    wrong += 1
                }
            }
        }
        if begin.elapsed().as_secs() >= next {
            println!(
                "     {next:>4} s: {good} good and {wrong} wrong certificates, {:?}",
                u.counters().map_err(|e| e.to_string())?
            );
            next += secs.div_ceil(10).max(5);
        }
    }
    let counters = u.counters().map_err(|e| e.to_string())?;
    for c in &mut children {
        let _ = c.kill();
        let _ = c.wait();
    }
    println!("     end: {good} good and {wrong} wrong certificates, {counters:?}");
    check!(good > 0 && wrong == 0);
    check!(
        counters
            .iter()
            .all(|(n, v)| *n != "uprobe_invalid" || *v == 0)
    );
    Ok(())
}

type Case = (&'static str, fn(&mut Rig) -> T);

fn main() {
    let tests: &[Case] = &[
        ("loader/production_load", production_load),
        ("loader/uprobes_on_openssl", uprobes_on_openssl),
        ("uprobes/task_stack", uprobes_task_stack),
        ("uprobes/thread_state", uprobes_thread_state),
        ("uprobes/stress", uprobes_stress),
        ("cursor/split_every_position", split_every_position),
        (
            "cursor/three_way_splits_in_server_hello",
            three_way_splits_in_server_hello,
        ),
        ("cursor/retransmit_and_overlap", retransmit_and_overlap),
        ("cursor/hole_desyncs", hole_desyncs),
        ("cursor/step_limit", step_limit),
        ("cursor/stream_limits", stream_limits),
        ("cursor/malformed_headers", malformed_headers),
        ("cursor/server_sync", server_sync),
        ("cursor/alert_straddle", alert_straddle),
        ("sh/fields", sh_fields),
        ("sh/group_classes", sh_group_classes),
        ("sh/malformed", sh_malformed),
        ("sh/hello_retry", hello_retry),
        ("sh/downgrade_sentinel", downgrade_sentinel),
        ("sh/psk_modes", psk_modes),
        ("sh/across_records", sh_across_records),
        ("sh/kernel_guard", kernel_guard),
        ("guard/client_segments", guard_client_segments),
        ("guard/server_segments", guard_server_segments),
        ("guard/plaintext", guard_plaintext),
        ("outcome/tls13", outcomes13),
        ("outcome/alert_and_finished_sizes", alert_and_finished_sizes),
        ("outcome/tls12", outcomes12),
        ("outcome/summary_retry", summary_retry),
        ("outcome/summary_once", summary_once),
        ("outcome/head_lost", head_lost_keeps_the_state),
        ("capture/ranges", capture_ranges),
        ("capture/caps", capture_caps),
        ("capture/ssh", ssh_capture),
        ("quic/sampling", quic_sampling),
        ("quic/port_reuse", quic_port_reuse),
        ("quic/coalesced_short", quic_coalesced_short),
    ];
    let filter = std::env::args().nth(1).filter(|a| !a.starts_with('-'));
    let mut rig = Rig::new();
    let (mut pass, mut fail) = (0, 0);
    for (name, t) in tests {
        if filter.as_deref().is_some_and(|f| !name.contains(f)) {
            continue;
        }
        rig.clear_strict();
        match t(&mut rig) {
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
    println!("bpf-unit: {pass} passed, {fail} failed");
    if fail > 0 {
        std::process::exit(1);
    }
}
