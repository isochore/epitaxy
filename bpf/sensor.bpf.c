// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/*
 * Epitaxy handshake, QUIC and abort sensor.
 * Minimum kernel 5.15: constant loop bounds, no bpf_loop, no kfunc and no
 * helper that needs CAP_PERFMON.
 */
#include <stddef.h>
#include <linux/types.h>
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#include "abi.h"

#define EPITAXY_QUIC_MAX_INIT 8
#define EPITAXY_QUIC_COPY 1500
#define EP_QUIC_DGRAMS_PER_SKB 4
#define EP_QUIC_V2 0x6b3343cf
/* A wakeup is an interrupt on this CPU, and in a virtual machine it can cost more than 30 us.
 * At this size, the poll of user space is first up to thousands of handshakes per second. */
#define EP_WAKE_BYTES (2 << 20)
#define EP_IP6_EXT_MAX 4
/* A TCP socket without state that has received, or sent and had acknowledged,
 * more than this many bytes is not inspected again. STARTTLS preambles
 * (PostgreSQL, MySQL, SMTP, IMAP, XMPP, LDAP) stay far below it. */
#define EPITAXY_PREAMBLE_MAX 16384

#ifndef SOL_TCP
#define SOL_TCP 6
#endif
#ifndef TCP_USER_TIMEOUT
#define TCP_USER_TIMEOUT 18
#endif
#ifndef AF_INET
#define AF_INET 2
#endif
#ifndef AF_INET6
#define AF_INET6 10
#endif

char LICENSE[] SEC("license") = "Dual BSD/GPL";

struct {
	__uint(type, BPF_MAP_TYPE_SK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct epitaxy_conn);
} conn_store SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 8 << 20);
} events SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 16 << 20);
} capture SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 8 << 20);
} quic SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, EPITAXY_CNT_MAX);
	__type(key, __u32);
	__type(value, __u64);
} counters SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 256);
	__type(key, __u16);
	__type(value, __u8);
} group_class SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 256);
	__type(key, __u64);
	__type(value, __u8);
} cgroup_skip SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, __u64);
	__type(value, struct epitaxy_strict);
} strict_cgroups SEC(".maps");

/* On each listener of a strict cgroup. The kernel copies the value to the sockets that the
 * listener accepts, which tells sock_ops that a new server socket is strict: a sock_ops program
 * cannot read the cgroup of its socket. */
struct {
	__uint(type, BPF_MAP_TYPE_SK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC | BPF_F_CLONE);
	__type(key, int);
	__type(value, struct epitaxy_strict_sock);
} strict_socks SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, struct epitaxy_quic_key);
	__type(value, struct epitaxy_quic_flow);
} quic_flows SEC(".maps");

/* The ports are one word: before kernel 6.9 a store of 2 bytes into a stack slot that held a pointer
 * is an error without CAP_PERFMON. */
struct ep_tuple { __u8 local_addr[16], remote_addr[16]; __u64 ports; };

/* Connections whose ClientHello arrived on the listener, until a packet of the new socket takes the
 * state. The server defers its accept, the client uses TCP Fast Open, or the last packet of the
 * TCP handshake was lost. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 8192);
	__type(key, struct ep_tuple);
	__type(value, struct epitaxy_conn);
} early_conns SEC(".maps");

/* Always zero: the first value of an entry in early_conns is too large for the stack. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct epitaxy_conn);
} zero_conn SEC(".maps");

typedef struct __sk_buff *ep_ctx_t;
#define EP_GLOBAL __attribute__((noinline))
#define ep_load(ctx, off, to, n) bpf_skb_load_bytes(ctx, off, to, n)
#define ep_now() bpf_ktime_get_ns()
/* Bounds a 64-bit value with the tests and the moves on one register. From C,
 * clang tests a 32-bit copy of the value, and the 5.15 verifier carries neither
 * those bounds nor a "!= 0" test to the register that the access or helper uses.
 * EP_CLAMP bounds to [1, max]. */
#define EP_CLAMP(v, max)                                                                     \
	asm volatile("if %[n] > 0 goto +1; %[n] = 1; if %[n] <= %[m] goto +1; %[n] = %[m]" \
		     : [n] "+r"(v)                                                           \
		     : [m] "i"(max))

/* The object builds for BPF v2, so that no 32-bit register spill shares a stack slot. Clang
 * then has no 32-bit atomics, so this is "w2 = atomic_fetch_or((u32 *)(r1 + 0), w2)" (Linux
 * 5.12) in its little-endian encoding. */
_Static_assert(__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__, "ep_fetch_or encoding");
static __always_inline __u32 ep_fetch_or(__u32 *p, __u32 v)
{
	register __u32 *r1 asm("r1") = p;
	register __u64 r2 asm("r2") = v;

	asm volatile(".8byte 0x00000041000021c3" : "+r"(r2) : "r"(r1) : "memory");
	return (__u32)r2;
}
#define ep_fetch_or ep_fetch_or

/* In assembly, because clang turns the C form into a variable offset. */
#define EP_ADVANCE(b, i, k, n)                                       \
	asm volatile("if %[r] <= %[m] goto +1; %[p] += %[s]"         \
		     : [p] "+r"(b)                                   \
		     : [r] "r"((__u64)(i)), [m] "i"(k), [s] "i"(n))

static __always_inline void ep_cnt(__u32 idx)
{
	__u64 *v = bpf_map_lookup_elem(&counters, &idx);

	/* Another run on this CPU can come between a load and a store. */
	if (v)
		__sync_fetch_and_add(v, 1);
}

/* Returns 0 and the class when the registry knows the codepoint. */
static __always_inline int ep_group_class(__u16 cp, __u8 *cls)
{
	__u8 *v = bpf_map_lookup_elem(&group_class, &cp);

	if (!v)
		return 1;
	*cls = *v;
	return 0;
}

#include "tls.h"

/* No program calls this function. Its BTF makes the skeleton generate Rust types
 * for the ring buffer records, without a .bss map. */
enum ep_abi { EP_ABI_VERSION = EPITAXY_ABI_VERSION };

struct ep_btf_enums {
	enum ep_abi abi;
	enum epitaxy_event_kind kind;
	enum epitaxy_outcome outcome;
	enum epitaxy_transport transport;
	enum epitaxy_role role;
	enum epitaxy_dir dir;
	enum epitaxy_close close;
	enum epitaxy_quic_pkt quic_pkt;
	enum epitaxy_quic_start quic_start;
	enum epitaxy_counter counter;
	enum epitaxy_flag flag;
	enum epitaxy_chunk_flag chunk_flag;
	enum epitaxy_conn_state state;
};

__attribute__((noinline)) int ep_btf_anchor(struct epitaxy_conn_summary *a, struct epitaxy_capture_chunk *b,
					    struct epitaxy_quic_dgram *c, struct ep_btf_enums *e)
{
	return a && b && c && e;
}

static __always_inline __u64 ep_wake(void *rb)
{
	return bpf_ringbuf_query(rb, BPF_RB_AVAIL_DATA) > EP_WAKE_BYTES ? BPF_RB_FORCE_WAKEUP
									 : BPF_RB_NO_WAKEUP;
}

static __always_inline void ep_hdr(struct epitaxy_hdr *h, __u16 kind, __u32 len)
{
	h->kind = kind;
	h->abi_version = EPITAXY_ABI_VERSION;
	h->len = len;
}

/* Direction 0 of an SSH connection is what the local socket sends. A strict server socket has its
 * role before the protocol is known, so its directions are the other way round. */
static __always_inline int ep_swapped(const struct epitaxy_conn *conn)
{
	return conn->transport == EPITAXY_TR_SSH && conn->role == EPITAXY_ROLE_SERVER;
}

static __always_inline __u32 ep_dir_bytes(const struct epitaxy_dir_cursor *c)
{
	return c->flags & EPITAXY_CUR_SYNCED ? c->next_seq - c->isn : 0;
}

/* The identity of a connection in the records. On a listener, the cookie is not the one of the
 * socket that the kernel makes later, so such a connection has one from its first segment. */
static __always_inline __u64 ep_cookie(const struct epitaxy_conn *conn, const struct ep_pkt *p)
{
	return conn->early ? 1ULL << 63 | (__u64)p->remote_port << 32 | conn->dir[EPITAXY_DIR_C2S].isn
			   : p->cookie;
}

/* Writes the pending summary, or the report of a lost first segment. That report does not change
 * conn, because the hook of the other direction can use it now. Returns 0 when the record is in
 * the ring buffer. */
EP_GLOBAL int ep_emit(struct epitaxy_conn *conn, struct ep_pkt *p)
{
	struct epitaxy_conn_summary *s;
	__u32 c2s, s2c;

	if (!conn || !p || (!p->head_lost && !conn->event_pending))
		return 1;
	s = bpf_ringbuf_reserve(&events, sizeof(*s), 0);
	if (!s) {
		ep_cnt(EPITAXY_CNT_RB_DROP_EVENTS);
		return 1;
	}
	/* The hooks of both directions can see the pending event at once. The claim comes after the
	 * reservation, so a full ring buffer leaves the event for the next hook. */
	if (!p->head_lost && ep_fetch_or(&conn->flags, EPITAXY_F_EMITTED) & EPITAXY_F_EMITTED) {
		bpf_ringbuf_discard(s, BPF_RB_NO_WAKEUP);
		return 1;
	}
	ep_hdr(&s->hdr, EPITAXY_EV_CONN_SUMMARY, sizeof(*s));
	s->sock_cookie = ep_cookie(conn, p);
	s->cgroup_id = conn->cgroup_id;
	s->start_ns = conn->start_ns;
	s->outcome_ns = conn->outcome_ns;
	__builtin_memcpy(s->local_addr, p->local_addr, 16);
	__builtin_memcpy(s->remote_addr, p->remote_addr, 16);
	c2s = ep_dir_bytes(&conn->dir[EPITAXY_DIR_C2S]);
	s2c = ep_dir_bytes(&conn->dir[EPITAXY_DIR_S2C]);
	s->bytes_c2s = ep_swapped(conn) ? s2c : c2s;
	s->bytes_s2c = ep_swapped(conn) ? c2s : s2c;
	s->flags = p->head_lost ? EPITAXY_F_HEAD_LOST : conn->flags & ~EPITAXY_F_EMITTED;
	s->mss_cache = p->mss;
	s->local_port = p->local_port;
	s->remote_port = p->remote_port;
	s->tls_version = conn->tls_version;
	s->cipher_suite = conn->cipher_suite;
	s->selected_group = conn->selected_group;
	s->retrans_segs = p->head_lost ? 1 : conn->retrans_segs;
	s->family = p->family;
	s->transport = conn->transport;
	s->role = conn->transport == EPITAXY_TR_SSH ? EPITAXY_ROLE_UNKNOWN : conn->role;
	s->outcome = p->head_lost ? EPITAXY_OUT_UNKNOWN : conn->outcome;
	s->group_class = conn->group_class;
	s->alert_desc = conn->alert_desc;
	s->alert_from = conn->alert_from;
	s->hrr_count = conn->hrr_count;
	s->close_kind = conn->close_kind;
	__builtin_memset(s->_pad, 0, sizeof(s->_pad));
	bpf_ringbuf_submit(s, ep_wake(&events));
	if (!p->head_lost)
		conn->event_pending = 0;
	return 0;
}

/* Copies the bytes from cur to at most lim into one chunk record. The upper half of lim
 * holds the flags of the chunk that reaches it. Returns the bytes copied, 0 on a failed
 * load and -1 when the ring buffer is full. A global function for the reason of ep_quic_dgram(). */
EP_GLOBAL int ep_chunk(ep_ctx_t ctx, struct epitaxy_conn *conn, struct ep_pkt *p, __u32 cur, __u64 lim)
{
	struct epitaxy_capture_chunk *ch;
	__u64 n = (__u32)lim - cur;

	if (!conn || !p)
		return 0;
	ch = bpf_ringbuf_reserve(&capture, sizeof(*ch), 0);
	if (!ch)
		return -1;
	EP_CLAMP(n, EPITAXY_CHUNK_MAX);
	if (bpf_skb_load_bytes(ctx, p->poff + (cur - p->seq), ch->data, n)) {
		bpf_ringbuf_discard(ch, 0);
		return 0;
	}
	ep_hdr(&ch->hdr, EPITAXY_EV_CAPTURE_CHUNK, sizeof(*ch));
	ch->sock_cookie = ep_cookie(conn, p);
	ch->stream_off = cur - ep_dir(conn, p->dir & 1)->isn;
	ch->data_len = (__u16)n;
	ch->dir = ep_swapped(conn) ? !(p->dir & 1) : p->dir & 1;
	ch->flags = cur + (__u32)n == (__u32)lim ? (__u8)(lim >> 32) : 0;
	ch->cgroup_id = conn->cgroup_id;
	bpf_ringbuf_submit(ch, ep_wake(&capture));
	return (int)n;
}

/* Copies plaintext handshake bytes of this skb. Runs after the cursor. */
EP_GLOBAL int ep_capture(ep_ctx_t ctx, struct epitaxy_conn *conn, struct ep_pkt *p)
{
	struct epitaxy_dir_cursor *c;
	__u32 cap, start, lim, cur, k;
	int final = 0, trunc = 0, n;
	__u64 flags;

	if (!conn || !p)
		return 0;
	c = ep_dir(conn, p->dir & 1);
	if (!(c->flags & EPITAXY_CUR_SYNCED) || (c->flags & EPITAXY_CUR_CAP_DONE))
		return 0;
	cap = conn->transport == EPITAXY_TR_SSH ? EPITAXY_CAP_SSH
		: (p->dir & 1) == EPITAXY_DIR_C2S ? EPITAXY_CAP_C2S
						  : EPITAXY_CAP_S2C;
	start = c->isn + c->cap_off;
	lim = p->end;
	/* Only contiguous bytes: a hole ends the capture of this direction. */
	if ((__s32)(p->seq - start) > 0) {
		c->flags |= EPITAXY_CUR_CAP_DONE;
		return 0;
	}
	if (p->has_stop && (__s32)(p->stop_seq - lim) <= 0) {
		lim = p->stop_seq;
		final = 1;
	}
	if ((__s32)(lim - (c->isn + cap)) > 0) {
		lim = c->isn + cap;
		trunc = 1;
	}
	flags = trunc ? EPITAXY_CHUNK_LAST | EPITAXY_CHUNK_TRUNCATED : final ? EPITAXY_CHUNK_LAST : 0;
	cur = start;
#pragma unroll
	for (k = 0; k < EPITAXY_CHUNKS_PER_SKB && (__s32)(lim - cur) > 0; k++) {
		n = ep_chunk(ctx, conn, p, cur, flags << 32 | lim);
		if (n < 0) {
			ep_cnt(EPITAXY_CNT_RB_DROP_CAPTURE);
			ep_set(conn, EPITAXY_F_CAPTURE_TRUNC);
			c->flags |= EPITAXY_CUR_CAP_DONE;
			return 0;
		}
		if (!n)
			break;
		cur += n;
	}
	c->cap_off = cur - c->isn;
	if ((__s32)(lim - cur) > 0)
		trunc = 1;
	if (final || trunc)
		c->flags |= EPITAXY_CUR_CAP_DONE;
	if (trunc) {
		ep_set(conn, EPITAXY_F_CAPTURE_TRUNC);
		ep_cnt(EPITAXY_CNT_CAPTURE_TRUNCATED);
	}
	return 0;
}

/* Cursor, capture and the SSH cap rule for one skb of a tracked socket. */
EP_GLOBAL int ep_conn_skb(ep_ctx_t ctx, struct epitaxy_conn *conn, struct ep_pkt *p)
{
	/* A direction synchronizes on its first payload, so skbs without payload skip the cursor. */
	if (!conn || !p || conn->state == EPITAXY_ST_BLOCKED || p->poff >= p->len)
		return 0;
	ep_cursor(ctx, conn, p);
	ep_capture(ctx, conn, p);
	if (conn->transport == EPITAXY_TR_SSH) {
		/* The hooks of both directions can run at once. The atomic is a full barrier: at
		 * least one of them sees that the other direction is done too. */
		ep_set(conn, 0);
		if (!conn->guard && (conn->dir[0].flags & conn->dir[1].flags & EPITAXY_CUR_CAP_DONE))
			ep_decide(conn, EPITAXY_OUT_UNKNOWN, 0, 0);
	}
	return 0;
}

/* Ports, family and padding go in one store, for the slot rule of struct ep_pkt. */
static __always_inline void ep_quic_key(struct epitaxy_quic_key *key, const struct ep_pkt *p, __u64 cg)
{
	__u64 *k = (__u64 *)key;

	_Static_assert(offsetof(struct epitaxy_quic_key, peer_port) == 24 &&
		       offsetof(struct epitaxy_quic_key, local_port) == 26 &&
		       offsetof(struct epitaxy_quic_key, family) == 28, "key layout");
	k[0] = cg;
	__builtin_memcpy(&k[1], p->remote_addr, 16);
	k[3] = p->remote_port | (__u64)p->local_port << 16 | (__u64)p->family << 32;
}

static __always_inline void ep_quic_emit(ep_ctx_t ctx, struct ep_pkt *p, const struct epitaxy_quic_key *key,
					 __u32 off, __u32 dlen, __u32 version, __u8 type, __u8 start, __u64 cg)
{
	struct epitaxy_quic_dgram *q;
	__u64 n;

	q = bpf_ringbuf_reserve(&quic, sizeof(*q), 0);
	if (!q) {
		ep_cnt(EPITAXY_CNT_RB_DROP_QUIC);
		return;
	}
	n = 0;
	if (type != EPITAXY_QUIC_SHORT) {
		/* A long header datagram has at least 5 bytes. */
		n = dlen;
		EP_CLAMP(n, EPITAXY_QUIC_COPY);
		if (bpf_skb_load_bytes(ctx, off, q->data, n)) {
			bpf_ringbuf_discard(q, 0);
			return;
		}
	}
	ep_hdr(&q->hdr, EPITAXY_EV_QUIC_DGRAM, sizeof(*q));
	q->key = *key;
	q->cgroup_id = cg;
	__builtin_memcpy(q->local_addr, p->local_addr, 16);
	q->version = version;
	q->dgram_len = (__u16)dlen;
	q->copied_len = (__u16)n;
	q->gso_size = (__u16)ctx->gso_size;
	q->local_port = p->local_port;
	q->dir = p->egress;
	q->pkt_type = type;
	q->start = start;
	q->_pad = 0;
	bpf_ringbuf_submit(q, ep_wake(&quic));
}

static __always_inline int ep_quic_type(__u32 version, __u8 b0)
{
	__u8 t = (b0 & 0x30) >> 4;

	if (!version)
		return EPITAXY_QUIC_VN;
	if (version == 1)
		return t == 0 ? EPITAXY_QUIC_INITIAL : t == 2 ? EPITAXY_QUIC_HANDSHAKE : t == 3 ? EPITAXY_QUIC_RETRY : -1;
	if (version == EP_QUIC_V2)
		return t == 1 ? EPITAXY_QUIC_INITIAL : t == 3 ? EPITAXY_QUIC_HANDSHAKE : t == 0 ? EPITAXY_QUIC_RETRY : -1;
	return -1;
}

/* Reads the first 8 bytes of the destination and of the source connection ID of a long header. The
 * value is 0 for a shorter ID: only a server can choose one (RFC 9000 section 7.2). Returns the
 * position after the IDs, or 0. */
static __always_inline __u32 ep_quic_ids(ep_ctx_t ctx, __u32 off, __u32 dlen, __u64 id[2])
{
	__u32 pos = 5, k;
	__u8 n;

#pragma unroll
	for (k = 0; k < 2; k++) {
		if (pos >= dlen || bpf_skb_load_bytes(ctx, off + pos, &n, 1) || n > 20)
			return 0;
		pos++;
		if (n >= 8 && (pos + 8 > dlen || bpf_skb_load_bytes(ctx, off + pos, &id[k], 8)))
			return 0;
		pos += n;
	}
	return pos;
}

/* A short header packet follows the Handshake packet of this datagram. A client that closes at once
 * sends its only short header packet there. pos is the position of the length field. */
static __always_inline int ep_quic_short_follows(ep_ctx_t ctx, __u32 off, __u32 dlen, __u32 pos)
{
	__u64 v;
	__u32 n;
	__u8 b;

	/* The authentication tag is longer than the 8 bytes. */
	if (!pos || pos + 8 > dlen || bpf_skb_load_bytes(ctx, off + pos, &v, 8))
		return 0;
	v = bpf_be64_to_cpu(v);
	n = 1U << (v >> 62);
	v = (v << 2 >> 2) >> (64 - 8 * n);
	if (v >= dlen)
		return 0;
	pos += n + (__u32)v;
	return pos < dlen && !bpf_skb_load_bytes(ctx, off + pos, &b, 1) && (b & 0xc0) == 0x40;
}

/* An Initial packet belongs to the known connection when its destination connection ID is the first
 * one of the client or the one that the other side chose. A client uses a random ID for each new
 * connection, so another ID shows that the peer used its port again. */
static __always_inline int ep_quic_reuse(struct epitaxy_quic_flow *fl, __u8 dir, __u64 dcid)
{
	if (!dcid || dcid == fl->odcid[0] || dcid == fl->odcid[1] || dcid == fl->scid[!dir])
		return 0;
	if (fl->new_dcid && !(fl->done[0] && fl->done[1])) {
		fl->odcid[1] = fl->odcid[0];
		fl->odcid[0] = dcid;
		fl->new_dcid = 0;
		return 0;
	}
	return 1;
}

/* Samples the datagram of dlen bytes at off. A global function: without CAP_PERFMON
 * the verifier cannot prune the paths of a loop over this body and rejects the program. */
EP_GLOBAL int ep_quic_dgram(ep_ctx_t ctx, struct ep_pkt *p, __u64 cg, __u32 off, __u32 dlen)
{
	struct epitaxy_quic_flow init = {}, *fl;
	struct epitaxy_quic_key key = {};
	__u8 b0, dir, start = EPITAXY_QUIC_START_NONE;
	__u64 id[2] = {};
	__u32 version;
	int type;

	if (!p || bpf_skb_load_bytes(ctx, off, &b0, 1))
		return 0;
	dir = p->egress & 1;
	ep_quic_key(&key, p, cg);
	fl = bpf_map_lookup_elem(&quic_flows, &key);
	if (!(b0 & 0x80)) {
		if (fl && !fl->done[dir]) {
			fl->done[dir] = 1;
			ep_quic_emit(ctx, p, &key, off, dlen, 0, EPITAXY_QUIC_SHORT, start, cg);
		}
		return 0;
	}
	if (dlen < 5 || bpf_skb_load_bytes(ctx, off + 1, &version, 4))
		return 0;
	version = bpf_ntohl(version);
	type = ep_quic_type(version, b0);
	if (type < 0)
		return 0;
	if (type == EPITAXY_QUIC_HANDSHAKE) {
		if (fl && !fl->done[dir] && ep_quic_short_follows(ctx, off, dlen, ep_quic_ids(ctx, off, dlen, id))) {
			fl->done[dir] = 1;
			ep_quic_emit(ctx, p, &key, off, dlen, 0, EPITAXY_QUIC_SHORT, start, cg);
		}
		return 0;
	}
	if (type == EPITAXY_QUIC_INITIAL) {
		ep_quic_ids(ctx, off, dlen, id);
		if (!fl)
			start = EPITAXY_QUIC_START_NEW;
		else if (ep_quic_reuse(fl, dir, id[0]))
			start = EPITAXY_QUIC_START_REUSE;
	}
	if (start) {
		init.odcid[0] = id[0];
		bpf_map_update_elem(&quic_flows, &key, &init, start == EPITAXY_QUIC_START_NEW ? BPF_NOEXIST : BPF_ANY);
		fl = bpf_map_lookup_elem(&quic_flows, &key);
	}
	if (!fl)
		return 0;
	if (id[1])
		fl->scid[dir] = id[1];
	if (type != EPITAXY_QUIC_INITIAL)
		fl->new_dcid = 1;
	if (fl->done[dir] || fl->n_init[dir] >= EPITAXY_QUIC_MAX_INIT)
		return 0;
	fl->n_init[dir]++;
	ep_quic_emit(ctx, p, &key, off, dlen, version, (__u8)type, start, cg);
	return 0;
}

/* QUIC per-flow sampling. Splits GSO and GRO skbs into datagrams. */
static __always_inline void ep_quic(struct __sk_buff *skb, struct ep_pkt *p, __u64 cg)
{
	__u32 off = p->poff, len = p->len, seg, k;

	if (off >= len)
		return;
	seg = len - off;
	if (skb->gso_segs > 1 && skb->gso_size && skb->gso_size < seg)
		seg = skb->gso_size;
#pragma unroll
	for (k = 0; k < EP_QUIC_DGRAMS_PER_SKB && off < len; k++, off += seg)
		ep_quic_dgram(skb, p, cg, off, ep_min(seg, len - off));
}

static __always_inline void ep_addrs(struct ep_pkt *p, const __u8 *src, const __u8 *dst, __u32 n)
{
	if (p->egress) {
		__builtin_memcpy(p->local_addr, src, n);
		__builtin_memcpy(p->remote_addr, dst, n);
	} else {
		__builtin_memcpy(p->local_addr, dst, n);
		__builtin_memcpy(p->remote_addr, src, n);
	}
}

/* IPv4 or IPv6 and TCP or UDP headers. Offset 0 is the network header. */
static __always_inline int ep_parse(struct __sk_buff *skb, struct ep_pkt *p, __u8 *proto)
{
	__u8 b[40] __attribute__((aligned(8)));
	__u32 l4, len = skb->len;
	__u16 sport, dport;

	if (skb->protocol == bpf_htons(ETH_P_IP)) {
		if (bpf_skb_load_bytes(skb, 0, b, 20))
			return -1;
		l4 = (b[0] & 0x0f) * 4;
		if (l4 < 20 || (bpf_ntohs(*(__u16 *)&b[6]) & 0x1fff))
			return -1;
		*proto = b[9];
		p->family = AF_INET;
		ep_addrs(p, &b[12], &b[16], 4);
	} else if (skb->protocol == bpf_htons(ETH_P_IPV6)) {
		__u8 nh;
		int i;

		if (bpf_skb_load_bytes(skb, 0, b, 40))
			return -1;
		p->family = AF_INET6;
		ep_addrs(p, &b[8], &b[24], 16);
		nh = b[6];
		l4 = 40;
#pragma unroll
		for (i = 0; i < EP_IP6_EXT_MAX; i++) {
			if (nh != 0 && nh != 43 && nh != 60 && nh != 44)
				break;
			if (bpf_skb_load_bytes(skb, l4, b, 8))
				return -1;
			if (nh == 44) {
				if (bpf_ntohs(*(__u16 *)&b[2]) & 0xfff8)
					return -1;
				l4 += 8;
			} else {
				l4 += (b[1] + 1) * 8;
			}
			nh = b[0];
		}
		if (nh != IPPROTO_TCP && nh != IPPROTO_UDP) {
			if (nh == 0 || nh == 43 || nh == 60 || nh == 44)
				ep_cnt(EPITAXY_CNT_IPV6_EXT_SKIPPED);
			return -1;
		}
		*proto = nh;
	} else {
		return -1;
	}
	if (*proto == IPPROTO_TCP) {
		if (bpf_skb_load_bytes(skb, l4, b, 20) || (b[12] >> 4) < 5)
			return -1;
		p->l4 = l4;
		p->poff = l4 + (b[12] >> 4) * 4;
		/* A SYN takes one sequence number before its data. */
		p->seq = bpf_ntohl(*(__u32 *)&b[4]) + (b[13] >> 1 & 1);
	} else if (*proto == IPPROTO_UDP) {
		if (bpf_skb_load_bytes(skb, l4, b, 8))
			return -1;
		p->poff = l4 + 8;
	} else {
		return -1;
	}
	if (p->poff > len)
		return -1;
	sport = bpf_ntohs(*(__u16 *)&b[0]);
	dport = bpf_ntohs(*(__u16 *)&b[2]);
	p->local_port = p->egress ? sport : dport;
	p->remote_port = p->egress ? dport : sport;
	p->len = len;
	p->end = p->seq + (len - p->poff);
	return 0;
}

/* The kinds from EP_MATCH_TLS on start a connection. */
enum { EP_MATCH_NONE, EP_MATCH_SERVER_HELLO, EP_MATCH_TLS, EP_MATCH_SSH };

static __always_inline int ep_match(struct __sk_buff *skb, const struct ep_pkt *p)
{
	__u32 plen = p->len - p->poff;
	__u8 b[8] = {};

	if (plen >= 8) {
		if (bpf_skb_load_bytes(skb, p->poff, b, 8))
			return EP_MATCH_NONE;
	} else if (plen < 6 || bpf_skb_load_bytes(skb, p->poff, b, 6)) {
		return EP_MATCH_NONE;
	}
	if (b[0] == 0x16 && b[1] == 3 && b[2] <= 4 && (b[5] == 1 || b[5] == 2)) {
		__u16 rlen = (__u16)(b[3] << 8 | b[4]);

		if (rlen < 1 || rlen > 16384)
			return EP_MATCH_NONE;
		return b[5] == 1 ? EP_MATCH_TLS : EP_MATCH_SERVER_HELLO;
	}
	if (b[0] == 'S' && b[1] == 'S' && b[2] == 'H' && b[3] == '-' && b[4] == '2' && b[5] == '.' &&
	    b[6] == '0' && b[7] == '-')
		return EP_MATCH_SSH;
	return EP_MATCH_NONE;
}

/* Sets the fields of new storage and then publishes it with a state. Both ends of SSH speak
 * first, so the hooks of both directions can do this at the same time, with the same values. */
static __always_inline void ep_init(struct epitaxy_conn *conn, const struct ep_pkt *p, int kind, __u64 cg,
				    __u32 snd_nxt)
{
	struct epitaxy_strict *st;

	conn->cgroup_id = cg;
	conn->start_ns = bpf_ktime_get_ns();
	conn->sh.need = 4;
	if (kind == EP_MATCH_SSH) {
		/* SSH has no role in the kernel: direction 0 is what the local socket sends. */
		conn->transport = EPITAXY_TR_SSH;
		conn->role = EPITAXY_ROLE_CLIENT;
	} else {
		conn->transport = EPITAXY_TR_TCP_TLS;
		conn->role = p->egress ? EPITAXY_ROLE_CLIENT : EPITAXY_ROLE_SERVER;
		st = bpf_map_lookup_elem(&strict_cgroups, &cg);
		if (st && !p->egress)
			ep_guard_start(conn, st, snd_nxt);
	}
	ep_set(conn, 0); /* full barrier, pairs with ep_ready() */
	conn->state = EPITAXY_ST_HANDSHAKE;
}

/* False for storage that the hook of the other direction creates right now. */
static __always_inline int ep_ready(struct epitaxy_conn *conn)
{
	int ready = conn->state != 0;

	ep_set(conn, 0); /* full barrier, pairs with ep_init() */
	return ready;
}

/* Storage of a new strict server socket. It exists before the first payload in both directions,
 * so the start of the ServerHello does not depend on what arrives from the client. */
static __always_inline void ep_guard_open(struct epitaxy_conn *conn, const struct epitaxy_strict *min, __u64 cg,
					  __u32 snd_nxt)
{
	conn->cgroup_id = cg;
	conn->start_ns = bpf_ktime_get_ns();
	conn->sh.need = 4;
	conn->transport = EPITAXY_TR_TCP_TLS;
	conn->role = EPITAXY_ROLE_SERVER;
	ep_guard_start(conn, min, snd_nxt);
	ep_set(conn, 0); /* full barrier, pairs with ep_ready() */
	conn->state = EPITAXY_ST_HANDSHAKE;
}

/* Selects the segments of a guarded socket for the cursors. Returns 0 for client bytes before a
 * ClientHello or an SSH banner. */
EP_GLOBAL int ep_guard_skb(ep_ctx_t skb, struct epitaxy_conn *conn, struct ep_pkt *p)
{
	struct epitaxy_dir_cursor *s2c;
	int kind;

	if (!conn || !p)
		return 0;
	s2c = &conn->dir[EPITAXY_DIR_S2C];
	if (p->egress) {
		/* Only as the first bytes: later, a server can repeat text of the client. */
		if (!(s2c->flags & EPITAXY_CUR_SYNCED) && p->seq == s2c->isn && s2c->next_seq == s2c->isn &&
		    ep_match(skb, p) == EP_MATCH_SSH) {
			conn->transport = EPITAXY_TR_SSH;
			conn->guard = EPITAXY_GUARD_OFF;
		}
		return 1;
	}
	if (conn->dir[EPITAXY_DIR_C2S].flags & EPITAXY_CUR_SYNCED)
		return 1;
	kind = ep_match(skb, p);
	if (kind < EP_MATCH_TLS)
		return 0;
	if (kind == EP_MATCH_SSH && conn->guard == EPITAXY_GUARD_SEARCH)
		conn->transport = EPITAXY_TR_SSH;
	conn->start_ns = bpf_ktime_get_ns();
	return 1;
}

/* Shared by the production programs and the test wrapper. Returns the cgroup_skb verdict. */
static __always_inline int ep_tcp_conn(struct __sk_buff *skb, struct epitaxy_conn *conn, struct ep_pkt *p)
{
	p->dir = p->egress == (conn->role == EPITAXY_ROLE_CLIENT) ? EPITAXY_DIR_C2S : EPITAXY_DIR_S2C;
	if (conn->guard && conn->state != EPITAXY_ST_BLOCKED && p->poff < p->len && !ep_guard_skb(skb, conn, p))
		return 1;
	ep_conn_skb(skb, conn, p);
	return p->egress || conn->state != EPITAXY_ST_BLOCKED;
}

/* Returns 1 when a TCP socket without state cannot be at its first ClientHello
 * or SSH banner any more. Bulk traffic takes this exit before any packet load. */
static __always_inline int ep_past_preamble(struct bpf_tcp_sock *tp)
{
	return tp && (tp->bytes_received > EPITAXY_PREAMBLE_MAX || tp->bytes_acked > EPITAXY_PREAMBLE_MAX);
}

/* The socket received or sent the first byte of the segment before. A late copy of the ClientHello can
 * arrive, or leave, after the report of its connection. */
static __always_inline int ep_sent_before(const struct bpf_tcp_sock *tp, const struct ep_pkt *p)
{
	__u32 next = tp->rcv_nxt;

	/* The barrier keeps clang from one load at a selected, so variable, offset. */
	EP_BARRIER(next);
	if (p->egress)
		next = tp->snd_nxt;
	return (__s32)(p->seq - next) < 0;
}

/* The first data segment that arrives on a server socket is not the first of the stream. On a path
 * that drops large packets without an ICMP error, this is all that a server sees of a client whose
 * ClientHello needs two segments. */
static __always_inline int ep_head_lost(const struct bpf_tcp_sock *tp, const struct ep_pkt *p)
{
	return !p->egress && p->poff < p->len && !tp->data_segs_in && (__s32)(p->seq - tp->rcv_nxt) > 0;
}

/* Reads the TCP option at p->off, or the first one. Returns 0 when options follow, 1 at the end and
 * 2 for a request to add this connection to a Multipath TCP connection (RFC 8684, section 3.2). */
EP_GLOBAL int ep_tcp_option(ep_ctx_t ctx, struct ep_pkt *p)
{
	__u8 b[4] = {};
	__u32 off;

	if (!p)
		return 1;
	off = p->off ? p->off : p->l4 + 20;
	if (off >= p->poff || bpf_skb_load_bytes(ctx, off, b, 1) || !b[0])
		return 1;
	if (b[0] == 1) {
		p->off = off + 1;
		return 0;
	}
	if (p->poff - off < 3 || bpf_skb_load_bytes(ctx, off, b, 3) || b[1] < 2)
		return 1;
	p->off = off + b[1];
	return b[0] == 30 && b[2] >> 4 == 1 ? 2 : 0;
}

static __always_inline int ep_joins_multipath(struct __sk_buff *skb, struct ep_pkt *p)
{
	int i, r = 0;

#pragma unroll
	for (i = 0; i < 40; i++) {
		r = ep_tcp_option(skb, p);
		if (r)
			break;
	}
	return r == 2;
}

static __always_inline void ep_tuple(struct ep_tuple *t, const struct ep_pkt *p)
{
	__builtin_memcpy(t->local_addr, p->local_addr, 16);
	__builtin_memcpy(t->remote_addr, p->remote_addr, 16);
	t->ports = (__u64)p->local_port << 16 | p->remote_port;
}

/* Starts the tracking of a ClientHello on a listener. The sockets of a strict cgroup have their
 * state from sock_ops. */
static __always_inline void ep_early(struct __sk_buff *skb, struct ep_pkt *p)
{
	__u64 cg = bpf_skb_cgroup_id(skb);
	struct epitaxy_conn *conn;
	struct ep_tuple t;
	__u32 zero = 0;

	if (bpf_map_lookup_elem(&cgroup_skip, &cg) || bpf_map_lookup_elem(&strict_cgroups, &cg))
		return;
	conn = bpf_map_lookup_elem(&zero_conn, &zero);
	if (!conn)
		return;
	ep_tuple(&t, p);
	bpf_map_update_elem(&early_conns, &t, conn, BPF_ANY);
	conn = bpf_map_lookup_elem(&early_conns, &t);
	if (!conn)
		return;
	conn->cgroup_id = cg;
	conn->start_ns = bpf_ktime_get_ns();
	conn->sh.need = 4;
	conn->transport = EPITAXY_TR_TCP_TLS;
	conn->role = EPITAXY_ROLE_SERVER;
	conn->early = 1;
	conn->state = EPITAXY_ST_HANDSHAKE;
	ep_conn_skb(skb, conn, p);
}

/* Moves the state of ep_early() to the new socket. When two packets race for the new socket, the kernel
 * runs the hook for one ClientHello on the listener and then on the socket. A ClientHello with another
 * sequence number is of a later connection between the same ports. */
static __always_inline struct epitaxy_conn *ep_adopt(struct bpf_sock *sk, const struct ep_pkt *p, int kind)
{
	struct epitaxy_conn *early, *conn = 0;
	struct ep_tuple t;

	ep_tuple(&t, p);
	early = bpf_map_lookup_elem(&early_conns, &t);
	if (!early)
		return 0;
	if (kind < EP_MATCH_TLS || early->dir[EPITAXY_DIR_C2S].isn == p->seq) {
		conn = bpf_sk_storage_get(&conn_store, sk, early, BPF_SK_STORAGE_GET_F_CREATE);
		if (!conn)
			conn = bpf_sk_storage_get(&conn_store, sk, 0, 0);
		if (!conn)
			ep_cnt(EPITAXY_CNT_STORAGE_CREATE_FAILED);
	}
	bpf_map_delete_elem(&early_conns, &t);
	return conn;
}

/* A packet on a listener. Returns the cgroup_skb verdict. The last packet of the TCP handshake
 * arrives here before the kernel creates the new socket, so the new socket gets the present value. */
static __always_inline int ep_listener(struct __sk_buff *skb, struct bpf_sock *sk, struct ep_pkt *p)
{
	__u64 cg = bpf_skb_cgroup_id(skb);
	struct epitaxy_strict *min = bpf_map_lookup_elem(&strict_cgroups, &cg);
	struct epitaxy_strict_sock *ss;

	if (!min || bpf_map_lookup_elem(&cgroup_skip, &cg)) {
		bpf_sk_storage_delete(&strict_socks, sk);
		return 1;
	}
	ss = bpf_sk_storage_get(&strict_socks, sk, 0, BPF_SK_STORAGE_GET_F_CREATE);
	if (!ss) {
		ep_cnt(EPITAXY_CNT_STORAGE_CREATE_FAILED);
		return 1;
	}
	ss->min = *min;
	ss->cgroup_id = cg;
	/* The server could send its ServerHello in parts over several connections, and the guard
	 * reads one. The first connection continues alone. */
	return !ep_joins_multipath(skb, p);
}

/* The guard cannot follow a segment that ep_parse() does not reach. The client selects the headers,
 * so a server that is, or can become, guarded does not get the segment. */
static __always_inline int ep_drop_unparsed(struct __sk_buff *skb, struct bpf_sock *sk)
{
	struct epitaxy_conn *conn = bpf_sk_storage_get(&conn_store, sk, 0, 0);
	__u64 cg;

	if (conn)
		return conn->guard != EPITAXY_GUARD_OFF;
	if (sk->state != BPF_TCP_LISTEN)
		return 0;
	cg = bpf_skb_cgroup_id(skb);
	return bpf_map_lookup_elem(&strict_cgroups, &cg) && !bpf_map_lookup_elem(&cgroup_skip, &cg);
}

static __always_inline int ep_skb(struct __sk_buff *skb, __u8 egress)
{
	struct epitaxy_conn *conn;
	struct bpf_tcp_sock *tp;
	struct bpf_sock *sk;
	struct ep_pkt p;
	__u8 proto = 0;
	__u64 cg;
	int verdict, lost;

	sk = skb->sk;
	if (!sk)
		return 1;
	sk = bpf_sk_fullsock(sk);
	if (!sk)
		return 1;
	if (sk->protocol == IPPROTO_TCP) {
		if (!bpf_sk_storage_get(&conn_store, sk, 0, 0) && ep_past_preamble(bpf_tcp_sock(sk)))
			return 1;
	} else if (sk->protocol != IPPROTO_UDP) {
		return 1;
	}
	__builtin_memset(&p, 0, sizeof(p));
	p.egress = egress;
	if (ep_parse(skb, &p, &proto))
		return egress || sk->protocol != IPPROTO_TCP || !ep_drop_unparsed(skb, sk);
	p.cookie = bpf_get_socket_cookie(skb);
	if (proto == IPPROTO_UDP) {
		cg = bpf_skb_cgroup_id(skb);
		if (!bpf_map_lookup_elem(&cgroup_skip, &cg))
			ep_quic(skb, &p, cg);
		return 1;
	}
	tp = bpf_tcp_sock(sk);
	if (!tp)
		return 1;
	/* Looked up again: a pointer from the branch above would be a plain 0 on the paths of
	 * other protocols, and the verifier also follows them past the test below. */
	conn = bpf_sk_storage_get(&conn_store, sk, 0, 0);
	if (!conn || !ep_ready(conn)) {
		int kind;

		if (sk->state == BPF_TCP_LISTEN) {
			if (egress)
				return 1;
			if (p.poff < p.len && ep_match(skb, &p) == EP_MATCH_TLS)
				ep_early(skb, &p);
			return ep_listener(skb, sk, &p);
		}
		if (p.poff >= p.len)
			return 1;
		/* The storage of a strict socket comes from sock_ops only: the first payload can arrive
		 * on another CPU before that, and it must neither select the protocol nor delete the storage. */
		lost = ep_head_lost(tp, &p);
		if ((lost || sk->state == BPF_TCP_SYN_RECV) && bpf_sk_storage_get(&strict_socks, sk, 0, 0))
			return 1;
		cg = bpf_skb_cgroup_id(skb);
		if (bpf_map_lookup_elem(&cgroup_skip, &cg))
			return 1;
		kind = ep_sent_before(tp, &p) ? EP_MATCH_NONE : ep_match(skb, &p);
		if (!lost) {
			conn = ep_adopt(sk, &p, kind);
			if (conn)
				goto tracked;
		}
		if (!lost && kind < EP_MATCH_TLS) {
			/* early_conns lost the entry. After a FIN of the client, the state is gone
			 * because the connection has its report. */
			if (egress && kind == EP_MATCH_SERVER_HELLO &&
			    (sk->state == BPF_TCP_ESTABLISHED || sk->state == BPF_TCP_SYN_RECV))
				ep_cnt(EPITAXY_CNT_MISSED_ON_LISTENER);
			return 1;
		}
		conn = bpf_sk_storage_get(&conn_store, sk, 0, BPF_SK_STORAGE_GET_F_CREATE);
		/* The create fails when the hook of the other direction was faster. */
		if (!conn)
			conn = bpf_sk_storage_get(&conn_store, sk, 0, 0);
		if (!conn) {
			ep_cnt(EPITAXY_CNT_STORAGE_CREATE_FAILED);
			return 1;
		}
		if (lost) {
			conn->cgroup_id = cg;
			conn->transport = EPITAXY_TR_TCP_TLS;
			conn->role = EPITAXY_ROLE_SERVER;
			p.mss = tp->mss_cache;
			p.head_lost = 1;
			ep_emit(conn, &p);
			/* The retransmission of the segment starts the normal tracking. */
			bpf_sk_storage_delete(&conn_store, sk);
			return 1;
		}
		ep_init(conn, &p, kind, cg, tp->snd_nxt);
	}
tracked:
	p.mss = tp->mss_cache;
	if (conn->guard && ep_head_lost(tp, &p)) {
		p.head_lost = 1;
		ep_emit(conn, &p);
		return 1;
	}
	verdict = ep_tcp_conn(skb, conn, &p);
	if (conn->event_pending && !ep_emit(conn, &p) && conn->state != EPITAXY_ST_BLOCKED)
		bpf_sk_storage_delete(&conn_store, sk);
	return verdict;
}

SEC("cgroup_skb/ingress")
int epitaxy_skb_ingress(struct __sk_buff *skb)
{
	return ep_skb(skb, 0);
}

SEC("cgroup_skb/egress")
int epitaxy_skb_egress(struct __sk_buff *skb)
{
	return ep_skb(skb, 1);
}

/* Two adjacent context words as one value, for the slot rule of struct ep_pkt. The context
 * allows only 4-byte loads, and volatile keeps clang from merging them. */
static __always_inline __u64 ep_pair(const volatile __u32 *w)
{
	__u64 lo = w[0];

	return lo | (__u64)w[1] << 32;
}

static __always_inline void ep_sockops_pkt(struct bpf_sock_ops *skops, struct ep_pkt *p)
{
	p->cookie = bpf_get_socket_cookie(skops);
	p->mss = skops->mss_cache;
	p->local_port = (__u16)skops->local_port;
	p->remote_port = (__u16)bpf_ntohl(skops->remote_port);
	if (skops->family == AF_INET6) {
		__u64 *l = (__u64 *)p->local_addr, *r = (__u64 *)p->remote_addr;

		p->family = AF_INET6;
		l[0] = ep_pair(&skops->local_ip6[0]);
		l[1] = ep_pair(&skops->local_ip6[2]);
		r[0] = ep_pair(&skops->remote_ip6[0]);
		r[1] = ep_pair(&skops->remote_ip6[2]);
	} else {
		p->family = AF_INET;
		*(__u32 *)p->local_addr = skops->local_ip4;
		*(__u32 *)p->remote_addr = skops->remote_ip4;
	}
}

static __always_inline void ep_established(struct bpf_sock_ops *skops)
{
	struct epitaxy_strict_sock *ss;
	struct epitaxy_conn *conn;
	struct bpf_sock *sk = skops->sk;

	if (!sk)
		return;
	ss = bpf_sk_storage_get(&strict_socks, sk, 0, 0);
	if (!ss)
		return;
	conn = bpf_sk_storage_get(&conn_store, sk, 0, BPF_SK_STORAGE_GET_F_CREATE);
	if (!conn) {
		ep_cnt(EPITAXY_CNT_STORAGE_CREATE_FAILED);
		return;
	}
	ep_guard_open(conn, &ss->min, ss->cgroup_id, skops->snd_nxt);
}

SEC("sockops")
int epitaxy_sockops(struct bpf_sock_ops *skops)
{
	struct epitaxy_conn *conn;
	struct ep_pkt p = {};
	struct bpf_sock *sk;
	int one_ms = 1;
	__u32 segs;

	switch (skops->op) {
	case BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB:
		ep_established(skops);
		/* fallthrough */
	case BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB:
		if (bpf_sock_ops_cb_flags_set(skops, skops->bpf_sock_ops_cb_flags |
							     BPF_SOCK_OPS_STATE_CB_FLAG |
							     BPF_SOCK_OPS_RETRANS_CB_FLAG))
			ep_cnt(EPITAXY_CNT_CB_FLAGS_FAILED);
		return 1;
	case BPF_SOCK_OPS_RETRANS_CB:
	case BPF_SOCK_OPS_STATE_CB:
		break;
	default:
		return 1;
	}
	sk = skops->sk;
	if (!sk)
		return 1;
	conn = bpf_sk_storage_get(&conn_store, sk, 0, 0);
	if (!conn)
		return 1;
	if (skops->op == BPF_SOCK_OPS_RETRANS_CB) {
		if (conn->state == EPITAXY_ST_BLOCKED) {
			bpf_setsockopt(skops, SOL_TCP, TCP_USER_TIMEOUT, &one_ms, sizeof(one_ms));
		} else if (conn->outcome == EPITAXY_OUT_PENDING) {
			segs = conn->retrans_segs + skops->args[1];
			conn->retrans_segs = segs > 0xffff ? 0xffff : (__u16)segs;
		}
	} else if (skops->args[0] == BPF_TCP_ESTABLISHED && !conn->close_kind &&
		   conn->state != EPITAXY_ST_BLOCKED) {
		switch (skops->args[1]) {
		case BPF_TCP_CLOSE_WAIT:
			conn->close_kind = EPITAXY_CLOSE_PEER_FIN;
			break;
		case BPF_TCP_FIN_WAIT1:
			conn->close_kind = EPITAXY_CLOSE_LOCAL;
			break;
		default:
			conn->close_kind = EPITAXY_CLOSE_RESET;
		}
		if (!conn->guard)
			ep_close(conn);
	}
	/* A server can still send its ServerHello and data after a FIN, so the guard stays to the end. */
	if (skops->op == BPF_SOCK_OPS_STATE_CB && skops->args[1] == BPF_TCP_CLOSE &&
	    conn->state != EPITAXY_ST_BLOCKED)
		ep_close(conn);
	ep_sockops_pkt(skops, &p);
	if (conn->event_pending && !ep_emit(conn, &p) && conn->state != EPITAXY_ST_BLOCKED)
		bpf_sk_storage_delete(&conn_store, sk);
	if (skops->op == BPF_SOCK_OPS_STATE_CB && skops->args[1] == BPF_TCP_CLOSE)
		bpf_sk_storage_delete(&conn_store, sk);
	return 1;
}
