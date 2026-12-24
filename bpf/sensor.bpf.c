// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/*
 * Valence handshake, QUIC and abort sensor.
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

#define VALENCE_QUIC_MAX_INIT 8
#define VALENCE_QUIC_COPY 1500
#define VL_QUIC_DGRAMS_PER_SKB 4
#define VL_QUIC_V2 0x6b3343cf
/* A wakeup is an interrupt on this CPU, and in a virtual machine it can cost more than 30 us.
 * At this size, the poll of user space is first up to thousands of handshakes per second. */
#define VL_WAKE_BYTES (2 << 20)
#define VL_IP6_EXT_MAX 4
/* A TCP socket without state that has received, or sent and had acknowledged,
 * more than this many bytes is not inspected again. STARTTLS preambles
 * (PostgreSQL, MySQL, SMTP, IMAP, XMPP, LDAP) stay far below it. */
#define VALENCE_PREAMBLE_MAX 16384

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
	__type(value, struct valence_conn);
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
	__uint(max_entries, VALENCE_CNT_MAX);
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
	__type(value, struct valence_strict);
} strict_cgroups SEC(".maps");

/* On each listener of a strict cgroup. The kernel copies the value to the sockets that the
 * listener accepts, which tells sock_ops that a new server socket is strict: a sock_ops program
 * cannot read the cgroup of its socket. */
struct {
	__uint(type, BPF_MAP_TYPE_SK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC | BPF_F_CLONE);
	__type(key, int);
	__type(value, struct valence_strict_sock);
} strict_socks SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, struct valence_quic_key);
	__type(value, struct valence_quic_flow);
} quic_flows SEC(".maps");

/* The ports are one word: before kernel 6.9 a store of 2 bytes into a stack slot that held a pointer
 * is an error without CAP_PERFMON. */
struct vl_tuple { __u8 local_addr[16], remote_addr[16]; __u64 ports; };

/* Connections whose ClientHello arrived on the listener, until a packet of the new socket takes the
 * state. The server defers its accept, the client uses TCP Fast Open, or the last packet of the
 * TCP handshake was lost. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 8192);
	__type(key, struct vl_tuple);
	__type(value, struct valence_conn);
} early_conns SEC(".maps");

/* Always zero: the first value of an entry in early_conns is too large for the stack. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct valence_conn);
} zero_conn SEC(".maps");

typedef struct __sk_buff *vl_ctx_t;
#define VL_GLOBAL __attribute__((noinline))
#define vl_load(ctx, off, to, n) bpf_skb_load_bytes(ctx, off, to, n)
#define vl_now() bpf_ktime_get_ns()
/* Bounds a 64-bit value with the tests and the moves on one register. From C,
 * clang tests a 32-bit copy of the value, and the 5.15 verifier carries neither
 * those bounds nor a "!= 0" test to the register that the access or helper uses.
 * VL_CLAMP bounds to [1, max]. */
#define VL_CLAMP(v, max)                                                                     \
	asm volatile("if %[n] > 0 goto +1; %[n] = 1; if %[n] <= %[m] goto +1; %[n] = %[m]" \
		     : [n] "+r"(v)                                                           \
		     : [m] "i"(max))

/* The object builds for BPF v2, so that no 32-bit register spill shares a stack slot. Clang
 * then has no 32-bit atomics, so this is "w2 = atomic_fetch_or((u32 *)(r1 + 0), w2)" (Linux
 * 5.12) in its little-endian encoding. */
_Static_assert(__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__, "vl_fetch_or encoding");
static __always_inline __u32 vl_fetch_or(__u32 *p, __u32 v)
{
	register __u32 *r1 asm("r1") = p;
	register __u64 r2 asm("r2") = v;

	asm volatile(".8byte 0x00000041000021c3" : "+r"(r2) : "r"(r1) : "memory");
	return (__u32)r2;
}
#define vl_fetch_or vl_fetch_or

/* In assembly, because clang turns the C form into a variable offset. */
#define VL_ADVANCE(b, i, k, n)                                       \
	asm volatile("if %[r] <= %[m] goto +1; %[p] += %[s]"         \
		     : [p] "+r"(b)                                   \
		     : [r] "r"((__u64)(i)), [m] "i"(k), [s] "i"(n))

static __always_inline void vl_cnt(__u32 idx)
{
	__u64 *v = bpf_map_lookup_elem(&counters, &idx);

	/* Another run on this CPU can come between a load and a store. */
	if (v)
		__sync_fetch_and_add(v, 1);
}

/* Returns 0 and the class when the registry knows the codepoint. */
static __always_inline int vl_group_class(__u16 cp, __u8 *cls)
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
enum vl_abi { VL_ABI_VERSION = VALENCE_ABI_VERSION };

struct vl_btf_enums {
	enum vl_abi abi;
	enum valence_event_kind kind;
	enum valence_outcome outcome;
	enum valence_transport transport;
	enum valence_role role;
	enum valence_dir dir;
	enum valence_close close;
	enum valence_quic_pkt quic_pkt;
	enum valence_counter counter;
	enum valence_flag flag;
	enum valence_chunk_flag chunk_flag;
	enum valence_conn_state state;
};

__attribute__((noinline)) int vl_btf_anchor(struct valence_conn_summary *a, struct valence_capture_chunk *b,
					    struct valence_quic_dgram *c, struct vl_btf_enums *e)
{
	return a && b && c && e;
}

static __always_inline __u64 vl_wake(void *rb)
{
	return bpf_ringbuf_query(rb, BPF_RB_AVAIL_DATA) > VL_WAKE_BYTES ? BPF_RB_FORCE_WAKEUP
									 : BPF_RB_NO_WAKEUP;
}

static __always_inline void vl_hdr(struct valence_hdr *h, __u16 kind, __u32 len)
{
	h->kind = kind;
	h->abi_version = VALENCE_ABI_VERSION;
	h->len = len;
}

/* Direction 0 of an SSH connection is what the local socket sends. A strict server socket has its
 * role before the protocol is known, so its directions are the other way round. */
static __always_inline int vl_swapped(const struct valence_conn *conn)
{
	return conn->transport == VALENCE_TR_SSH && conn->role == VALENCE_ROLE_SERVER;
}

static __always_inline __u32 vl_dir_bytes(const struct valence_dir_cursor *c)
{
	return c->flags & VALENCE_CUR_SYNCED ? c->next_seq - c->isn : 0;
}

/* The identity of a connection in the records. On a listener, the cookie is not the one of the
 * socket that the kernel makes later, so such a connection has one from its first segment. */
static __always_inline __u64 vl_cookie(const struct valence_conn *conn, const struct vl_pkt *p)
{
	return conn->early ? 1ULL << 63 | (__u64)p->remote_port << 32 | conn->dir[VALENCE_DIR_C2S].isn
			   : p->cookie;
}

/* Writes the pending summary. Returns 0 when it is in the ring buffer. */
VL_GLOBAL int vl_emit(struct valence_conn *conn, struct vl_pkt *p)
{
	struct valence_conn_summary *s;
	__u32 c2s, s2c;

	if (!conn || !p || !conn->event_pending)
		return 1;
	s = bpf_ringbuf_reserve(&events, sizeof(*s), 0);
	if (!s) {
		vl_cnt(VALENCE_CNT_RB_DROP_EVENTS);
		return 1;
	}
	/* The hooks of both directions can see the pending event at once. The claim comes after the
	 * reservation, so a full ring buffer leaves the event for the next hook. */
	if (!conn->head_lost && vl_fetch_or(&conn->flags, VALENCE_F_EMITTED) & VALENCE_F_EMITTED) {
		bpf_ringbuf_discard(s, BPF_RB_NO_WAKEUP);
		return 1;
	}
	vl_hdr(&s->hdr, VALENCE_EV_CONN_SUMMARY, sizeof(*s));
	s->sock_cookie = vl_cookie(conn, p);
	s->cgroup_id = conn->cgroup_id;
	s->start_ns = conn->start_ns;
	s->outcome_ns = conn->outcome_ns;
	__builtin_memcpy(s->local_addr, p->local_addr, 16);
	__builtin_memcpy(s->remote_addr, p->remote_addr, 16);
	c2s = vl_dir_bytes(&conn->dir[VALENCE_DIR_C2S]);
	s2c = vl_dir_bytes(&conn->dir[VALENCE_DIR_S2C]);
	s->bytes_c2s = vl_swapped(conn) ? s2c : c2s;
	s->bytes_s2c = vl_swapped(conn) ? c2s : s2c;
	s->flags = conn->head_lost ? VALENCE_F_HEAD_LOST : conn->flags & ~VALENCE_F_EMITTED;
	s->mss_cache = p->mss;
	s->local_port = p->local_port;
	s->remote_port = p->remote_port;
	s->tls_version = conn->tls_version;
	s->cipher_suite = conn->cipher_suite;
	s->selected_group = conn->selected_group;
	s->retrans_segs = conn->head_lost ? 1 : conn->retrans_segs;
	s->family = p->family;
	s->transport = conn->transport;
	s->role = conn->transport == VALENCE_TR_SSH ? VALENCE_ROLE_UNKNOWN : conn->role;
	s->outcome = conn->head_lost ? VALENCE_OUT_UNKNOWN : conn->outcome;
	s->group_class = conn->group_class;
	s->alert_desc = conn->alert_desc;
	s->alert_from = conn->alert_from;
	s->hrr_count = conn->hrr_count;
	s->close_kind = conn->close_kind;
	__builtin_memset(s->_pad, 0, sizeof(s->_pad));
	bpf_ringbuf_submit(s, vl_wake(&events));
	conn->event_pending = 0;
	return 0;
}

/* Copies the bytes from cur to at most lim into one chunk record. The upper half of lim
 * holds the flags of the chunk that reaches it. Returns the bytes copied, 0 on a failed
 * load and -1 when the ring buffer is full. A global function for the reason of vl_quic_dgram(). */
VL_GLOBAL int vl_chunk(vl_ctx_t ctx, struct valence_conn *conn, struct vl_pkt *p, __u32 cur, __u64 lim)
{
	struct valence_capture_chunk *ch;
	__u64 n = (__u32)lim - cur;

	if (!conn || !p)
		return 0;
	ch = bpf_ringbuf_reserve(&capture, sizeof(*ch), 0);
	if (!ch)
		return -1;
	VL_CLAMP(n, VALENCE_CHUNK_MAX);
	if (bpf_skb_load_bytes(ctx, p->poff + (cur - p->seq), ch->data, n)) {
		bpf_ringbuf_discard(ch, 0);
		return 0;
	}
	vl_hdr(&ch->hdr, VALENCE_EV_CAPTURE_CHUNK, sizeof(*ch));
	ch->sock_cookie = vl_cookie(conn, p);
	ch->stream_off = cur - vl_dir(conn, p->dir & 1)->isn;
	ch->data_len = (__u16)n;
	ch->dir = vl_swapped(conn) ? !(p->dir & 1) : p->dir & 1;
	ch->flags = cur + (__u32)n == (__u32)lim ? (__u8)(lim >> 32) : 0;
	ch->cgroup_id = conn->cgroup_id;
	bpf_ringbuf_submit(ch, vl_wake(&capture));
	return (int)n;
}

/* Copies plaintext handshake bytes of this skb. Runs after the cursor. */
VL_GLOBAL int vl_capture(vl_ctx_t ctx, struct valence_conn *conn, struct vl_pkt *p)
{
	struct valence_dir_cursor *c;
	__u32 cap, start, lim, cur, k;
	int final = 0, trunc = 0, n;
	__u64 flags;

	if (!conn || !p)
		return 0;
	c = vl_dir(conn, p->dir & 1);
	if (!(c->flags & VALENCE_CUR_SYNCED) || (c->flags & VALENCE_CUR_CAP_DONE))
		return 0;
	cap = conn->transport == VALENCE_TR_SSH ? VALENCE_CAP_SSH
		: (p->dir & 1) == VALENCE_DIR_C2S ? VALENCE_CAP_C2S
						  : VALENCE_CAP_S2C;
	start = c->isn + c->cap_off;
	lim = p->end;
	/* Only contiguous bytes: a hole ends the capture of this direction. */
	if ((__s32)(p->seq - start) > 0) {
		c->flags |= VALENCE_CUR_CAP_DONE;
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
	flags = trunc ? VALENCE_CHUNK_LAST | VALENCE_CHUNK_TRUNCATED : final ? VALENCE_CHUNK_LAST : 0;
	cur = start;
#pragma unroll
	for (k = 0; k < VALENCE_CHUNKS_PER_SKB && (__s32)(lim - cur) > 0; k++) {
		n = vl_chunk(ctx, conn, p, cur, flags << 32 | lim);
		if (n < 0) {
			vl_cnt(VALENCE_CNT_RB_DROP_CAPTURE);
			vl_set(conn, VALENCE_F_CAPTURE_TRUNC);
			c->flags |= VALENCE_CUR_CAP_DONE;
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
		c->flags |= VALENCE_CUR_CAP_DONE;
	if (trunc) {
		vl_set(conn, VALENCE_F_CAPTURE_TRUNC);
		vl_cnt(VALENCE_CNT_CAPTURE_TRUNCATED);
	}
	return 0;
}

/* Cursor, capture and the SSH cap rule for one skb of a tracked socket. */
VL_GLOBAL int vl_conn_skb(vl_ctx_t ctx, struct valence_conn *conn, struct vl_pkt *p)
{
	/* A direction synchronizes on its first payload, so skbs without payload skip the cursor. */
	if (!conn || !p || conn->state == VALENCE_ST_BLOCKED || p->poff >= p->len)
		return 0;
	vl_cursor(ctx, conn, p);
	vl_capture(ctx, conn, p);
	if (conn->transport == VALENCE_TR_SSH) {
		/* The hooks of both directions can run at once. The atomic is a full barrier: at
		 * least one of them sees that the other direction is done too. */
		vl_set(conn, 0);
		if (!conn->guard && (conn->dir[0].flags & conn->dir[1].flags & VALENCE_CUR_CAP_DONE))
			vl_decide(conn, VALENCE_OUT_UNKNOWN, 0, 0);
	}
	return 0;
}

/* Port, family and padding go in one store, for the slot rule of struct vl_pkt. */
static __always_inline void vl_quic_key(struct valence_quic_key *key, const struct vl_pkt *p)
{
	__u64 *k = (__u64 *)key;

	_Static_assert(offsetof(struct valence_quic_key, peer_port) == 24 &&
		       offsetof(struct valence_quic_key, family) == 26, "key layout");
	k[0] = p->cookie;
	__builtin_memcpy(&k[1], p->remote_addr, 16);
	k[3] = p->remote_port | (__u64)p->family << 16;
}

static __always_inline void vl_quic_emit(vl_ctx_t ctx, struct vl_pkt *p, const struct valence_quic_key *key,
					 __u32 off, __u32 dlen, __u32 version, __u8 type, __u64 cg)
{
	struct valence_quic_dgram *q;
	__u64 n;

	q = bpf_ringbuf_reserve(&quic, sizeof(*q), 0);
	if (!q) {
		vl_cnt(VALENCE_CNT_RB_DROP_QUIC);
		return;
	}
	n = 0;
	if (type != VALENCE_QUIC_SHORT) {
		/* A long header datagram has at least 5 bytes. */
		n = dlen;
		VL_CLAMP(n, VALENCE_QUIC_COPY);
		if (bpf_skb_load_bytes(ctx, off, q->data, n)) {
			bpf_ringbuf_discard(q, 0);
			return;
		}
	}
	vl_hdr(&q->hdr, VALENCE_EV_QUIC_DGRAM, sizeof(*q));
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
	q->_pad[0] = q->_pad[1] = 0;
	bpf_ringbuf_submit(q, vl_wake(&quic));
}

static __always_inline int vl_quic_type(__u32 version, __u8 b0)
{
	__u8 t = (b0 & 0x30) >> 4;

	if (!version)
		return VALENCE_QUIC_VN;
	if (version == 1)
		return t == 0 ? VALENCE_QUIC_INITIAL : t == 3 ? VALENCE_QUIC_RETRY : -1;
	if (version == VL_QUIC_V2)
		return t == 1 ? VALENCE_QUIC_INITIAL : t == 0 ? VALENCE_QUIC_RETRY : -1;
	return -1;
}

/* Samples the datagram of dlen bytes at off. A global function: without CAP_PERFMON
 * the verifier cannot prune the paths of a loop over this body and rejects the program. */
VL_GLOBAL int vl_quic_dgram(vl_ctx_t ctx, struct vl_pkt *p, __u64 cg, __u32 off, __u32 dlen)
{
	struct valence_quic_flow init = {}, *fl;
	struct valence_quic_key key = {};
	__u32 version;
	__u8 b0, dir;
	int type;

	if (!p || bpf_skb_load_bytes(ctx, off, &b0, 1))
		return 0;
	dir = p->egress & 1;
	vl_quic_key(&key, p);
	fl = bpf_map_lookup_elem(&quic_flows, &key);
	if (!(b0 & 0x80)) {
		if (fl && !fl->done[dir]) {
			fl->done[dir] = 1;
			vl_quic_emit(ctx, p, &key, off, dlen, 0, VALENCE_QUIC_SHORT, cg);
		}
		return 0;
	}
	if (dlen < 5 || bpf_skb_load_bytes(ctx, off + 1, &version, 4))
		return 0;
	version = bpf_ntohl(version);
	type = vl_quic_type(version, b0);
	if (type < 0)
		return 0;
	if (!fl) {
		if (type != VALENCE_QUIC_INITIAL)
			return 0;
		init.first_ns = bpf_ktime_get_ns();
		bpf_map_update_elem(&quic_flows, &key, &init, BPF_NOEXIST);
		fl = bpf_map_lookup_elem(&quic_flows, &key);
		if (!fl)
			return 0;
	}
	if (fl->done[dir] || fl->n_init[dir] >= VALENCE_QUIC_MAX_INIT)
		return 0;
	fl->n_init[dir]++;
	if (type == VALENCE_QUIC_RETRY)
		fl->retry_seen = 1;
	else if (type == VALENCE_QUIC_VN)
		fl->vn_seen = 1;
	vl_quic_emit(ctx, p, &key, off, dlen, version, (__u8)type, cg);
	return 0;
}

/* QUIC per-flow sampling. Splits GSO and GRO skbs into datagrams. */
static __always_inline void vl_quic(struct __sk_buff *skb, struct vl_pkt *p, __u64 cg)
{
	__u32 off = p->poff, len = p->len, seg, k;

	if (off >= len)
		return;
	seg = len - off;
	if (skb->gso_segs > 1 && skb->gso_size && skb->gso_size < seg)
		seg = skb->gso_size;
#pragma unroll
	for (k = 0; k < VL_QUIC_DGRAMS_PER_SKB && off < len; k++, off += seg)
		vl_quic_dgram(skb, p, cg, off, vl_min(seg, len - off));
}

static __always_inline void vl_addrs(struct vl_pkt *p, const __u8 *src, const __u8 *dst, __u32 n)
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
static __always_inline int vl_parse(struct __sk_buff *skb, struct vl_pkt *p, __u8 *proto)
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
		vl_addrs(p, &b[12], &b[16], 4);
	} else if (skb->protocol == bpf_htons(ETH_P_IPV6)) {
		__u8 nh;
		int i;

		if (bpf_skb_load_bytes(skb, 0, b, 40))
			return -1;
		p->family = AF_INET6;
		vl_addrs(p, &b[8], &b[24], 16);
		nh = b[6];
		l4 = 40;
#pragma unroll
		for (i = 0; i < VL_IP6_EXT_MAX; i++) {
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
				vl_cnt(VALENCE_CNT_IPV6_EXT_SKIPPED);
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

/* The kinds from VL_MATCH_TLS on start a connection. */
enum { VL_MATCH_NONE, VL_MATCH_SERVER_HELLO, VL_MATCH_TLS, VL_MATCH_SSH };

static __always_inline int vl_match(struct __sk_buff *skb, const struct vl_pkt *p)
{
	__u32 plen = p->len - p->poff;
	__u8 b[8] = {};

	if (plen >= 8) {
		if (bpf_skb_load_bytes(skb, p->poff, b, 8))
			return VL_MATCH_NONE;
	} else if (plen < 6 || bpf_skb_load_bytes(skb, p->poff, b, 6)) {
		return VL_MATCH_NONE;
	}
	if (b[0] == 0x16 && b[1] == 3 && b[2] <= 4 && (b[5] == 1 || b[5] == 2)) {
		__u16 rlen = (__u16)(b[3] << 8 | b[4]);

		if (rlen < 1 || rlen > 16384)
			return VL_MATCH_NONE;
		return b[5] == 1 ? VL_MATCH_TLS : VL_MATCH_SERVER_HELLO;
	}
	if (b[0] == 'S' && b[1] == 'S' && b[2] == 'H' && b[3] == '-' && b[4] == '2' && b[5] == '.' &&
	    b[6] == '0' && b[7] == '-')
		return VL_MATCH_SSH;
	return VL_MATCH_NONE;
}

/* Sets the fields of new storage and then publishes it with a state. Both ends of SSH speak
 * first, so the hooks of both directions can do this at the same time, with the same values. */
static __always_inline void vl_init(struct valence_conn *conn, const struct vl_pkt *p, int kind, __u64 cg,
				    __u32 snd_nxt)
{
	struct valence_strict *st;

	conn->cgroup_id = cg;
	conn->start_ns = bpf_ktime_get_ns();
	conn->sh.need = 4;
	if (kind == VL_MATCH_SSH) {
		/* SSH has no role in the kernel: direction 0 is what the local socket sends. */
		conn->transport = VALENCE_TR_SSH;
		conn->role = VALENCE_ROLE_CLIENT;
	} else {
		conn->transport = VALENCE_TR_TCP_TLS;
		conn->role = p->egress ? VALENCE_ROLE_CLIENT : VALENCE_ROLE_SERVER;
		st = bpf_map_lookup_elem(&strict_cgroups, &cg);
		if (st && !p->egress)
			vl_guard_start(conn, st, snd_nxt);
	}
	vl_set(conn, 0); /* full barrier, pairs with vl_ready() */
	conn->state = VALENCE_ST_HANDSHAKE;
}

/* False for storage that the hook of the other direction creates right now. */
static __always_inline int vl_ready(struct valence_conn *conn)
{
	int ready = conn->state != 0;

	vl_set(conn, 0); /* full barrier, pairs with vl_init() */
	return ready;
}

/* Storage of a new strict server socket. It exists before the first payload in both directions,
 * so the start of the ServerHello does not depend on what arrives from the client. */
static __always_inline void vl_guard_open(struct valence_conn *conn, const struct valence_strict *min, __u64 cg,
					  __u32 snd_nxt)
{
	conn->cgroup_id = cg;
	conn->start_ns = bpf_ktime_get_ns();
	conn->sh.need = 4;
	conn->transport = VALENCE_TR_TCP_TLS;
	conn->role = VALENCE_ROLE_SERVER;
	vl_guard_start(conn, min, snd_nxt);
	vl_set(conn, 0); /* full barrier, pairs with vl_ready() */
	conn->state = VALENCE_ST_HANDSHAKE;
}

/* Selects the segments of a guarded socket for the cursors. Returns 0 for client bytes before a
 * ClientHello or an SSH banner. */
VL_GLOBAL int vl_guard_skb(vl_ctx_t skb, struct valence_conn *conn, struct vl_pkt *p)
{
	struct valence_dir_cursor *s2c;
	int kind;

	if (!conn || !p)
		return 0;
	s2c = &conn->dir[VALENCE_DIR_S2C];
	if (p->egress) {
		/* Only as the first bytes: later, a server can repeat text of the client. */
		if (!(s2c->flags & VALENCE_CUR_SYNCED) && p->seq == s2c->isn && s2c->next_seq == s2c->isn &&
		    vl_match(skb, p) == VL_MATCH_SSH) {
			conn->transport = VALENCE_TR_SSH;
			conn->guard = VALENCE_GUARD_OFF;
		}
		return 1;
	}
	if (conn->dir[VALENCE_DIR_C2S].flags & VALENCE_CUR_SYNCED)
		return 1;
	kind = vl_match(skb, p);
	if (kind < VL_MATCH_TLS)
		return 0;
	if (kind == VL_MATCH_SSH && conn->guard == VALENCE_GUARD_SEARCH)
		conn->transport = VALENCE_TR_SSH;
	conn->start_ns = bpf_ktime_get_ns();
	return 1;
}

/* Shared by the production programs and the test wrapper. Returns the cgroup_skb verdict. */
static __always_inline int vl_tcp_conn(struct __sk_buff *skb, struct valence_conn *conn, struct vl_pkt *p)
{
	p->dir = p->egress == (conn->role == VALENCE_ROLE_CLIENT) ? VALENCE_DIR_C2S : VALENCE_DIR_S2C;
	if (conn->guard && conn->state != VALENCE_ST_BLOCKED && p->poff < p->len && !vl_guard_skb(skb, conn, p))
		return 1;
	vl_conn_skb(skb, conn, p);
	return p->egress || conn->state != VALENCE_ST_BLOCKED;
}

/* Returns 1 when a TCP socket without state cannot be at its first ClientHello
 * or SSH banner any more. Bulk traffic takes this exit before any packet load. */
static __always_inline int vl_past_preamble(struct bpf_tcp_sock *tp)
{
	return tp && (tp->bytes_received > VALENCE_PREAMBLE_MAX || tp->bytes_acked > VALENCE_PREAMBLE_MAX);
}

/* The socket received or sent the first byte of the segment before. A late copy of the ClientHello can
 * arrive, or leave, after the report of its connection. */
static __always_inline int vl_sent_before(const struct bpf_tcp_sock *tp, const struct vl_pkt *p)
{
	__u32 next = tp->rcv_nxt;

	/* The barrier keeps clang from one load at a selected, so variable, offset. */
	VL_BARRIER(next);
	if (p->egress)
		next = tp->snd_nxt;
	return (__s32)(p->seq - next) < 0;
}

/* The first data segment that arrives on a server socket is not the first of the stream. On a path
 * that drops large packets without an ICMP error, this is all that a server sees of a client whose
 * ClientHello needs two segments. */
static __always_inline int vl_head_lost(const struct bpf_tcp_sock *tp, const struct vl_pkt *p)
{
	return !p->egress && p->poff < p->len && !tp->data_segs_in && (__s32)(p->seq - tp->rcv_nxt) > 0;
}

/* The retransmission of the first segment starts the normal tracking. */
static __always_inline void vl_emit_head_lost(struct valence_conn *conn, struct vl_pkt *p)
{
	conn->head_lost = 1;
	conn->event_pending = 1;
	vl_emit(conn, p);
	conn->event_pending = 0;
	conn->head_lost = 0;
}

/* Reads the TCP option at p->off, or the first one. Returns 0 when options follow, 1 at the end and
 * 2 for a request to add this connection to a Multipath TCP connection (RFC 8684, section 3.2). */
VL_GLOBAL int vl_tcp_option(vl_ctx_t ctx, struct vl_pkt *p)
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

static __always_inline int vl_joins_multipath(struct __sk_buff *skb, struct vl_pkt *p)
{
	int i, r = 0;

#pragma unroll
	for (i = 0; i < 40; i++) {
		r = vl_tcp_option(skb, p);
		if (r)
			break;
	}
	return r == 2;
}

static __always_inline void vl_tuple(struct vl_tuple *t, const struct vl_pkt *p)
{
	__builtin_memcpy(t->local_addr, p->local_addr, 16);
	__builtin_memcpy(t->remote_addr, p->remote_addr, 16);
	t->ports = (__u64)p->local_port << 16 | p->remote_port;
}

/* Starts the tracking of a ClientHello on a listener. The sockets of a strict cgroup have their
 * state from sock_ops. */
static __always_inline void vl_early(struct __sk_buff *skb, struct vl_pkt *p)
{
	__u64 cg = bpf_skb_cgroup_id(skb);
	struct valence_conn *conn;
	struct vl_tuple t;
	__u32 zero = 0;

	if (bpf_map_lookup_elem(&cgroup_skip, &cg) || bpf_map_lookup_elem(&strict_cgroups, &cg))
		return;
	conn = bpf_map_lookup_elem(&zero_conn, &zero);
	if (!conn)
		return;
	vl_tuple(&t, p);
	bpf_map_update_elem(&early_conns, &t, conn, BPF_ANY);
	conn = bpf_map_lookup_elem(&early_conns, &t);
	if (!conn)
		return;
	conn->cgroup_id = cg;
	conn->start_ns = bpf_ktime_get_ns();
	conn->sh.need = 4;
	conn->transport = VALENCE_TR_TCP_TLS;
	conn->role = VALENCE_ROLE_SERVER;
	conn->early = 1;
	conn->state = VALENCE_ST_HANDSHAKE;
	vl_conn_skb(skb, conn, p);
}

/* Moves the state of vl_early() to the new socket. When two packets race for the new socket, the kernel
 * runs the hook for one ClientHello on the listener and then on the socket. A ClientHello with another
 * sequence number is of a later connection between the same ports. */
static __always_inline struct valence_conn *vl_adopt(struct bpf_sock *sk, const struct vl_pkt *p, int kind)
{
	struct valence_conn *early, *conn = 0;
	struct vl_tuple t;

	vl_tuple(&t, p);
	early = bpf_map_lookup_elem(&early_conns, &t);
	if (!early)
		return 0;
	if (kind < VL_MATCH_TLS || early->dir[VALENCE_DIR_C2S].isn == p->seq) {
		conn = bpf_sk_storage_get(&conn_store, sk, early, BPF_SK_STORAGE_GET_F_CREATE);
		if (!conn)
			conn = bpf_sk_storage_get(&conn_store, sk, 0, 0);
		if (!conn)
			vl_cnt(VALENCE_CNT_STORAGE_CREATE_FAILED);
	}
	bpf_map_delete_elem(&early_conns, &t);
	return conn;
}

/* A packet on a listener. Returns the cgroup_skb verdict. The last packet of the TCP handshake
 * arrives here before the kernel creates the new socket, so the new socket gets the present value. */
static __always_inline int vl_listener(struct __sk_buff *skb, struct bpf_sock *sk, struct vl_pkt *p)
{
	__u64 cg = bpf_skb_cgroup_id(skb);
	struct valence_strict *min = bpf_map_lookup_elem(&strict_cgroups, &cg);
	struct valence_strict_sock *ss;

	if (!min || bpf_map_lookup_elem(&cgroup_skip, &cg)) {
		bpf_sk_storage_delete(&strict_socks, sk);
		return 1;
	}
	ss = bpf_sk_storage_get(&strict_socks, sk, 0, BPF_SK_STORAGE_GET_F_CREATE);
	if (!ss) {
		vl_cnt(VALENCE_CNT_STORAGE_CREATE_FAILED);
		return 1;
	}
	ss->min = *min;
	ss->cgroup_id = cg;
	/* The server could send its ServerHello in parts over several connections, and the guard
	 * reads one. The first connection continues alone. */
	return !vl_joins_multipath(skb, p);
}

static __always_inline int vl_skb(struct __sk_buff *skb, __u8 egress)
{
	struct valence_conn *conn;
	struct bpf_tcp_sock *tp;
	struct bpf_sock *sk;
	struct vl_pkt p;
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
		if (!bpf_sk_storage_get(&conn_store, sk, 0, 0) && vl_past_preamble(bpf_tcp_sock(sk)))
			return 1;
	} else if (sk->protocol != IPPROTO_UDP) {
		return 1;
	}
	__builtin_memset(&p, 0, sizeof(p));
	p.egress = egress;
	if (vl_parse(skb, &p, &proto))
		return 1;
	p.cookie = bpf_get_socket_cookie(skb);
	if (proto == IPPROTO_UDP) {
		cg = bpf_skb_cgroup_id(skb);
		if (!bpf_map_lookup_elem(&cgroup_skip, &cg))
			vl_quic(skb, &p, cg);
		return 1;
	}
	tp = bpf_tcp_sock(sk);
	if (!tp)
		return 1;
	/* Looked up again: a pointer from the branch above would be a plain 0 on the paths of
	 * other protocols, and the verifier also follows them past the test below. */
	conn = bpf_sk_storage_get(&conn_store, sk, 0, 0);
	if (!conn || !vl_ready(conn)) {
		int kind;

		if (sk->state == BPF_TCP_LISTEN) {
			if (egress)
				return 1;
			if (p.poff < p.len && vl_match(skb, &p) == VL_MATCH_TLS)
				vl_early(skb, &p);
			return vl_listener(skb, sk, &p);
		}
		if (p.poff >= p.len)
			return 1;
		/* The storage of a strict socket comes from sock_ops only: the first payload can arrive
		 * on another CPU before that, and it must not select the protocol. */
		if (sk->state == BPF_TCP_SYN_RECV && bpf_sk_storage_get(&strict_socks, sk, 0, 0))
			return 1;
		cg = bpf_skb_cgroup_id(skb);
		if (bpf_map_lookup_elem(&cgroup_skip, &cg))
			return 1;
		lost = vl_head_lost(tp, &p);
		kind = vl_sent_before(tp, &p) ? VL_MATCH_NONE : vl_match(skb, &p);
		if (!lost) {
			conn = vl_adopt(sk, &p, kind);
			if (conn)
				goto tracked;
		}
		if (!lost && kind < VL_MATCH_TLS) {
			/* early_conns lost the entry. After a FIN of the client, the state is gone
			 * because the connection has its report. */
			if (egress && kind == VL_MATCH_SERVER_HELLO &&
			    (sk->state == BPF_TCP_ESTABLISHED || sk->state == BPF_TCP_SYN_RECV))
				vl_cnt(VALENCE_CNT_MISSED_ON_LISTENER);
			return 1;
		}
		conn = bpf_sk_storage_get(&conn_store, sk, 0, BPF_SK_STORAGE_GET_F_CREATE);
		/* The create fails when the hook of the other direction was faster. */
		if (!conn)
			conn = bpf_sk_storage_get(&conn_store, sk, 0, 0);
		if (!conn) {
			vl_cnt(VALENCE_CNT_STORAGE_CREATE_FAILED);
			return 1;
		}
		if (lost) {
			conn->cgroup_id = cg;
			conn->transport = VALENCE_TR_TCP_TLS;
			conn->role = VALENCE_ROLE_SERVER;
			p.mss = tp->mss_cache;
			vl_emit_head_lost(conn, &p);
			bpf_sk_storage_delete(&conn_store, sk);
			return 1;
		}
		vl_init(conn, &p, kind, cg, tp->snd_nxt);
	}
tracked:
	p.mss = tp->mss_cache;
	if (conn->guard && vl_head_lost(tp, &p)) {
		vl_emit_head_lost(conn, &p);
		return 1;
	}
	verdict = vl_tcp_conn(skb, conn, &p);
	if (conn->event_pending && !vl_emit(conn, &p) && conn->state != VALENCE_ST_BLOCKED)
		bpf_sk_storage_delete(&conn_store, sk);
	return verdict;
}

SEC("cgroup_skb/ingress")
int valence_skb_ingress(struct __sk_buff *skb)
{
	return vl_skb(skb, 0);
}

SEC("cgroup_skb/egress")
int valence_skb_egress(struct __sk_buff *skb)
{
	return vl_skb(skb, 1);
}

/* Two adjacent context words as one value, for the slot rule of struct vl_pkt. The context
 * allows only 4-byte loads, and volatile keeps clang from merging them. */
static __always_inline __u64 vl_pair(const volatile __u32 *w)
{
	__u64 lo = w[0];

	return lo | (__u64)w[1] << 32;
}

static __always_inline void vl_sockops_pkt(struct bpf_sock_ops *skops, struct vl_pkt *p)
{
	p->cookie = bpf_get_socket_cookie(skops);
	p->mss = skops->mss_cache;
	p->local_port = (__u16)skops->local_port;
	p->remote_port = (__u16)bpf_ntohl(skops->remote_port);
	if (skops->family == AF_INET6) {
		__u64 *l = (__u64 *)p->local_addr, *r = (__u64 *)p->remote_addr;

		p->family = AF_INET6;
		l[0] = vl_pair(&skops->local_ip6[0]);
		l[1] = vl_pair(&skops->local_ip6[2]);
		r[0] = vl_pair(&skops->remote_ip6[0]);
		r[1] = vl_pair(&skops->remote_ip6[2]);
	} else {
		p->family = AF_INET;
		*(__u32 *)p->local_addr = skops->local_ip4;
		*(__u32 *)p->remote_addr = skops->remote_ip4;
	}
}

static __always_inline void vl_established(struct bpf_sock_ops *skops)
{
	struct valence_strict_sock *ss;
	struct valence_conn *conn;
	struct bpf_sock *sk = skops->sk;

	if (!sk)
		return;
	ss = bpf_sk_storage_get(&strict_socks, sk, 0, 0);
	if (!ss)
		return;
	conn = bpf_sk_storage_get(&conn_store, sk, 0, BPF_SK_STORAGE_GET_F_CREATE);
	if (!conn) {
		vl_cnt(VALENCE_CNT_STORAGE_CREATE_FAILED);
		return;
	}
	vl_guard_open(conn, &ss->min, ss->cgroup_id, skops->snd_nxt);
}

SEC("sockops")
int valence_sockops(struct bpf_sock_ops *skops)
{
	struct valence_conn *conn;
	struct vl_pkt p = {};
	struct bpf_sock *sk;
	int one_ms = 1;
	__u32 segs;

	switch (skops->op) {
	case BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB:
		vl_established(skops);
		/* fallthrough */
	case BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB:
		if (bpf_sock_ops_cb_flags_set(skops, skops->bpf_sock_ops_cb_flags |
							     BPF_SOCK_OPS_STATE_CB_FLAG |
							     BPF_SOCK_OPS_RETRANS_CB_FLAG))
			vl_cnt(VALENCE_CNT_CB_FLAGS_FAILED);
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
		if (conn->state == VALENCE_ST_BLOCKED) {
			bpf_setsockopt(skops, SOL_TCP, TCP_USER_TIMEOUT, &one_ms, sizeof(one_ms));
		} else if (conn->outcome == VALENCE_OUT_PENDING) {
			segs = conn->retrans_segs + skops->args[1];
			conn->retrans_segs = segs > 0xffff ? 0xffff : (__u16)segs;
		}
	} else if (skops->args[0] == BPF_TCP_ESTABLISHED && !conn->close_kind &&
		   conn->state != VALENCE_ST_BLOCKED) {
		switch (skops->args[1]) {
		case BPF_TCP_CLOSE_WAIT:
			conn->close_kind = VALENCE_CLOSE_PEER_FIN;
			break;
		case BPF_TCP_FIN_WAIT1:
			conn->close_kind = VALENCE_CLOSE_LOCAL;
			break;
		default:
			conn->close_kind = VALENCE_CLOSE_RESET;
		}
		if (!conn->guard)
			vl_close(conn);
	}
	/* A server can still send its ServerHello and data after a FIN, so the guard stays to the end. */
	if (skops->op == BPF_SOCK_OPS_STATE_CB && skops->args[1] == BPF_TCP_CLOSE &&
	    conn->state != VALENCE_ST_BLOCKED)
		vl_close(conn);
	vl_sockops_pkt(skops, &p);
	if (conn->event_pending && !vl_emit(conn, &p) && conn->state != VALENCE_ST_BLOCKED)
		bpf_sk_storage_delete(&conn_store, sk);
	if (skops->op == BPF_SOCK_OPS_STATE_CB && skops->args[1] == BPF_TCP_CLOSE)
		bpf_sk_storage_delete(&conn_store, sk);
	return 1;
}
