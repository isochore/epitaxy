/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/*
 * TCP record cursor, streaming ServerHello parser and TLS outcome rules.
 *
 * The file builds for BPF and for user space. The includer supplies ep_ctx_t,
 * ep_load(), ep_now(), ep_cnt(), ep_group_class(), EP_GLOBAL and, for BPF,
 * EP_ADVANCE().
 *
 * BPF global functions are verified once, independently of their callers,
 * so a 64-step loop that calls ep_step() costs the verifier 64 call sites and
 * not 64 copies of the step. The caller of a global function must not read
 * stack memory that it passed to the function: the verifier keeps its old
 * view of that memory.
 */
#pragma once

#include "abi.h"

/* Atomic OR. Returns the old value. */
#ifndef ep_fetch_or
#define ep_fetch_or(p, v) __sync_fetch_and_or(p, v)
#endif

/* Hides the origin of a value from the optimizer. */
#define EP_BARRIER(v) asm volatile("" : "+r"(v))

/* Adds n bytes to pointer b when i is greater than k. */
#ifndef EP_ADVANCE
#define EP_ADVANCE(b, i, k, n) ((b) += (i) > (k) ? (n) : 0)
#endif

#define EPITAXY_MAX_STEPS_PER_SKB 64
#define EPITAXY_MAX_RECORDS 512
#define EPITAXY_STREAM_LIMIT 65536
#define EPITAXY_SH_MAX_LEN 8192
#define EPITAXY_CAP_C2S 8192
#define EPITAXY_CAP_S2C 16384
#define EPITAXY_CAP_SSH 8192
#define EPITAXY_CHUNK_MAX 2048
#define EPITAXY_CHUNKS_PER_SKB 8

#define EP_TLS13_REC_MAX (16384 + 256)
#define EP_TLS12_REC_MAX (16384 + 2048)
#define EP_SH_FIXED_LEN 34
#define EP_SH_MIN_LEN 38

/* Per-skb input and working state. The program fills the input fields.
 * Global functions write only off, stop_seq and has_stop. The struct is on the stack.
 * Without CAP_PERFMON, kernels before 6.9 reject a second store into an 8-byte stack
 * slot, so each field has its own slot and the program stores it once. */
#define EP_SLOT __attribute__((aligned(8)))
struct ep_pkt {
	__u64 cookie;
	__u8 local_addr[16], remote_addr[16];
	__u32 seq EP_SLOT, end EP_SLOT;  /* TCP sequence range of the payload */
	__u32 l4 EP_SLOT;                /* offset of the TCP header */
	__u32 poff EP_SLOT, len EP_SLOT; /* payload offset and skb->len */
	__u32 off EP_SLOT;               /* cursor offset in the skb */
	__u32 stop_seq EP_SLOT;          /* start of the record that stops the capture */
	__u32 mss EP_SLOT;
	__u16 local_port EP_SLOT, remote_port EP_SLOT;
	__u8 family EP_SLOT, egress EP_SLOT, dir EP_SLOT, has_stop EP_SLOT;
	__u8 head_lost EP_SLOT;          /* the summary reports a lost first segment */
};

static __always_inline __u32 ep_min(__u32 a, __u32 b)
{
	return a < b ? a : b;
}

/* &conn->dir[d] and &b[i] with i at most 4. Without CAP_PERFMON the verifier rejects a
 * variable offset into the memory argument of a global function, so both add constants. */
static __always_inline struct epitaxy_dir_cursor *ep_dir(struct epitaxy_conn *conn, __u32 d)
{
	__u8 *b = (__u8 *)conn->dir;

	EP_ADVANCE(b, d, 0, sizeof(struct epitaxy_dir_cursor));
	return (struct epitaxy_dir_cursor *)b;
}

static __always_inline __u8 *ep_byte(__u8 *b, __u32 i)
{
	EP_ADVANCE(b, i, 0, 1);
	EP_ADVANCE(b, i, 1, 1);
	EP_ADVANCE(b, i, 2, 1);
	EP_ADVANCE(b, i, 3, 1);
	return b;
}

static __always_inline void ep_set(struct epitaxy_conn *conn, __u32 f)
{
	ep_fetch_or(&conn->flags, f);
}

static __always_inline int ep_alert_sized(const struct epitaxy_conn *conn, __u32 len)
{
	return (len >= 19 && len <= 35) || (len == 11 && conn->cipher_suite == 0x1305);
}

/* An unpadded encrypted alert. Short application records are alert-sized too,
 * so only this size marks a client close_notify after the client flight. */
static __always_inline int ep_alert_exact(const struct epitaxy_conn *conn, __u32 len)
{
	return len == (conn->cipher_suite == 0x1305 ? 11 : 19);
}

static __always_inline int ep_decide(struct epitaxy_conn *conn, __u8 outcome, __u8 from, __u8 desc)
{
	if (ep_fetch_or(&conn->flags, EPITAXY_F_DECIDED) & EPITAXY_F_DECIDED)
		return 0;
	conn->outcome = outcome;
	conn->alert_from = from;
	conn->alert_desc = desc;
	conn->state = outcome == EPITAXY_OUT_BLOCKED ? EPITAXY_ST_BLOCKED : EPITAXY_ST_DECIDED;
	conn->outcome_ns = ep_now();
	/* A barrier: another CPU that sees the pending event also sees the outcome. */
	ep_set(conn, 0);
	conn->event_pending = 1;
	return 1;
}

static __always_inline void ep_capture_stop(struct ep_pkt *p, __u32 seq)
{
	if (!p->has_stop) {
		p->has_stop = 1;
		p->stop_seq = seq;
	}
}

static __always_inline void ep_block(struct epitaxy_conn *conn)
{
	if (ep_decide(conn, EPITAXY_OUT_BLOCKED, 0, 0))
		ep_cnt(EPITAXY_CNT_GUARD_BLOCKED);
}

/* These bytes of the server are not TLS: a plaintext protocol, or the text before STARTTLS.
 * The search starts again at the next segment. */
static __always_inline void ep_not_tls(struct epitaxy_conn *conn, struct epitaxy_dir_cursor *c)
{
	c->flags &= ~(EPITAXY_CUR_SYNCED | EPITAXY_CUR_HS_FEED);
	c->hdr_have = 0;
	c->rec_rem = 0;
	c->nrec = 0;
	c->cap_off = 0;
	conn->sh.phase = EPITAXY_SH_MSG_HDR;
	conn->sh.need = 4;
	conn->sh.have = 0;
	if ((conn->dir[EPITAXY_DIR_C2S].flags & EPITAXY_CUR_SYNCED) && !(conn->flags & EPITAXY_F_DESYNC)) {
		ep_set(conn, EPITAXY_F_DESYNC);
		ep_cnt(EPITAXY_CNT_DESYNC);
	}
}

/* Stops one direction. Any stop before an outcome makes the outcome unknown, but not before the
 * guard has judged the ServerHello: a segment from the network must not end the guard. */
static __always_inline void ep_stop_dir(struct epitaxy_conn *conn, struct epitaxy_dir_cursor *c,
					struct ep_pkt *p, __u32 seq, __u32 flag, __u32 counter)
{
	int server = (p->dir & 1) == EPITAXY_DIR_S2C;

	if (server && conn->guard == EPITAXY_GUARD_SEARCH) {
		ep_not_tls(conn, c);
		return;
	}
	c->flags |= EPITAXY_CUR_DESYNC;
	ep_capture_stop(p, seq);
	ep_set(conn, flag); /* full barrier, pairs with ep_judge() */
	ep_cnt(counter);
	if (!conn->guard)
		ep_decide(conn, EPITAXY_OUT_UNKNOWN, 0, 0);
	else if (server)
		ep_block(conn);
}

/* A fatal alert in plaintext, or one with a wrong length. Returns 1 when the cursor stops. */
static __always_inline int ep_alert(struct epitaxy_conn *conn, struct epitaxy_dir_cursor *c, __u32 d, __u8 desc)
{
	if (d == EPITAXY_DIR_C2S && conn->guard) {
		/* TCP may drop this segment, so it does not end the guard. The close rules report it. */
		conn->alert_from = 1;
		conn->alert_desc = desc;
		c->flags |= EPITAXY_CUR_DESYNC;
		ep_set(conn, 0); /* full barrier, pairs with ep_judge() */
		if (conn->guard)
			return 1;
	}
	return ep_decide(conn, d ? EPITAXY_OUT_ABORT_SERVER_ALERT : EPITAXY_OUT_ABORT_CLIENT_ALERT, d + 1, desc);
}

/* Starts the guard of a server socket. snd_nxt is the position of the next byte that the server sends. */
static __always_inline void ep_guard_start(struct epitaxy_conn *conn, const struct epitaxy_strict *min, __u32 snd_nxt)
{
	conn->min_tls_version = min->min_tls_version;
	conn->min_class = min->min_class;
	conn->dir[EPITAXY_DIR_S2C].isn = snd_nxt;
	conn->dir[EPITAXY_DIR_S2C].next_seq = snd_nxt;
	conn->guard = EPITAXY_GUARD_SEARCH;
	ep_set(conn, EPITAXY_F_STRICT);
}

/* The guard compares the complete ServerHello with the minimum of the cgroup. */
static __always_inline void ep_judge(struct epitaxy_conn *conn, __u8 cls)
{
	__u8 client;

	if (conn->tls_version < conn->min_tls_version || cls < conn->min_class) {
		ep_block(conn);
		return;
	}
	conn->guard = EPITAXY_GUARD_OFF;
	ep_set(conn, 0); /* full barrier, pairs with ep_stop_dir() and ep_alert() */
	client = conn->dir[EPITAXY_DIR_C2S].flags;
	if (!(client & EPITAXY_CUR_SYNCED) || (client & EPITAXY_CUR_DESYNC) || (conn->flags & EPITAXY_F_DESYNC))
		ep_decide(conn, EPITAXY_OUT_UNKNOWN, 0, 0);
}

static __always_inline __u16 ep_be16(const __u8 *b)
{
	return (__u16)(b[0] << 8 | b[1]);
}

#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define EP_BE32(x) __builtin_bswap32(x)
#else
#define EP_BE32(x) (x)
#endif

static __always_inline int ep_random_is(const __u8 *r, __u32 w0, __u32 w1, __u32 w2, __u32 w3,
					__u32 w4, __u32 w5, __u32 w6, __u32 w7)
{
	const __u32 *w = (const __u32 *)r;

	return w[0] == EP_BE32(w0) && w[1] == EP_BE32(w1) && w[2] == EP_BE32(w2) &&
	       w[3] == EP_BE32(w3) && w[4] == EP_BE32(w4) && w[5] == EP_BE32(w5) &&
	       w[6] == EP_BE32(w6) && w[7] == EP_BE32(w7);
}

/* EPITAXY_SH_DONE: HelloRetryRequest check, version, group class, sentinel, guard. */
EP_GLOBAL int ep_sh_done(struct epitaxy_conn *conn)
{
	struct epitaxy_sh_parser *s;
	const __u32 *w;
	__u32 f = EPITAXY_F_SH_SEEN;
	__u8 cls = 0;

	if (!conn)
		return 0;
	s = &conn->sh;
	w = (const __u32 *)s->random;
	if (ep_random_is(s->random, 0xCF21AD74, 0xE59A6111, 0xBE1D8C02, 0x1E65B891, 0xC2A21116,
			 0x7ABB8C5E, 0x079E09E2, 0xC8A8339C)) {
		if (conn->hrr_count < 255)
			conn->hrr_count++;
		s->phase = EPITAXY_SH_MSG_HDR;
		s->need = 4;
		s->have = 0;
		conn->selected_group = 0;
		return 0;
	}
	s->phase = EPITAXY_SH_DONE;
	conn->dir[EPITAXY_DIR_S2C].flags &= ~EPITAXY_CUR_HS_FEED;
	if (conn->tls_version == 0x0304)
		f |= EPITAXY_F_TLS13;
	if (conn->selected_group && ep_group_class(conn->selected_group, &cls))
		f |= EPITAXY_F_GROUP_UNKNOWN;
	conn->group_class = cls;
	if (w[6] == EP_BE32(0x444F574E) &&
	    (w[7] == EP_BE32(0x47524401) || w[7] == EP_BE32(0x47524400)))
		f |= EPITAXY_F_DOWNGRADE_SENTINEL;
	ep_set(conn, f);
	if (conn->guard)
		ep_judge(conn, cls);
	return 0;
}

static __always_inline void ep_sh_enter(struct epitaxy_sh_parser *s, __u8 phase, __u8 need)
{
	s->phase = phase;
	s->need = need;
}

/* After an extension body, go to the next extension or finish the message. */
static __always_inline int ep_sh_next_ext(struct epitaxy_conn *conn)
{
	struct epitaxy_sh_parser *s = &conn->sh;

	if (s->blk_rem) {
		ep_sh_enter(s, EPITAXY_SH_EXT_SKIP, 0);
		return 1;
	}
	if (s->ext_rem) {
		ep_sh_enter(s, EPITAXY_SH_EXT_HDR, 4);
		return 1;
	}
	ep_sh_done(conn);
	return 1;
}

/* The legacy version. With it, the bytes of a guarded server are a ServerHello. Returns 0 for a
 * binary protocol that looks similar. */
static __always_inline int ep_sh_version(struct epitaxy_conn *conn, __u16 v)
{
	conn->tls_version = v;
	if (!conn->guard)
		return 1;
	if (v >> 8 != 3)
		return 0;
	conn->guard = EPITAXY_GUARD_TLS;
	/* The client sent an SSH banner to a TLS server. */
	if (conn->transport != EPITAXY_TR_TCP_TLS) {
		conn->transport = EPITAXY_TR_TCP_TLS;
		ep_set(conn, EPITAXY_F_DESYNC);
	}
	return 1;
}

/* One completed field. Returns 0 for malformed input. */
static __always_inline int ep_sh_field(struct epitaxy_conn *conn, __u32 v)
{
	struct epitaxy_sh_parser *s = &conn->sh;
	__u32 *w = (__u32 *)s->random;

	switch (s->phase) {
	case EPITAXY_SH_MSG_HDR:
		if (s->buf[0] != 2 || (v & 0xffffff) > EPITAXY_SH_MAX_LEN || (v & 0xffffff) < EP_SH_MIN_LEN)
			return 0;
		s->msg_rem = v & 0xffffff;
		s->skip = EP_SH_FIXED_LEN;
		ep_sh_enter(s, EPITAXY_SH_FIXED, 2);
		return 1;
	case EPITAXY_SH_FIXED:
		if (s->skip == EP_SH_FIXED_LEN) {
			if (!ep_sh_version(conn, (__u16)v))
				return 0;
			s->skip = 32;
			s->need = 4;
			return 1;
		}
		/* The words shift through the buffer, so the store has a constant offset. */
		w[0] = w[1];
		w[1] = w[2];
		w[2] = w[3];
		w[3] = w[4];
		w[4] = w[5];
		w[5] = w[6];
		w[6] = w[7];
		w[7] = EP_BE32(v);
		s->skip -= 4;
		if (!s->skip)
			ep_sh_enter(s, EPITAXY_SH_SID_LEN, 1);
		return 1;
	case EPITAXY_SH_SID_LEN:
		if (v > 32 || v > s->msg_rem)
			return 0;
		s->skip = (__u16)v;
		ep_sh_enter(s, v ? EPITAXY_SH_SID_SKIP : EPITAXY_SH_CIPHER, v ? 0 : 2);
		return 1;
	case EPITAXY_SH_CIPHER:
		conn->cipher_suite = (__u16)v;
		ep_sh_enter(s, EPITAXY_SH_COMP, 1);
		return 1;
	case EPITAXY_SH_COMP:
		if (!s->msg_rem) {
			ep_sh_done(conn);
			return 1;
		}
		ep_sh_enter(s, EPITAXY_SH_EXT_TOTAL, 2);
		return 1;
	case EPITAXY_SH_EXT_TOTAL:
		if (v > s->msg_rem)
			return 0;
		s->ext_rem = (__u16)v;
		s->blk_rem = 0;
		return ep_sh_next_ext(conn);
	case EPITAXY_SH_EXT_HDR:
		s->ext_type = (__u16)(v >> 16);
		s->blk_rem = (__u16)v;
		if (s->blk_rem > s->ext_rem)
			return 0;
		switch (s->ext_type) {
		case 43:
			ep_sh_enter(s, EPITAXY_SH_EXT_SV, 2);
			break;
		case 51:
			ep_sh_enter(s, EPITAXY_SH_EXT_KS, 2);
			break;
		case 41:
			ep_sh_enter(s, EPITAXY_SH_EXT_PSK, 2);
			break;
		default:
			return ep_sh_next_ext(conn);
		}
		return s->blk_rem >= 2;
	case EPITAXY_SH_EXT_SV:
		conn->tls_version = (__u16)v;
		return ep_sh_next_ext(conn);
	case EPITAXY_SH_EXT_KS:
		conn->selected_group = (__u16)v;
		return ep_sh_next_ext(conn);
	case EPITAXY_SH_EXT_PSK:
		ep_set(conn, EPITAXY_F_PSK_SELECTED);
		return ep_sh_next_ext(conn);
	}
	return 0;
}

/* Feeds one field or one skip of the ServerHello. n is at least 1. Returns the
 * bytes consumed, negative when the input is malformed. A malformed field counts
 * as consumed, so the stop position does not depend on the segmentation. */
static __always_inline int ep_sh_step(ep_ctx_t ctx, struct epitaxy_conn *conn, __u32 off, __u32 n)
{
	struct epitaxy_sh_parser *s = &conn->sh;
	__u8 phase = s->phase;
	__u32 got, need, v;

	if (phase == EPITAXY_SH_SID_SKIP || phase == EPITAXY_SH_EXT_SKIP) {
		__u32 left = s->skip, blk = s->blk_rem;

		/* The barrier keeps clang from one load at a selected, so variable, offset. */
		EP_BARRIER(left);
		if (phase != EPITAXY_SH_SID_SKIP)
			left = blk;

		/* Checks use the whole skip, so the result does not depend on n. */
		if (!left || left > s->msg_rem)
			return -1;
		got = ep_min(left, n);
		s->msg_rem -= got;
		if (phase == EPITAXY_SH_SID_SKIP) {
			s->skip -= got;
			if (!s->skip)
				ep_sh_enter(s, EPITAXY_SH_CIPHER, 2);
			return got;
		}
		s->ext_rem -= got;
		s->blk_rem -= got;
		if (!s->blk_rem && !ep_sh_next_ext(conn))
			return -(int)got;
		return got;
	}
	if (phase == EPITAXY_SH_DONE)
		return n;
	if (phase == EPITAXY_SH_FIXED && !s->have && s->skip == EP_SH_FIXED_LEN &&
	    n >= EP_SH_FIXED_LEN && s->msg_rem >= EP_SH_FIXED_LEN) {
		if (ep_load(ctx, off, s->buf, 2))
			return -1;
		if (!ep_sh_version(conn, ep_be16(s->buf))) {
			s->msg_rem -= 2;
			return -2;
		}
		if (ep_load(ctx, off + 2, s->random, 32))
			return -1;
		s->msg_rem -= EP_SH_FIXED_LEN;
		s->skip = 0;
		ep_sh_enter(s, EPITAXY_SH_SID_LEN, 1);
		return EP_SH_FIXED_LEN;
	}
	need = s->need;
	if (need != 1 && need != 2 && need != 4)
		return -1;
	if (!s->have && phase != EPITAXY_SH_MSG_HDR &&
	    (need > s->msg_rem || (phase >= EPITAXY_SH_EXT_HDR && need > s->ext_rem)))
		return -1;
	if (!s->have && n >= need) {
		/* Constant sizes: the verifier rejects a load size it cannot bound. */
		if (need == 1 ? ep_load(ctx, off, s->buf, 1)
		    : need == 2 ? ep_load(ctx, off, s->buf, 2) : ep_load(ctx, off, s->buf, 4))
			return -1;
		got = need;
	} else {
		if (ep_load(ctx, off, ep_byte(s->buf, s->have & 3), 1))
			return -1;
		got = 1;
	}
	s->have += got;
	if (phase != EPITAXY_SH_MSG_HDR) {
		s->msg_rem -= got;
		if (phase >= EPITAXY_SH_EXT_HDR) {
			s->ext_rem -= got;
			if (phase != EPITAXY_SH_EXT_HDR)
				s->blk_rem -= got;
		}
	}
	if (s->have < need)
		return got;
	s->have = 0;
	/* One load and a shift: loads per size would merge into one with a variable offset. */
	v = (__u32)s->buf[0] << 24 | (__u32)s->buf[1] << 16 | (__u32)s->buf[2] << 8 | s->buf[3];
	v >>= 32 - 8 * need;
	return ep_sh_field(conn, v) ? (int)got : -(int)got;
}

/* Record end. Returns 1 when the connection has an outcome. */
static __always_inline int ep_rec_end(struct epitaxy_conn *conn, struct epitaxy_dir_cursor *c, __u32 d)
{
	__u32 f = conn->flags;
	__u8 type = c->rec_type;

	c->last_len = c->rec_len;
	c->last_type = type;
	c->flags &= ~EPITAXY_CUR_HS_FEED;
	if ((f & EPITAXY_F_SH_SEEN) && type != 20 && c->nrec_post_sh < 0xffff)
		c->nrec_post_sh++;
	if (type == 21) {
		c->hdr_have = 0;
		ep_set(conn, EPITAXY_F_ALERT_PLAINTEXT);
		return c->hdr[0] == 2 && ep_alert(conn, c, d, c->hdr[1]);
	}
	if (type == 22 && (f & (EPITAXY_F_SH_SEEN | EPITAXY_F_TLS13)) == EPITAXY_F_SH_SEEN &&
	    (f & (d ? EPITAXY_F_CCS_S2C : EPITAXY_F_CCS_C2S))) {
		__u32 fin = d ? EPITAXY_F_FIN_S2C : EPITAXY_F_FIN_C2S;
		__u32 both = EPITAXY_F_FIN_C2S | EPITAXY_F_FIN_S2C;

		if (((ep_fetch_or(&conn->flags, fin) | fin) & both) == both)
			return ep_decide(conn, EPITAXY_OUT_OK, 0, 0);
	}
	return 0;
}

/* Record start, after a valid header. Returns 1 when the cursor stops. */
static __always_inline int ep_rec_start(struct epitaxy_conn *conn, struct epitaxy_dir_cursor *c,
					struct ep_pkt *p, __u32 d, __u8 type, __u32 len, __u32 seq)
{
	__u32 f = conn->flags;

	if (++c->nrec > EPITAXY_MAX_RECORDS || seq - c->isn >= EPITAXY_STREAM_LIMIT) {
		ep_stop_dir(conn, c, p, seq, EPITAXY_F_STREAM_LIMIT, EPITAXY_CNT_STREAM_LIMIT);
		return 1;
	}
	c->rec_type = type;
	c->rec_len = (__u16)len;
	c->rec_rem = len;
	c->flags &= ~EPITAXY_CUR_HS_FEED;
	if (type == 23 || (type == 20 && (f & EPITAXY_F_SH_SEEN)))
		ep_capture_stop(p, seq);
	if (type == 20) {
		ep_set(conn, d ? EPITAXY_F_CCS_S2C : EPITAXY_F_CCS_C2S);
	} else if (type == 22) {
		if (d == EPITAXY_DIR_S2C && !(f & EPITAXY_F_SH_SEEN))
			c->flags |= EPITAXY_CUR_HS_FEED;
	} else if (type == 21) {
		if (len != 2) {
			ep_alert(conn, c, d, 255);
			return 1;
		}
	} else if ((f & (EPITAXY_F_SH_SEEN | EPITAXY_F_TLS13)) == (EPITAXY_F_SH_SEEN | EPITAXY_F_TLS13)) {
		/* An alert-sized record is not a client flight; a Finished is never alert-sized. */
		if (d == EPITAXY_DIR_C2S) {
			if (!(f & EPITAXY_F_C_FLIGHT)) {
				if (!ep_alert_sized(conn, len))
					ep_set(conn, EPITAXY_F_C_FLIGHT);
			} else if (ep_alert_exact(conn, len) && !conn->alert_from) {
				conn->alert_from = 1;
			}
		} else if (ep_alert_exact(conn, len)) {
			/* Only the exact size: a short first response, such as a 24-byte record for
			 * "+PONG", is success and must not count as a rejected client. No handshake
			 * message is this short, so the rule also holds in the first server flight. */
			if (!conn->alert_from) {
				conn->alert_from = 2;
				conn->alert_desc = 255;
			}
		} else if (f & EPITAXY_F_C_FLIGHT) {
			ep_decide(conn, EPITAXY_OUT_OK, 0, 0);
			return 1;
		}
	}
	return len ? 0 : ep_rec_end(conn, c, d);
}

/* One cursor step. Returns 1 when the cursor stops for this skb. */
EP_GLOBAL int ep_step(ep_ctx_t ctx, struct epitaxy_conn *conn, struct ep_pkt *p)
{
	struct epitaxy_dir_cursor *c;
	__u32 d, off, len, n, h, rlen;
	int bad = 0, r;
	__u8 type;

	if (!conn || !p || (conn->flags & EPITAXY_F_DECIDED))
		return 1;
	d = p->dir & 1;
	c = ep_dir(conn, d);
	off = p->off;
	len = p->len;
	if ((c->flags & EPITAXY_CUR_DESYNC) || off >= len)
		return 1;
	n = len - off;
	if (c->rec_rem) {
		n = ep_min(c->rec_rem, n);
		if (c->flags & EPITAXY_CUR_HS_FEED) {
			r = ep_sh_step(ctx, conn, off, n);
			bad = r < 0;
			n = bad ? (__u32)-r : (__u32)r;
		} else if (c->rec_type == 21 && c->rec_len == 2) {
			h = c->hdr_have;
			if (!h && n >= 2) {
				n = ep_load(ctx, off, c->hdr, 2) ? 0 : 2;
			} else {
				h = h ? 1 : 0;
				n = ep_load(ctx, off, ep_byte(c->hdr, h), 1) ? 0 : 1;
			}
			c->hdr_have = (__u8)(h + n);
		}
		if (!n || n > c->rec_rem)
			bad = 1;
		else {
			p->off = off + n;
			c->rec_rem -= n;
		}
		if (bad) {
			ep_stop_dir(conn, c, p, p->seq + (p->off - p->poff), EPITAXY_F_MALFORMED,
				    EPITAXY_CNT_MALFORMED);
			return 1;
		}
		return c->rec_rem ? 0 : ep_rec_end(conn, c, d);
	}
	h = c->hdr_have;
	if (!h && n >= 5) {
		if (ep_load(ctx, off, c->hdr, 5))
			return 1;
		h = 5;
		off += 5;
	} else {
		if (ep_load(ctx, off, ep_byte(c->hdr, h), 1))
			return 1;
		h++;
		off++;
	}
	p->off = off;
	if (h < 5) {
		c->hdr_have = (__u8)h;
		return 0;
	}
	c->hdr_have = 0;
	type = c->hdr[0];
	rlen = ep_be16(&c->hdr[3]);
	h = ep_be16(&c->hdr[1]);
	if (type < 20 || type > 23 || h < 0x0300 || h > 0x0304 ||
	    (d == EPITAXY_DIR_S2C && conn->guard == EPITAXY_GUARD_SEARCH && type != 22 && (type != 21 || rlen != 2)) ||
	    rlen > (conn->flags & EPITAXY_F_TLS13 ? EP_TLS13_REC_MAX : EP_TLS12_REC_MAX)) {
		ep_stop_dir(conn, c, p, p->seq + (off - p->poff) - 5, EPITAXY_F_MALFORMED,
			    EPITAXY_CNT_MALFORMED);
		return 1;
	}
	return ep_rec_start(conn, c, p, d, type, rlen, p->seq + (off - p->poff) - 5);
}

/* The first payload of a direction must start a handshake or alert record. The
 * record header check and the ServerHello parser check the rest, so the
 * result does not depend on where the first segment ends. */
static __always_inline int ep_sync_ok(ep_ctx_t ctx, __u32 off)
{
	__u8 b = 0;

	return !ep_load(ctx, off, &b, 1) && (b == 21 || b == 22);
}

/* Runs the cursor of direction p->dir over one TCP skb. SSH tracks only
 * the sequence space. */
EP_GLOBAL int ep_cursor(ep_ctx_t ctx, struct epitaxy_conn *conn, struct ep_pkt *p)
{
	struct epitaxy_dir_cursor *c;
	__u32 seq, end, pos, i;
	int guard, tls;

	if (!conn || !p || (conn->flags & EPITAXY_F_DECIDED))
		return 0;
	c = ep_dir(conn, p->dir & 1);
	guard = conn->guard && (p->dir & 1) == EPITAXY_DIR_S2C;
	tls = guard || conn->transport == EPITAXY_TR_TCP_TLS;
	seq = p->seq;
	end = p->end;
	if (!(c->flags & EPITAXY_CUR_SYNCED)) {
		pos = seq;
		if (guard) {
			/* The guard knows the position in the stream, so a retransmission is not a start. */
			if ((__s32)(end - c->next_seq) <= 0)
				return 0;
			if ((__s32)(c->next_seq - seq) > 0)
				pos = c->next_seq;
			if (!ep_sync_ok(ctx, p->poff + (pos - seq))) {
				ep_not_tls(conn, c);
				c->next_seq = end;
				return 0;
			}
		}
		c->isn = pos;
		c->next_seq = pos;
		c->flags |= EPITAXY_CUR_SYNCED;
		if (tls && !guard && !ep_sync_ok(ctx, p->poff)) {
			ep_stop_dir(conn, c, p, seq, EPITAXY_F_DESYNC, EPITAXY_CNT_DESYNC);
			return 0;
		}
	}
	if (c->flags & EPITAXY_CUR_DESYNC)
		return 0;
	if ((__s32)(end - c->next_seq) <= 0)
		return 0;
	if ((__s32)(seq - c->next_seq) > 0) {
		ep_stop_dir(conn, c, p, seq, EPITAXY_F_DESYNC, EPITAXY_CNT_DESYNC);
		return 0;
	}
	p->off = p->poff + (c->next_seq - seq);
	if (tls) {
		/* Unrolled: without CAP_PERFMON the verifier also follows the loop past its exit,
		 * where the counter is unknown, and gives up. */
#ifdef __bpf__
#pragma unroll
#endif
		for (i = 0; i < EPITAXY_MAX_STEPS_PER_SKB; i++)
			if (ep_step(ctx, conn, p))
				break;
		if (i == EPITAXY_MAX_STEPS_PER_SKB && p->off < p->len)
			ep_stop_dir(conn, c, p, end, EPITAXY_F_STEP_LIMIT, EPITAXY_CNT_STEP_LIMIT);
		/* The summary counts the bytes up to the outcome, whatever the segmentation. */
		if (conn->flags & EPITAXY_F_DECIDED) {
			c->next_seq = seq + (p->off - p->poff);
			return 0;
		}
	}
	c->next_seq = end;
	return 0;
}

/* Close rules, applied at the first transition out of ESTABLISHED. */
static __always_inline void ep_close(struct epitaxy_conn *conn)
{
	const struct epitaxy_dir_cursor *c2s = &conn->dir[EPITAXY_DIR_C2S];
	__u32 f = conn->flags;

	/* Every connection of a strict server has storage. Without TLS there is nothing to report. */
	if (conn->guard == EPITAXY_GUARD_SEARCH && !(c2s->flags & EPITAXY_CUR_SYNCED))
		return;
	if (conn->guard && conn->alert_from == 1)
		ep_decide(conn, EPITAXY_OUT_ABORT_CLIENT_ALERT, 1, conn->alert_desc);
	else if (conn->transport != EPITAXY_TR_TCP_TLS ||
		 (conn->guard && ((c2s->flags & EPITAXY_CUR_DESYNC) || (f & EPITAXY_F_DESYNC))))
		ep_decide(conn, EPITAXY_OUT_UNKNOWN, 0, 0);
	else if (!(f & EPITAXY_F_SH_SEEN) || !(f & EPITAXY_F_TLS13))
		ep_decide(conn, EPITAXY_OUT_ABORT_CLOSE, 0, 0);
	else if (conn->alert_from == 2)
		ep_decide(conn, EPITAXY_OUT_ABORT_SERVER_ALERT, 2, 255);
	else if (!(f & EPITAXY_F_C_FLIGHT) && c2s->nrec_post_sh && c2s->last_type == 23 &&
		 ep_alert_sized(conn, c2s->last_len))
		ep_decide(conn, EPITAXY_OUT_ABORT_CLIENT_ALERT, 1, 255);
	else if (!c2s->nrec_post_sh)
		ep_decide(conn, EPITAXY_OUT_ABORT_CLOSE, 0, 0);
	else
		ep_decide(conn, EPITAXY_OUT_UNKNOWN, 0, 0);
}
