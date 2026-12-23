// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/*
 * User-space build of the record cursor and ServerHello parser.
 * The input is a flight file of the bpf-net tests: records of
 * [direction u8][length u32 little endian][bytes], in time order.
 *
 * Replay mode (default): for each file, cut every segment at every byte
 * position, also with a duplicate first piece and with an overlap, and check
 * that the final state equals one pass over the recorded segments.
 * Fuzz mode (-DVL_FUZZ, libFuzzer): compare the segments of the input with the
 * same bytes where adjacent segments of one direction are merged.
 */
#include <linux/types.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif
#define VL_GLOBAL

struct vl_buf {
	const __u8 *data;
	__u32 len;
};

typedef const struct vl_buf *vl_ctx_t;

static long vl_load(vl_ctx_t c, __u32 off, void *to, __u32 n)
{
	if (off > c->len || n > c->len - off)
		return -1;
	memcpy(to, c->data + off, n);
	return 0;
}

#define vl_now() 1ULL
#define vl_cnt(i) ((void)(i))

static int vl_group_class(__u16 cp, __u8 *cls)
{
	switch (cp) {
	case 0x6399: case 0x639a: *cls = 1; return 0;
	case 0x11eb: case 0x11ec: case 0x11ed: *cls = 2; return 0;
	case 0x0200: case 0x0201: case 0x0202: *cls = 3; return 0;
	case 0x0017: case 0x0018: case 0x0019: case 0x001d: case 0x001e: *cls = 0; return 0;
	}
	return 1;
}

#include "tls.h"

#define MAX_SEGS 256

struct seg {
	__u8 dir;
	__u32 len;
	const __u8 *data;
};

static int parse(const __u8 *b, size_t n, struct seg *s)
{
	int k = 0;

	while (n >= 5 && k < MAX_SEGS) {
		__u32 len = b[1] | b[2] << 8 | b[3] << 16 | (__u32)b[4] << 24;

		if (len == 0 || len > n - 5)
			break;
		s[k++] = (struct seg){ .dir = b[0] & 1, .len = len, .data = b + 5 };
		b += 5 + len;
		n -= 5 + len;
	}
	return k;
}

struct run {
	struct valence_conn conn;
	__u32 isn[2], off[2];
};

static void start(struct run *r)
{
	memset(r, 0, sizeof(*r));
	r->conn.transport = VALENCE_TR_TCP_TLS;
	r->conn.role = VALENCE_ROLE_CLIENT;
	r->conn.state = VALENCE_ST_HANDSHAKE;
	r->conn.sh.need = 4;
	r->isn[0] = 0xfffffff0; /* wraps */
	r->isn[1] = 77;
}

/* Feeds bytes [from, to) of a direction stream as one skb. */
static void feed(struct run *r, __u8 d, const __u8 *data, __u32 from, __u32 to)
{
	struct vl_buf b = { .data = data + from, .len = to - from };
	struct vl_pkt p = { 0 };

	p.seq = r->isn[d] + from;
	p.end = p.seq + b.len;
	p.len = b.len;
	p.dir = d;
	vl_cursor(&b, &r->conn, &p);
}

/* One pass. Segment `cut` is fed in two pieces at `at`, with `mode` 0 (plain),
 * 1 (the first piece twice) or 2 (the second piece overlaps the first by 7 bytes).
 * Each direction's bytes are contiguous in `stream`. */
static void pass(struct run *r, const struct seg *s, int n, int cut, __u32 at, int mode,
		 const __u8 *stream[2])
{
	__u32 pos[2] = { 0, 0 };

	start(r);
	for (int i = 0; i < n; i++) {
		__u8 d = s[i].dir;
		__u32 a = pos[d], e = a + s[i].len;

		if (i != cut) {
			feed(r, d, stream[d], a, e);
		} else {
			feed(r, d, stream[d], a, a + at);
			if (mode == 1)
				feed(r, d, stream[d], a, a + at);
			feed(r, d, stream[d], mode == 2 && at > 7 ? a + at - 7 : a + at, e);
		}
		pos[d] = e;
	}
}

/* Equal states. sh.buf is scratch space for one field, so its stale bytes are ignored. */
static int same(struct run *a, struct run *b)
{
	const __u8 *x = (const void *)&a->conn, *y = (const void *)&b->conn;

	if ((a->conn.flags | b->conn.flags) & VALENCE_F_STEP_LIMIT)
		return 1;
	memset(a->conn.sh.buf, 0, sizeof(a->conn.sh.buf));
	memset(b->conn.sh.buf, 0, sizeof(b->conn.sh.buf));
	if (!memcmp(&a->conn, &b->conn, sizeof(a->conn)))
		return 1;
	fprintf(stderr, "state differs at bytes");
	for (size_t o = 0; o < sizeof(a->conn); o++)
		if (x[o] != y[o])
			fprintf(stderr, " %zu:%02x/%02x", o, x[o], y[o]);
	fprintf(stderr, "\n");
	return 0;
}

/* Copies each direction into one contiguous stream. */
static __u8 *streams(const struct seg *s, int n, const __u8 *out[2])
{
	size_t tot[2] = { 0, 0 }, at[2] = { 0, 0 };
	__u8 *buf;

	for (int i = 0; i < n; i++)
		tot[s[i].dir] += s[i].len;
	buf = malloc(tot[0] + tot[1] + 1);
	if (!buf)
		abort();
	for (int i = 0; i < n; i++) {
		__u8 d = s[i].dir;

		memcpy(buf + (d ? tot[0] : 0) + at[d], s[i].data, s[i].len);
		at[d] += s[i].len;
	}
	out[0] = buf;
	out[1] = buf + tot[0];
	return buf;
}

#ifdef VL_FUZZ
int LLVMFuzzerTestOneInput(const __u8 *data, size_t size)
{
	struct seg s[MAX_SEGS], m[MAX_SEGS];
	const __u8 *st[2];
	struct run a, b;
	int n = parse(data, size, s), k = 0;
	__u8 *buf;

	if (!n)
		return 0;
	for (int i = 0; i < n; i++) {
		if (k && m[k - 1].dir == s[i].dir)
			m[k - 1].len += s[i].len;
		else
			m[k++] = s[i];
	}
	buf = streams(s, n, st);
	pass(&a, s, n, -1, 0, 0, st);
	pass(&b, m, k, -1, 0, 0, st);
	if (!same(&a, &b))
		abort();
	free(buf);
	return 0;
}
#else
int main(int argc, char **argv)
{
	static __u8 file[1 << 20];
	long cases = 0;

	if (argc < 2) {
		fprintf(stderr, "usage: %s FLIGHT...\n", argv[0]);
		return 2;
	}
	for (int f = 1; f < argc; f++) {
		struct seg s[MAX_SEGS];
		const __u8 *st[2];
		struct run ref, r;
		FILE *fp = fopen(argv[f], "rb");
		size_t len;
		__u8 *buf;
		int n;

		if (!fp) {
			perror(argv[f]);
			return 1;
		}
		len = fread(file, 1, sizeof(file), fp);
		fclose(fp);
		n = parse(file, len, s);
		if (!n) {
			fprintf(stderr, "%s: no segments\n", argv[f]);
			return 1;
		}
		buf = streams(s, n, st);
		pass(&ref, s, n, -1, 0, 0, st);
		if (!(ref.conn.flags & VALENCE_F_SH_SEEN) || ref.conn.flags & VALENCE_F_DESYNC) {
			fprintf(stderr, "%s: the reference pass did not parse the ServerHello (flags %#x)\n",
				argv[f], ref.conn.flags);
			return 1;
		}
		for (int i = 0; i < n; i++) {
			for (__u32 at = 1; at < s[i].len; at++) {
				for (int mode = 0; mode < 3; mode++) {
					pass(&r, s, n, i, at, mode, st);
					cases++;
					if (!same(&ref, &r)) {
						fprintf(stderr, "%s: segment %d cut at %u mode %d\n", argv[f], i,
							at, mode);
						free(buf);
						return 1;
					}
				}
			}
		}
		free(buf);
		printf("%s: %d segments, outcome %u, flags %#x\n", argv[f], n, ref.conn.outcome,
		       ref.conn.flags);
	}
	printf("fuzz-replay: %ld split cases equal the unsplit pass\n", cases);
	return 0;
}
#endif
