// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/*
 * Test-only state wrapper. BPF_PROG_TEST_RUN gives
 * every run a new socket, so socket storage cannot carry state between runs.
 * This program takes the connection state from an ARRAY map instead and runs
 * the production code on it.
 */
#include "sensor.bpf.c"

struct vl_test_in {
	__u64 cookie;
	__u32 egress;
	__u32 snd_nxt; /* what tcp_sock has; not 0: a new server socket */
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct valence_conn);
} test_conn SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct vl_test_in);
} test_in SEC(".maps");

SEC("cgroup_skb/ingress")
int valence_test_skb(struct __sk_buff *skb)
{
	struct valence_strict *min;
	struct valence_conn *conn;
	struct vl_test_in *in;
	struct vl_pkt p = {};
	__u32 zero = 0;
	__u8 proto = 0;
	int kind, verdict;

	conn = bpf_map_lookup_elem(&test_conn, &zero);
	in = bpf_map_lookup_elem(&test_in, &zero);
	if (!conn || !in)
		return 1;
	p.egress = in->egress ? 1 : 0;
	if (vl_parse(skb, &p, &proto))
		return 1;
	p.cookie = in->cookie;
	if (proto == IPPROTO_UDP) {
		vl_quic(skb, &p, 1);
		return 1;
	}
	if (!conn->transport && in->snd_nxt) {
		__u64 cg = 1;

		min = bpf_map_lookup_elem(&strict_cgroups, &cg);
		if (min)
			vl_guard_open(conn, min, cg, in->snd_nxt);
	}
	if (!conn->transport) {
		kind = vl_match(skb, &p);
		if (kind == VL_MATCH_NONE)
			return 1;
		vl_init(conn, &p, kind, 1, 0x10000000);
	}
	verdict = vl_tcp_conn(skb, conn, &p);
	if (conn->event_pending)
		vl_emit(conn, &p);
	return verdict;
}

/* Runs the close rules of a sock_ops state transition on the test state. */
SEC("cgroup_skb/ingress")
int valence_test_close(struct __sk_buff *skb)
{
	struct valence_conn *conn;
	struct vl_pkt p = {};
	__u32 zero = 0;

	conn = bpf_map_lookup_elem(&test_conn, &zero);
	if (!conn)
		return 1;
	if (!conn->close_kind)
		conn->close_kind = VALENCE_CLOSE_PEER_FIN;
	vl_close(conn);
	if (conn->event_pending)
		vl_emit(conn, &p);
	return 1;
}

/* A uprobe program without a tail call and with a frame above the limit of 64 bytes: the kernel
 * gives it a stack per CPU, if it does that at all. Nothing attaches it. */
SEC("uprobe")
int valence_test_private_stack(void *ctx)
{
	__u8 frame[96] = {};

	bpf_get_current_comm(frame, sizeof(frame));
	return frame[0];
}
