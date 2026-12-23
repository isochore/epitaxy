// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/*
 * Measures each run of another BPF program: a histogram of the time between its entry and its
 * exit. The kernel program statistics give only the mean.
 */
#include <linux/types.h>
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#define BUCKETS 16384

struct sk_buff {
	unsigned int len;
} __attribute__((preserve_access_index));

/* Runs of packets that are shorter than this do not count. */
const volatile __u32 min_len = 0;

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} started SEC(".maps");

/* Bucket n holds the runs of 8n to 8n + 7 ns. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, BUCKETS);
	__type(key, __u32);
	__type(value, __u64);
} runs SEC(".maps");

static __always_inline void stop(void)
{
	__u64 now = bpf_ktime_get_ns(), *t, *n;
	__u32 zero = 0, b;

	t = bpf_map_lookup_elem(&started, &zero);
	if (!t || !*t)
		return;
	b = (now - *t) / 8;
	*t = 0;
	if (b >= BUCKETS)
		b = BUCKETS - 1;
	n = bpf_map_lookup_elem(&runs, &b);
	if (n)
		(*n)++;
}

SEC("fentry")
int start(void *ctx)
{
	__u32 zero = 0;
	__u64 *t = bpf_map_lookup_elem(&started, &zero);

	if (t)
		*t = bpf_ktime_get_ns();
	return 0;
}

SEC("fexit")
int stop_any(void *ctx)
{
	stop();
	return 0;
}

SEC("fexit")
int BPF_PROG(stop_skb, struct sk_buff *skb, int ret)
{
	if (skb->len >= min_len)
		stop();
	return 0;
}

/* The cost of the measurement itself. */
SEC("cgroup_skb/ingress")
int valence_nothing(struct __sk_buff *skb)
{
	return 1;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
