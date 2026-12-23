// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/*
 * Certificates from the TLS libraries of pod processes, for deep discovery.
 *
 * The programs read function arguments that the library API or the Go calling
 * convention fixes, and no private struct of a library. Each certificate is
 * DER, so a wrong pointer fails the length check here and the parser in user
 * space. The object loads on Linux 5.15, and its links need Linux 6.6.
 */
#include <stddef.h>
#include <linux/types.h>
#include <linux/bpf.h>
#include <linux/ptrace.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#define VL_DER_SMALL 2048
#define VL_DER_MAX 16384
#define VL_CHAIN_MAX 4
/* A certificate in constant use is copied once in this time and pod, so the
 * cost of a busy process is the lookup. */
#define VL_RESEND_NS (300ULL * 1000000000)
/* New certificates of one cgroup in one second. A static OpenSSL also parses
 * its trust store with the function that the program watches. */
#define VL_RATE 256
#define VL_PID_LEVELS 4

char LICENSE[] SEC("license") = "Dual BSD/GPL";

enum vl_cert_kind {
	VL_CERT_OWN = 1,     /* the process presents it */
	VL_CERT_PEER = 2,    /* the server that the process connects to presented it */
	VL_CERT_PENDING = 3, /* a peer certificate; the record VL_CERT_SERVER confirms the role */
	VL_CERT_SERVER = 4,  /* no data: the pending chain of the task is the one of a server */
};

enum vl_cert_counter {
	VL_CERT_CNT_RB_DROP = 0,
	VL_CERT_CNT_INVALID,
	VL_CERT_CNT_TOO_LONG,
	VL_CERT_CNT_RATE_LIMITED,
	VL_CERT_CNT_MAX,
};

struct vl_cert {
	__u64 cgroup_id;
	__u64 task; /* pid_tgid */
	__u32 len;
	__u8 kind;
	__u8 index; /* 0 starts a chain */
	__u8 _pad[2];
};

/* The text of the TLS library in a process. Zero when the library is static
 * and its callers are not known. */
struct vl_proc {
	__u64 start, end;
};

struct vl_chain {
	__u64 end; /* user address after the last certificate */
	__u32 n;
	__u32 skip; /* user space has the leaf already */
};

struct vl_thread {
	struct vl_chain own, peer;
	__u64 i2d_out;
};

struct vl_seen_key {
	__u64 cgroup_id;
	__u32 len;
	__u32 kind;
	__u8 tail[16]; /* the end of the signature, unique for a certificate */
};

struct vl_rate {
	__u64 start;
	__u32 n;
	__u32 _pad;
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 4 << 20);
} certs SEC(".maps");

/* User space fills it with the processes of pods. A hit of another process ends at once. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 8192);
	__type(key, __u32);
	__type(value, struct vl_proc);
} procs SEC(".maps");

/* The kernel frees it with the task. An LRU map gives an evicted element to another thread at
 * once, also while a preempted run still writes to it. */
struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct vl_thread);
} threads SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, struct vl_seen_key);
	__type(value, __u64);
} seen SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 1024);
	__type(key, __u64);
	__type(value, struct vl_rate);
} rates SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, VL_CERT_CNT_MAX);
	__type(key, __u32);
	__type(value, __u64);
} cert_counters SEC(".maps");

/*
 * Always empty: a tail call into it does nothing. It keeps the stack frame of a program on the
 * kernel stack of its task. From Linux 6.13 (x86-64) and 6.17 (arm64), the verifier gives a
 * kprobe-type program without a tail call one stack frame per CPU. A uprobe program can be
 * preempted, and another run on that CPU then overwrites the frame, with kernel pointers in it.
 * This gives wrong certificates or a kernel panic.
 */
struct {
	__uint(type, BPF_MAP_TYPE_PROG_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} no_programs SEC(".maps");

/* The PID namespace of the probe. The kernel numbers processes in the initial
 * namespace, which is another one when the node itself is a container. */
const volatile __u32 vl_pidns;

struct ns_common {
	unsigned int inum;
} __attribute__((preserve_access_index));
struct pid_namespace {
	struct ns_common ns;
} __attribute__((preserve_access_index));
struct upid {
	int nr;
	struct pid_namespace *ns;
} __attribute__((preserve_access_index));
struct pid {
	unsigned int level;
	struct upid numbers[1];
} __attribute__((preserve_access_index));
struct task_struct {
	struct task_struct *group_leader;
	struct task_struct *real_parent;
	struct pid *thread_pid;
} __attribute__((preserve_access_index));

/* No program calls it. Its BTF makes the skeleton generate the Rust types. */
struct vl_cert_btf {
	enum vl_cert_kind kind;
	enum vl_cert_counter counter;
};
__attribute__((noinline)) int vl_cert_btf_anchor(struct vl_cert *a, struct vl_cert_btf *b)
{
	return a && b;
}

static __always_inline void vl_count(__u32 idx)
{
	__u64 *v = bpf_map_lookup_elem(&cert_counters, &idx);

	/* Another run on this CPU can come between a load and a store. */
	if (v)
		__sync_fetch_and_add(v, 1);
}

static __always_inline __u32 vl_tgid(struct task_struct *task)
{
	struct pid *pid = BPF_CORE_READ(task, group_leader, thread_pid);
	__u32 level = BPF_CORE_READ(pid, level);

	for (int i = 0; i < VL_PID_LEVELS; i++) {
		struct upid u;

		if (i > level || bpf_core_read(&u, sizeof(u), &pid->numbers[i]))
			break;
		if (BPF_CORE_READ(u.ns, ns.inum) == vl_pidns)
			return u.nr;
	}
	return 0;
}

static __always_inline struct vl_proc *vl_target(void)
{
	struct task_struct *task = (void *)bpf_get_current_task();
	__u32 tgid = vl_tgid(task);
	struct vl_proc *p = bpf_map_lookup_elem(&procs, &tgid);

	if (p)
		return p;
	/* A forked child has the memory layout of its parent, and a server that
	 * forks per connection is gone before user space can add the child. */
	tgid = vl_tgid(BPF_CORE_READ(task, real_parent));
	return bpf_map_lookup_elem(&procs, &tgid);
}

/* At a function entry: the caller is the TLS library. */
static __always_inline int vl_from_library(struct pt_regs *ctx, struct vl_proc *p)
{
	__u64 ret = 0;

#if defined(__TARGET_ARCH_arm64)
	ret = PT_REGS_RET(ctx);
#else
	bpf_probe_read_user(&ret, sizeof(ret), (void *)PT_REGS_SP(ctx));
#endif
	return ret >= p->start && ret < p->end;
}

/* The length of the DER SEQUENCE at `der`, or 0. */
static __always_inline __u32 vl_der_len(__u64 der, __u64 avail)
{
	__u8 h[4];
	__u32 len;

	if (avail < sizeof(h) || bpf_probe_read_user(h, sizeof(h), (void *)der) || h[0] != 0x30) {
		vl_count(VL_CERT_CNT_INVALID);
		return 0;
	}
	if (h[1] == 0x82)
		len = ((__u32)h[2] << 8 | h[3]) + 4;
	else if (h[1] == 0x81)
		len = (__u32)h[2] + 3;
	else
		len = 0;
	if (len < 64 || len > avail) {
		vl_count(VL_CERT_CNT_INVALID);
		return 0;
	}
	if (len > VL_DER_MAX) {
		vl_count(VL_CERT_CNT_TOO_LONG);
		return 0;
	}
	return len;
}

/* Whether user space needs the chain with this leaf. */
static __always_inline int vl_fresh(__u32 kind, __u64 der, __u32 len)
{
	struct vl_seen_key k = { .cgroup_id = bpf_get_current_cgroup_id(), .len = len, .kind = kind };
	struct vl_rate zero = {}, *r;
	__u64 now = bpf_ktime_get_ns(), *last;

	if (bpf_probe_read_user(k.tail, sizeof(k.tail), (void *)(der + len - sizeof(k.tail))))
		return 0;
	last = bpf_map_lookup_elem(&seen, &k);
	if (last && now - *last < VL_RESEND_NS)
		return 0;
	r = bpf_map_lookup_elem(&rates, &k.cgroup_id);
	if (!r) {
		bpf_map_update_elem(&rates, &k.cgroup_id, &zero, BPF_NOEXIST);
		r = bpf_map_lookup_elem(&rates, &k.cgroup_id);
		if (!r)
			return 0;
	}
	if (now - r->start > 1000000000) {
		r->start = now;
		r->n = 0;
	}
	/* Not atomic: arm64 has no fetching atomics before Linux 5.18. A lost count, or a write to
	 * an element that went to another cgroup, only moves the limit of one second. */
	if (r->n++ >= VL_RATE) {
		vl_count(VL_CERT_CNT_RATE_LIMITED);
		return 0;
	}
	bpf_map_update_elem(&seen, &k, &now, BPF_ANY);
	return 1;
}

static __always_inline void vl_emit_sized(__u8 kind, __u32 index, __u64 der, __u32 len, const __u32 cap)
{
	struct vl_cert *e = bpf_ringbuf_reserve(&certs, sizeof(*e) + cap, 0);

	if (!e) {
		vl_count(VL_CERT_CNT_RB_DROP);
		return;
	}
	e->cgroup_id = bpf_get_current_cgroup_id();
	e->task = bpf_get_current_pid_tgid();
	e->len = len;
	e->kind = kind;
	e->index = index;
	e->_pad[0] = e->_pad[1] = 0;
	/* The bound is on the register that the helper gets, for the 5.15 verifier. */
	asm volatile("if %[n] <= %[m] goto +1; %[n] = 0" : [n] "+r"(len) : [m] "i"(cap));
	if (cap && bpf_probe_read_user(e + 1, len, (void *)der)) {
		vl_count(VL_CERT_CNT_INVALID);
		bpf_ringbuf_discard(e, 0);
		return;
	}
	bpf_ringbuf_submit(e, 0);
}

static __always_inline void vl_emit(__u8 kind, __u32 index, __u64 der, __u32 len)
{
	if (len <= VL_DER_SMALL)
		vl_emit_sized(kind, index, der, len, VL_DER_SMALL);
	else
		vl_emit_sized(kind, index, der, len, VL_DER_MAX);
}

static __always_inline struct vl_thread *vl_thread(__u64 flags)
{
	return bpf_task_storage_get(&threads, bpf_get_current_task_btf(), NULL, flags);
}

/* Whether the certificate at `der` is the next entry of the message that holds
 * the chain: a 3-byte length follows the certificate before it in TLS 1.2, and
 * the 2-byte length and the data of its extensions come first in TLS 1.3. */
static __always_inline int vl_is_next(struct vl_chain *c, __u64 der)
{
	__u8 ext[2];

	if (!c->n)
		return 0;
	if (der == c->end + 3)
		return 1;
	return !bpf_probe_read_user(ext, sizeof(ext), (void *)c->end) &&
	       der == c->end + 5 + ((__u32)ext[0] << 8 | ext[1]);
}

/* One certificate of a chain that arrives with one call per certificate. */
static __always_inline void vl_chain_add(struct vl_chain *c, __u8 kind, __u64 der, __u64 avail)
{
	__u32 len = vl_der_len(der, avail);

	if (!len) {
		c->n = 0;
		c->end = 0;
		return;
	}
	if (!vl_is_next(c, der)) {
		c->n = 0;
		c->skip = !vl_fresh(kind, der, len);
	}
	if (!c->skip && c->n < VL_CHAIN_MAX)
		vl_emit(kind, c->n, der, len);
	c->n++;
	c->end = der + len;
}

/* X509 *d2i_X509(X509 **a, const unsigned char **in, long len): libssl calls
 * it for each certificate of the peer. */
SEC("uprobe")
int valence_ossl_d2i(struct pt_regs *ctx)
{
	struct vl_proc *p = vl_target();
	struct vl_thread *t;
	__u64 der = 0;

	bpf_tail_call(ctx, &no_programs, 0);
	if (!p || (p->start && !vl_from_library(ctx, p)))
		return 0;
	t = vl_thread(BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (t && !bpf_probe_read_user(&der, sizeof(der), (void *)PT_REGS_PARM2(ctx)))
		vl_chain_add(&t->peer, VL_CERT_PENDING, der, PT_REGS_PARM3(ctx));
	return 0;
}

/* X509_STORE_CTX_set_default(ctx, name): libssl selects the purpose of the
 * peer chain that it verifies next: "ssl_server" in a client. */
SEC("uprobe")
int valence_ossl_purpose(struct pt_regs *ctx)
{
	static const char want[12] = "ssl_server";
	struct vl_proc *p = vl_target();
	struct vl_thread *t;
	char name[12] = {};

	bpf_tail_call(ctx, &no_programs, 0);
	if (!p || (p->start && !vl_from_library(ctx, p)))
		return 0;
	t = vl_thread(0);
	if (!t || !t->peer.n)
		return 0;
	bpf_probe_read_user_str(name, sizeof(name), (void *)PT_REGS_PARM2(ctx));
	if (!t->peer.skip && !__builtin_memcmp(name, want, sizeof(want)))
		vl_emit_sized(VL_CERT_SERVER, 0, 0, 0, 0);
	t->peer.n = 0;
	t->peer.end = 0;
	return 0;
}

/* int i2d_X509(const X509 *a, unsigned char **out): libssl calls it for each
 * certificate that it sends. The encoding is complete at the return. */
SEC("uprobe")
int valence_ossl_i2d(struct pt_regs *ctx)
{
	struct vl_proc *p = vl_target();
	struct vl_thread *t;

	bpf_tail_call(ctx, &no_programs, 0);
	if (!p || !vl_from_library(ctx, p) || !PT_REGS_PARM2(ctx))
		return 0;
	t = vl_thread(BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (t)
		t->i2d_out = PT_REGS_PARM2(ctx);
	return 0;
}

SEC("uretprobe")
int valence_ossl_i2d_ret(struct pt_regs *ctx)
{
	struct vl_thread *t = vl_thread(0);
	__u64 out, end = 0;
	int len = (int)PT_REGS_RC(ctx);

	bpf_tail_call(ctx, &no_programs, 0);
	if (!t || !t->i2d_out)
		return 0;
	out = t->i2d_out;
	t->i2d_out = 0;
	if (len > 0 && !bpf_probe_read_user(&end, sizeof(end), (void *)out))
		vl_chain_add(&t->own, VL_CERT_OWN, end - len, len);
	return 0;
}

/* Go ABIInternal: the integer arguments, the receiver first. */
#if defined(__TARGET_ARCH_arm64)
#define VL_GO_ARG1(ctx) (__PT_REGS_CAST(ctx)->regs[1])
#define VL_GO_ARG2(ctx) (__PT_REGS_CAST(ctx)->regs[2])
/* Rust returns the large Result through x8. */
#define VL_RUST_ARG1(ctx) (__PT_REGS_CAST(ctx)->regs[1])
#define VL_RUST_ARG2(ctx) (__PT_REGS_CAST(ctx)->regs[2])
#define VL_RUST_ARG3(ctx) (__PT_REGS_CAST(ctx)->regs[3])
#else
#define VL_GO_ARG1(ctx) (__PT_REGS_CAST(ctx)->rbx)
#define VL_GO_ARG2(ctx) (__PT_REGS_CAST(ctx)->rcx)
/* Rust returns the large Result through the pointer in rdi. */
#define VL_RUST_ARG1(ctx) (__PT_REGS_CAST(ctx)->rdx)
#define VL_RUST_ARG2(ctx) (__PT_REGS_CAST(ctx)->rcx)
#define VL_RUST_ARG3(ctx) (__PT_REGS_CAST(ctx)->r8)
#endif

struct vl_slice {
	__u64 ptr, len;
};

/* `index` of a chain whose certificate has exactly `s.len` bytes. Returns 0 to stop. */
static __always_inline int vl_chain_item(__u8 kind, __u32 index, struct vl_slice s)
{
	__u32 len = vl_der_len(s.ptr, s.len);

	if (!len || len != s.len || (!index && !vl_fresh(kind, s.ptr, len)))
		return 0;
	vl_emit(kind, index, s.ptr, len);
	return 1;
}

static __always_inline void vl_go_chain(__u8 kind, __u64 list, __u64 n)
{
	for (__u32 i = 0; i < VL_CHAIN_MAX && i < n; i++) {
		struct vl_slice s;

		/* A slice has 24 bytes: pointer, length and capacity. */
		if (bpf_probe_read_user(&s, sizeof(s), (void *)(list + i * 24)) || !vl_chain_item(kind, i, s))
			return;
	}
}

/* crypto/tls.selectSignatureScheme(vers uint16, c *Certificate, ...): only
 * certificates of this process get here. The chain is the first field. */
SEC("uprobe")
int valence_go_own(struct pt_regs *ctx)
{
	struct vl_slice s;

	bpf_tail_call(ctx, &no_programs, 0);
	if (vl_target() && !bpf_probe_read_user(&s, sizeof(s), (void *)VL_GO_ARG1(ctx)))
		vl_go_chain(VL_CERT_OWN, s.ptr, s.len);
	return 0;
}

/* crypto/tls.(*Conn).verifyServerCertificate(certificates [][]byte) */
SEC("uprobe")
int valence_go_peer(struct pt_regs *ctx)
{
	bpf_tail_call(ctx, &no_programs, 0);
	if (vl_target())
		vl_go_chain(VL_CERT_PEER, VL_GO_ARG1(ctx), VL_GO_ARG2(ctx));
	return 0;
}

/* <T as rustls::verify::ServerCertVerifier>::verify_server_cert(&self,
 * end_entity: &CertificateDer, intermediates: &[CertificateDer], ...). A
 * CertificateDer has 24 bytes: the capacity or a tag, the pointer and the
 * length. Rust does not promise this, so vl_chain_item checks each value. */
SEC("uprobe")
int valence_rustls_peer(struct pt_regs *ctx)
{
	__u64 list = VL_RUST_ARG2(ctx), n = VL_RUST_ARG3(ctx);
	struct vl_slice s;

	bpf_tail_call(ctx, &no_programs, 0);
	if (!vl_target() || bpf_probe_read_user(&s, sizeof(s), (void *)(VL_RUST_ARG1(ctx) + 8)) ||
	    !vl_chain_item(VL_CERT_PEER, 0, s))
		return 0;
	for (__u32 i = 0; i < VL_CHAIN_MAX - 1 && i < n; i++) {
		if (bpf_probe_read_user(&s, sizeof(s), (void *)(list + i * 24 + 8)) ||
		    !vl_chain_item(VL_CERT_PEER, i + 1, s))
			return 0;
	}
	return 0;
}
