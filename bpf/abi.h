/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
#pragma once
#define EPITAXY_ABI_VERSION 3

enum epitaxy_event_kind { EPITAXY_EV_CONN_SUMMARY = 1, EPITAXY_EV_CAPTURE_CHUNK = 2, EPITAXY_EV_QUIC_DGRAM = 3 };
enum epitaxy_outcome { EPITAXY_OUT_PENDING = 0, EPITAXY_OUT_OK = 1, EPITAXY_OUT_ABORT_CLIENT_ALERT = 2,
	EPITAXY_OUT_ABORT_SERVER_ALERT = 3, EPITAXY_OUT_ABORT_CLOSE = 4, EPITAXY_OUT_BLOCKED = 5, EPITAXY_OUT_UNKNOWN = 6 };
enum epitaxy_conn_state { EPITAXY_ST_HANDSHAKE = 1, EPITAXY_ST_DECIDED = 2, EPITAXY_ST_BLOCKED = 3 };
enum epitaxy_transport { EPITAXY_TR_TCP_TLS = 1, EPITAXY_TR_QUIC = 2, EPITAXY_TR_SSH = 3 };
enum epitaxy_role { EPITAXY_ROLE_UNKNOWN = 0, EPITAXY_ROLE_CLIENT = 1, EPITAXY_ROLE_SERVER = 2 };
/* The guard of a strict server socket, until it has judged the ServerHello. */
enum epitaxy_guard { EPITAXY_GUARD_OFF = 0,
	EPITAXY_GUARD_SEARCH = 1,         /* the server has not sent the start of a ServerHello */
	EPITAXY_GUARD_TLS = 2 };          /* a ServerHello has started: the connection must not pass without a judgment */
enum epitaxy_dir { EPITAXY_DIR_C2S = 0, EPITAXY_DIR_S2C = 1 };
enum epitaxy_close { EPITAXY_CLOSE_NONE = 0, EPITAXY_CLOSE_PEER_FIN = 1, EPITAXY_CLOSE_LOCAL = 2, EPITAXY_CLOSE_RESET = 3 };
enum epitaxy_quic_pkt { EPITAXY_QUIC_INITIAL = 0, EPITAXY_QUIC_0RTT = 1, EPITAXY_QUIC_HANDSHAKE = 2,
	EPITAXY_QUIC_RETRY = 3, EPITAXY_QUIC_SHORT = 4, EPITAXY_QUIC_VN = 5 };
enum epitaxy_sh_phase { EPITAXY_SH_MSG_HDR = 0, EPITAXY_SH_FIXED, EPITAXY_SH_SID_LEN, EPITAXY_SH_SID_SKIP,
	EPITAXY_SH_CIPHER, EPITAXY_SH_COMP, EPITAXY_SH_EXT_TOTAL, EPITAXY_SH_EXT_HDR, EPITAXY_SH_EXT_SV,
	EPITAXY_SH_EXT_KS, EPITAXY_SH_EXT_PSK, EPITAXY_SH_EXT_SKIP, EPITAXY_SH_DONE };
enum epitaxy_counter { EPITAXY_CNT_RB_DROP_EVENTS = 0, EPITAXY_CNT_RB_DROP_CAPTURE, EPITAXY_CNT_RB_DROP_QUIC,
	EPITAXY_CNT_CAPTURE_TRUNCATED, EPITAXY_CNT_DESYNC, EPITAXY_CNT_STEP_LIMIT, EPITAXY_CNT_STREAM_LIMIT,
	EPITAXY_CNT_MALFORMED, EPITAXY_CNT_MISSED_ON_LISTENER, EPITAXY_CNT_STORAGE_CREATE_FAILED,
	EPITAXY_CNT_IPV6_EXT_SKIPPED, EPITAXY_CNT_CB_FLAGS_FAILED, EPITAXY_CNT_GUARD_BLOCKED, EPITAXY_CNT_MAX };
enum epitaxy_flag {
	EPITAXY_F_SH_SEEN = 1 << 0, EPITAXY_F_TLS13 = 1 << 1, EPITAXY_F_PSK_SELECTED = 1 << 2,
	EPITAXY_F_DOWNGRADE_SENTINEL = 1 << 3, EPITAXY_F_ALERT_PLAINTEXT = 1 << 4, EPITAXY_F_C_FLIGHT = 1 << 5,
	/* The start of the stream did not arrive, so no ClientHello was seen. A summary with this flag
	 * is not a connection: it counts one lost segment. */
	EPITAXY_F_HEAD_LOST = 1 << 6, EPITAXY_F_CCS_C2S = 1 << 7, EPITAXY_F_CCS_S2C = 1 << 8,
	EPITAXY_F_FIN_C2S = 1 << 9, EPITAXY_F_FIN_S2C = 1 << 10, EPITAXY_F_DESYNC = 1 << 11,
	EPITAXY_F_STREAM_LIMIT = 1 << 12, EPITAXY_F_STEP_LIMIT = 1 << 13, EPITAXY_F_MALFORMED = 1 << 14,
	EPITAXY_F_CAPTURE_TRUNC = 1 << 15, EPITAXY_F_GROUP_UNKNOWN = 1 << 16, EPITAXY_F_STRICT = 1 << 17,
	/* The hook that sets one of these flags first owns the outcome, or the summary. A summary
	 * never has EPITAXY_F_EMITTED. */
	EPITAXY_F_DECIDED = 1 << 18, EPITAXY_F_EMITTED = 1 << 19 };
enum epitaxy_cursor_flag { EPITAXY_CUR_SYNCED = 0x01, EPITAXY_CUR_DESYNC = 0x02,
	EPITAXY_CUR_HS_FEED = 0x04,  /* the current record feeds the ServerHello parser */
	EPITAXY_CUR_CAP_DONE = 0x10 };
/* EPITAXY_CHUNK_LAST is set when the stop record or the cap falls inside the skb
 * of the chunk. A stop record that starts a later skb ends the capture without it. */
enum epitaxy_chunk_flag { EPITAXY_CHUNK_LAST = 0x01, EPITAXY_CHUNK_TRUNCATED = 0x02 };

struct epitaxy_hdr { __u16 kind; __u16 abi_version; __u32 len; };  /* 8 bytes; len includes the header */

struct epitaxy_dir_cursor {           /* 36 bytes */
	__u32 isn;                        /* sequence number of stream offset 0 */
	__u32 next_seq;                   /* first stream byte not yet consumed */
	__u32 rec_rem;                    /* payload bytes left in the current record */
	__u32 cap_off;                    /* next stream offset to capture */
	__u16 rec_len, nrec, nrec_post_sh, last_len;
	__u8  rec_type, hdr_have, hdr[5], last_type, flags, _pad[3];  /* hdr_have: 0 to 4; hdr also holds a plaintext alert body */
};

struct epitaxy_sh_parser {            /* 52 bytes */
	__u32 msg_rem;                    /* bytes left in the handshake message */
	__u16 ext_rem, blk_rem, ext_type, skip;
	__u8  phase, need, have, buf[4], _pad[1], random[32];
};

struct epitaxy_conn {                 /* 176 bytes, BPF_MAP_TYPE_SK_STORAGE value */
	__u64 cgroup_id, start_ns, outcome_ns;    /* outcome_ns: 0 until the outcome is decided */
	struct epitaxy_dir_cursor dir[2]; /* indexed by enum epitaxy_dir */
	struct epitaxy_sh_parser sh;
	__u32 flags;
	__u16 tls_version, cipher_suite, selected_group, retrans_segs, min_tls_version;
	__u8  min_class, transport, role, state, outcome, group_class;
	__u8  alert_desc;                 /* 255 when the alert is encrypted */
	__u8  alert_from;                 /* 0 none, 1 client, 2 server; while pending, the first alert-sized
	                                     record after the client flight */
	__u8  hrr_count, close_kind, event_pending;
	__u8  guard;                      /* enum epitaxy_guard */
	__u8  early;                      /* the ClientHello arrived on the listener */
	__u8  _pad;
};

struct epitaxy_conn_summary {         /* 112 bytes, ring buffer events */
	struct epitaxy_hdr hdr;
	__u64 sock_cookie;                /* same value in cgroup_skb and sock_ops */
	__u64 cgroup_id, start_ns, outcome_ns;
	__u8  local_addr[16], remote_addr[16];  /* IPv4 in the first 4 bytes */
	__u32 bytes_c2s, bytes_s2c, flags;
	__u32 mss_cache;                  /* current MSS at outcome time */
	__u16 local_port, remote_port;    /* host order */
	__u16 tls_version, cipher_suite, selected_group, retrans_segs;
	__u8  family, transport, role, outcome, group_class, alert_desc, alert_from, hrr_count, close_kind, _pad[3];
};

struct epitaxy_capture_chunk {        /* 2,080 bytes, ring buffer capture */
	struct epitaxy_hdr hdr;
	__u64 sock_cookie;
	__u32 stream_off;                 /* offset from the first byte of this direction */
	__u16 data_len;                   /* 1 to 2,048 */
	__u8  dir, flags;                 /* enum epitaxy_dir, enum epitaxy_chunk_flag */
	__u64 cgroup_id;
	__u8  data[2048];
};

/* Not the socket cookie: a server can receive and send the packets of a connection on different sockets. */
struct epitaxy_quic_key { __u64 cgroup_id; __u8 peer[16]; __u16 peer_port, local_port; __u8 family, _pad[3]; };  /* 32 bytes */

struct epitaxy_quic_flow {            /* 40 bytes; index 0 ingress */
	__u64 odcid[2];                   /* the first 8 bytes of the connection IDs that the client chose or got in a Retry */
	__u64 scid[2];                    /* the same of the source connection ID of each direction */
	__u8  n_init[2], done[2];
	__u8  new_dcid;                   /* after a Retry or a version negotiation: the next Initial can have a new ID */
	__u8  _pad[3];
};
enum epitaxy_quic_start { EPITAXY_QUIC_START_NONE = 0,
	EPITAXY_QUIC_START_NEW,           /* the datagram created the flow */
	EPITAXY_QUIC_START_REUSE };       /* a new connection replaced an earlier one with the same addresses and ports */

struct epitaxy_quic_dgram {           /* 1,616 bytes, ring buffer quic */
	struct epitaxy_hdr hdr;
	struct epitaxy_quic_key key;
	__u64 cgroup_id;
	__u8  local_addr[16];
	__u32 version;
	__u16 dgram_len, copied_len, gso_size, local_port;  /* copied_len: min(dgram_len, 1500), 0 for SHORT */
	__u8  dir, pkt_type, start, _pad; /* dir: 0 ingress, 1 egress; pkt_type, start: enum epitaxy_quic_pkt, _start */
	__u8  data[1536];
};

struct epitaxy_strict { __u16 min_tls_version; __u8 min_class, _pad[5]; };  /* 8 bytes, strict_cgroups value */
struct epitaxy_strict_sock { __u64 cgroup_id; struct epitaxy_strict min; };  /* 16 bytes, strict_socks value */

_Static_assert(sizeof(struct epitaxy_hdr) == 8 && sizeof(struct epitaxy_dir_cursor) == 36, "abi");
_Static_assert(sizeof(struct epitaxy_sh_parser) == 52 && sizeof(struct epitaxy_conn) == 176, "abi");
_Static_assert(sizeof(struct epitaxy_conn_summary) == 112 && sizeof(struct epitaxy_capture_chunk) == 2080, "abi");
_Static_assert(sizeof(struct epitaxy_quic_key) == 32 && sizeof(struct epitaxy_quic_flow) == 40, "abi");
_Static_assert(sizeof(struct epitaxy_quic_dgram) == 1616 && sizeof(struct epitaxy_strict) == 8, "abi");
