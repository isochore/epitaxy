/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
#pragma once
#define VALENCE_ABI_VERSION 2

enum valence_event_kind { VALENCE_EV_CONN_SUMMARY = 1, VALENCE_EV_CAPTURE_CHUNK = 2, VALENCE_EV_QUIC_DGRAM = 3 };
enum valence_outcome { VALENCE_OUT_PENDING = 0, VALENCE_OUT_OK = 1, VALENCE_OUT_ABORT_CLIENT_ALERT = 2,
	VALENCE_OUT_ABORT_SERVER_ALERT = 3, VALENCE_OUT_ABORT_CLOSE = 4, VALENCE_OUT_BLOCKED = 5, VALENCE_OUT_UNKNOWN = 6 };
enum valence_conn_state { VALENCE_ST_HANDSHAKE = 1, VALENCE_ST_DECIDED = 2, VALENCE_ST_BLOCKED = 3 };
enum valence_transport { VALENCE_TR_TCP_TLS = 1, VALENCE_TR_QUIC = 2, VALENCE_TR_SSH = 3 };
enum valence_role { VALENCE_ROLE_UNKNOWN = 0, VALENCE_ROLE_CLIENT = 1, VALENCE_ROLE_SERVER = 2 };
/* The guard of a strict server socket, until it has judged the ServerHello. */
enum valence_guard { VALENCE_GUARD_OFF = 0,
	VALENCE_GUARD_SEARCH = 1,         /* the server has not sent the start of a ServerHello */
	VALENCE_GUARD_TLS = 2 };          /* a ServerHello has started: the connection must not pass without a judgment */
enum valence_dir { VALENCE_DIR_C2S = 0, VALENCE_DIR_S2C = 1 };
enum valence_close { VALENCE_CLOSE_NONE = 0, VALENCE_CLOSE_PEER_FIN = 1, VALENCE_CLOSE_LOCAL = 2, VALENCE_CLOSE_RESET = 3 };
enum valence_quic_pkt { VALENCE_QUIC_INITIAL = 0, VALENCE_QUIC_0RTT = 1, VALENCE_QUIC_HANDSHAKE = 2,
	VALENCE_QUIC_RETRY = 3, VALENCE_QUIC_SHORT = 4, VALENCE_QUIC_VN = 5 };
enum valence_sh_phase { VALENCE_SH_MSG_HDR = 0, VALENCE_SH_FIXED, VALENCE_SH_SID_LEN, VALENCE_SH_SID_SKIP,
	VALENCE_SH_CIPHER, VALENCE_SH_COMP, VALENCE_SH_EXT_TOTAL, VALENCE_SH_EXT_HDR, VALENCE_SH_EXT_SV,
	VALENCE_SH_EXT_KS, VALENCE_SH_EXT_PSK, VALENCE_SH_EXT_SKIP, VALENCE_SH_DONE };
enum valence_counter { VALENCE_CNT_RB_DROP_EVENTS = 0, VALENCE_CNT_RB_DROP_CAPTURE, VALENCE_CNT_RB_DROP_QUIC,
	VALENCE_CNT_CAPTURE_TRUNCATED, VALENCE_CNT_DESYNC, VALENCE_CNT_STEP_LIMIT, VALENCE_CNT_STREAM_LIMIT,
	VALENCE_CNT_MALFORMED, VALENCE_CNT_MISSED_ON_LISTENER, VALENCE_CNT_STORAGE_CREATE_FAILED,
	VALENCE_CNT_IPV6_EXT_SKIPPED, VALENCE_CNT_CB_FLAGS_FAILED, VALENCE_CNT_GUARD_BLOCKED, VALENCE_CNT_MAX };
enum valence_flag {
	VALENCE_F_SH_SEEN = 1 << 0, VALENCE_F_TLS13 = 1 << 1, VALENCE_F_PSK_SELECTED = 1 << 2,
	VALENCE_F_DOWNGRADE_SENTINEL = 1 << 3, VALENCE_F_ALERT_PLAINTEXT = 1 << 4, VALENCE_F_C_FLIGHT = 1 << 5,
	/* The start of the stream did not arrive, so no ClientHello was seen. A summary with this flag
	 * is not a connection: it counts one lost segment. */
	VALENCE_F_HEAD_LOST = 1 << 6, VALENCE_F_CCS_C2S = 1 << 7, VALENCE_F_CCS_S2C = 1 << 8,
	VALENCE_F_FIN_C2S = 1 << 9, VALENCE_F_FIN_S2C = 1 << 10, VALENCE_F_DESYNC = 1 << 11,
	VALENCE_F_STREAM_LIMIT = 1 << 12, VALENCE_F_STEP_LIMIT = 1 << 13, VALENCE_F_MALFORMED = 1 << 14,
	VALENCE_F_CAPTURE_TRUNC = 1 << 15, VALENCE_F_GROUP_UNKNOWN = 1 << 16, VALENCE_F_STRICT = 1 << 17,
	/* The hook that sets one of these flags first owns the outcome, or the summary. A summary
	 * never has VALENCE_F_EMITTED. */
	VALENCE_F_DECIDED = 1 << 18, VALENCE_F_EMITTED = 1 << 19 };
enum valence_cursor_flag { VALENCE_CUR_SYNCED = 0x01, VALENCE_CUR_DESYNC = 0x02,
	VALENCE_CUR_HS_FEED = 0x04,  /* the current record feeds the ServerHello parser */
	VALENCE_CUR_CAP_DONE = 0x10 };
/* VALENCE_CHUNK_LAST is set when the stop record or the cap falls inside the skb
 * of the chunk. A stop record that starts a later skb ends the capture without it. */
enum valence_chunk_flag { VALENCE_CHUNK_LAST = 0x01, VALENCE_CHUNK_TRUNCATED = 0x02 };

struct valence_hdr { __u16 kind; __u16 abi_version; __u32 len; };  /* 8 bytes; len includes the header */

struct valence_dir_cursor {           /* 36 bytes */
	__u32 isn;                        /* sequence number of stream offset 0 */
	__u32 next_seq;                   /* first stream byte not yet consumed */
	__u32 rec_rem;                    /* payload bytes left in the current record */
	__u32 cap_off;                    /* next stream offset to capture */
	__u16 rec_len, nrec, nrec_post_sh, last_len;
	__u8  rec_type, hdr_have, hdr[5], last_type, flags, _pad[3];  /* hdr_have: 0 to 4; hdr also holds a plaintext alert body */
};

struct valence_sh_parser {            /* 52 bytes */
	__u32 msg_rem;                    /* bytes left in the handshake message */
	__u16 ext_rem, blk_rem, ext_type, skip;
	__u8  phase, need, have, buf[4], _pad[1], random[32];
};

struct valence_conn {                 /* 176 bytes, BPF_MAP_TYPE_SK_STORAGE value */
	__u64 cgroup_id, start_ns, outcome_ns;    /* outcome_ns: 0 until the outcome is decided */
	struct valence_dir_cursor dir[2]; /* indexed by enum valence_dir */
	struct valence_sh_parser sh;
	__u32 flags;
	__u16 tls_version, cipher_suite, selected_group, retrans_segs, min_tls_version;
	__u8  min_class, transport, role, state, outcome, group_class;
	__u8  alert_desc;                 /* 255 when the alert is encrypted */
	__u8  alert_from;                 /* 0 none, 1 client, 2 server; while pending, the first alert-sized
	                                     record after the client flight */
	__u8  hrr_count, close_kind, event_pending;
	__u8  guard;                      /* enum valence_guard */
	__u8  head_lost;                  /* the pending summary reports a lost first segment */
	__u8  early;                      /* the ClientHello arrived on the listener */
};

struct valence_conn_summary {         /* 112 bytes, ring buffer events */
	struct valence_hdr hdr;
	__u64 sock_cookie;                /* same value in cgroup_skb and sock_ops */
	__u64 cgroup_id, start_ns, outcome_ns;
	__u8  local_addr[16], remote_addr[16];  /* IPv4 in the first 4 bytes */
	__u32 bytes_c2s, bytes_s2c, flags;
	__u32 mss_cache;                  /* current MSS at outcome time */
	__u16 local_port, remote_port;    /* host order */
	__u16 tls_version, cipher_suite, selected_group, retrans_segs;
	__u8  family, transport, role, outcome, group_class, alert_desc, alert_from, hrr_count, close_kind, _pad[3];
};

struct valence_capture_chunk {        /* 2,080 bytes, ring buffer capture */
	struct valence_hdr hdr;
	__u64 sock_cookie;
	__u32 stream_off;                 /* offset from the first byte of this direction */
	__u16 data_len;                   /* 1 to 2,048 */
	__u8  dir, flags;                 /* enum valence_dir, enum valence_chunk_flag */
	__u64 cgroup_id;
	__u8  data[2048];
};

struct valence_quic_key { __u64 sock_cookie; __u8 peer[16]; __u16 peer_port; __u8 family, _pad[5]; };  /* 32 bytes */
struct valence_quic_flow { __u64 first_ns; __u8 n_init[2], done[2], retry_seen, vn_seen, _pad[2]; };   /* 16 bytes; index 0 ingress */

struct valence_quic_dgram {           /* 1,616 bytes, ring buffer quic */
	struct valence_hdr hdr;
	struct valence_quic_key key;
	__u64 cgroup_id;
	__u8  local_addr[16];
	__u32 version;
	__u16 dgram_len, copied_len, gso_size, local_port;  /* copied_len: min(dgram_len, 1500), 0 for SHORT */
	__u8  dir, pkt_type, _pad[2];     /* dir: 0 ingress, 1 egress; pkt_type: enum valence_quic_pkt */
	__u8  data[1536];
};

struct valence_strict { __u16 min_tls_version; __u8 min_class, _pad[5]; };  /* 8 bytes, strict_cgroups value */
struct valence_strict_sock { __u64 cgroup_id; struct valence_strict min; };  /* 16 bytes, strict_socks value */

_Static_assert(sizeof(struct valence_hdr) == 8 && sizeof(struct valence_dir_cursor) == 36, "abi");
_Static_assert(sizeof(struct valence_sh_parser) == 52 && sizeof(struct valence_conn) == 176, "abi");
_Static_assert(sizeof(struct valence_conn_summary) == 112 && sizeof(struct valence_capture_chunk) == 2080, "abi");
_Static_assert(sizeof(struct valence_quic_key) == 32 && sizeof(struct valence_quic_flow) == 16, "abi");
_Static_assert(sizeof(struct valence_quic_dgram) == 1616 && sizeof(struct valence_strict) == 8, "abi");
