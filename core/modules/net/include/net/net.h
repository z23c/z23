/* Copyright (c) 2009-2010 Satoshi Nakamoto
 * Copyright (c) 2009-2014 The Bitcoin Core developers
 * Copyright 2026 Rhett Creighton - Apache License 2.0
 * Distributed under the MIT software license, see the accompanying
 * file COPYING or http://www.opensource.org/licenses/mit-license.php. */

#ifndef ZCL_NET_H
#define ZCL_NET_H

#include "net/netaddr.h"
#include "net/netbase.h"
#include "net/protocol.h"
#include "net/fast_sync.h"
#include "net/addrman.h"
#include "net/peer_bandwidth.h"
#include "net/noise_transport.h"
#include "bloom/bloom.h"
#include "core/uint256.h"
#include "event/event.h"
#include "util/sync.h"
#include <stdbool.h>
#include <stdatomic.h>
#include <stdint.h>

#define MAX_INV_SZ 50000
#define MAX_ADDR_TO_SEND 1000
#define MAX_PROTOCOL_MESSAGE_LENGTH (2 * 1024 * 1024)
#define MAX_SUBVERSION_LENGTH 256
#define DEFAULT_MAX_PEER_CONNECTIONS 125
#define MAX_OUTBOUND_CONNECTIONS 8

/* Single source of truth for the healthy-outbound peer floor. Below this
 * many fully-handshaked, block-serving outbound peers the node is
 * eclipse-exposed and cannot cross-check its tip, so every liveness surface
 * treats it as a first-class breach: the connman dialer backfills
 * aggressively (connman.c thread_open_connections + the dns-seed loop), the
 * net supervisor child fires on_stall + kicks discovery
 * (app/supervisors net_supervisor.c), and the peer_floor_violated condition
 * escalates toward operator_needed (app/conditions peer_floor_violated.c).
 * These four sites used to each hardcode their own 2-or-3 literal; they now
 * all read this constant so the floor can never drift out of agreement
 * (lint gate check-peer-floor-single-source pins it). */
#define ZCL_PEER_FLOOR_HEALTHY 3
#define NETWORK_UPGRADE_PEER_PREFERENCE_BLOCK_PERIOD (24 * 24 * 3)
#define DUMP_ADDRESSES_INTERVAL 900
#define MAPASKFOR_MAX_SZ MAX_INV_SZ
#define SETASKFOR_MAX_SZ (2 * MAX_INV_SZ)
#define BIP0031_VERSION 60000
#define INIT_PROTO_VERSION 209

typedef int32_t node_id_t;

/* Longest a quarantined plaintext inbound link may stay open. */
#define P2P_NOISE_QUARANTINE_SECS 10

/* The first request owns the causal disconnect record until cleanup.  Keep
 * reason and source typed so recovery policy and telemetry never have to infer
 * cause from a final generic "cleanup" string. */
enum p2p_disconnect_reason {
    P2P_DISCONNECT_NONE = 0,
    P2P_DISCONNECT_REMOTE_CLOSE,
    P2P_DISCONNECT_IO_ERROR,
    P2P_DISCONNECT_TRANSPORT_ERROR,
    P2P_DISCONNECT_MESSAGE_PARSE,
    P2P_DISCONNECT_CONNECT_TIMEOUT,
    P2P_DISCONNECT_HANDSHAKE_TIMEOUT,
    P2P_DISCONNECT_PONG_TIMEOUT,
    P2P_DISCONNECT_HARD_SILENCE,
    P2P_DISCONNECT_PROTOCOL_VIOLATION,
    P2P_DISCONNECT_RESOURCE_LIMIT,
    P2P_DISCONNECT_SYNC_STALL,
    P2P_DISCONNECT_POLICY_ROTATION,
    P2P_DISCONNECT_FEELER_COMPLETE,
    P2P_DISCONNECT_FEELER_TIMEOUT,
    P2P_DISCONNECT_SELF_CONNECTION,
    P2P_DISCONNECT_NOISE_UPGRADE,
    P2P_DISCONNECT_EVICTED,
    P2P_DISCONNECT_APPLICATION,
    P2P_DISCONNECT_LOCAL_SHUTDOWN,
    P2P_DISCONNECT_REASON_COUNT,
};

enum p2p_disconnect_source {
    P2P_DISCONNECT_SOURCE_UNKNOWN = 0,
    P2P_DISCONNECT_SOURCE_SOCKET,
    P2P_DISCONNECT_SOURCE_MESSAGE_HANDLER,
    P2P_DISCONNECT_SOURCE_KEEPALIVE,
    P2P_DISCONNECT_SOURCE_DIAL_SCHEDULER,
    P2P_DISCONNECT_SOURCE_SYNC,
    P2P_DISCONNECT_SOURCE_PEER_POLICY,
    P2P_DISCONNECT_SOURCE_RESOURCE_GOVERNOR,
    P2P_DISCONNECT_SOURCE_APPLICATION,
    P2P_DISCONNECT_SOURCE_SHUTDOWN,
    P2P_DISCONNECT_SOURCE_COUNT,
};

struct block;  /* forward decl for BIP152 pending compact block state */

enum local_addr_score {
    LOCAL_NONE = 0,
    LOCAL_IF,
    LOCAL_BIND,
    LOCAL_UPNP,
    LOCAL_MANUAL,
    LOCAL_MAX
};

struct local_service_info {
    int score;
    uint16_t port;
};

struct node_stats {
    node_id_t nodeid;
    uint64_t services;
    int64_t last_send;
    int64_t last_recv;
    int64_t time_connected;
    int64_t time_offset;
    char addr_name[256];
    int version;
    char clean_sub_ver[MAX_SUBVERSION_LENGTH];
    bool inbound;
    int starting_height;
    uint64_t send_bytes;
    uint64_t recv_bytes;
    bool whitelisted;
    double ping_time;
    double ping_wait;
    char addr_local[72];
};

struct net_message {
    bool in_data;
    uint8_t hdr_buf[MSG_HEADER_SIZE];
    struct msg_header hdr;
    unsigned char expected_msgstart[MESSAGE_START_SIZE];
    unsigned int hdr_pos;
    uint8_t *recv_data;
    size_t recv_alloc;
    unsigned int data_pos;
    int64_t time_usec;
};

void net_message_init(struct net_message *msg,
                      const unsigned char msgstart[MESSAGE_START_SIZE]);
void net_message_free(struct net_message *msg);
bool net_message_complete(const struct net_message *msg);
int net_message_read_header(struct net_message *msg,
                            const char *pch, unsigned int nbytes);
int net_message_read_data(struct net_message *msg,
                          const char *pch, unsigned int nbytes);

/* Framing-layer failure codes. Both abort the frame; they differ only in
 * WHOSE fault it was.
 *
 *   -1 (NET_FRAME_ERR_PEER)  the bytes on the wire were wrong: bad start
 *                            magic, or a declared size over the protocol
 *                            cap. The peer's doing — score it.
 *   -2 (NET_FRAME_ERR_LOCAL) we could not stage a frame that was legal on
 *                            the wire: the process-wide recv budget was
 *                            already full, or realloc failed. Neither is
 *                            evidence about this peer.
 *
 * The recv budget is shared across every connection and the allocator
 * answers to whatever else the machine is doing, so charging either to the
 * sender means a busy or memory-pressured box hands out ban-score to the
 * honest peers that happen to be talking to it at the time. The resource
 * defence is unchanged — the frame is still refused and the connection
 * still fails — we simply stop calling it misbehaviour. */
#define NET_FRAME_ERR_PEER  (-1)
#define NET_FRAME_ERR_LOCAL (-2)

/* process-wide recv queue byte budget. net_recv_total_bytes
 * returns the current sum of outstanding msg->recv_alloc across every
 * net_message. net_recv_total_bytes_cap() returns the configured
 * ceiling (env ZCL_MAX_RECVBUFFER_TOTAL_BYTES, default 256 MiB). When
 * adding a new message's allocation would exceed the cap,
 * net_message_read_data fails with NET_FRAME_ERR_LOCAL instead of
 * triggering the allocation. */
size_t net_recv_total_bytes(void);
size_t net_recv_total_bytes_cap(void);

struct send_segment {
    uint8_t *data;
    size_t size;
    struct send_segment *next;
    uint64_t enqueued_ns;
    size_t plain_size; /* queued P2P frame, before conversion to wire bytes */
    uint64_t stream_id;
    uint64_t bulk_sequence; /* DATA sequence, or the last DATA before CLOSE */
};

struct send_plain_queue {
    struct send_segment *head, *tail;
};

/* Free a send_segment AND release its bytes from the process-wide send
 * budget. Every drain/disconnect path must use this rather than a raw
 * free(), or g_send_total_bytes leaks. */
void send_segment_free(struct send_segment *seg);

struct p2p_node;
struct connman;

/* Process-wide send-queue byte budget — the symmetric mirror of the
 * recv budget above. net_send_total_bytes() is the current sum of every
 * live send_segment->size across all peers; net_send_total_bytes_cap()
 * is the configured process ceiling (env ZCL_MAX_SENDBUFFER_TOTAL_BYTES,
 * default 512 MiB) and net_send_peer_bytes_cap() the per-peer ceiling
 * (env ZCL_MAX_SENDBUFFER_PEER_BYTES, default 32 MiB). net_send_over_budget()
 * is true when this peer's buffered send bytes exceed the per-peer cap OR
 * the process-wide total is at/over the cap; whitelisted peers are exempt.
 * Serving loops (e.g. process_getdata) consult it to pause serving — they
 * must NOT disconnect, the peer is within protocol and they finish the work later. */
size_t net_send_total_bytes(void);
size_t net_send_total_bytes_cap(void);
size_t net_send_peer_bytes_cap(void);
bool net_send_over_budget(const struct p2p_node *node);

/* Hard per-peer ceiling, 2 × net_send_peer_bytes_cap(). The cap above is
 * ADVISORY — a serve path has to remember to ask, and only one in the tree
 * does — so this one is enforced where bytes actually enter the queue
 * (p2p_node_end_message / p2p_node_queue_raw) and no serve path can opt
 * out of it. Past it the segment is refused and the peer is disconnected
 * with P2P_DISCONNECT_RESOURCE_LIMIT. A peer with an EMPTY queue always
 * gets to send one message whatever its size, so a small operator-set cap
 * bounds memory instead of wedging the connection. There is no deadline in
 * any of this: it bounds resources, never a peer's speed. */
size_t net_send_peer_bytes_hard_cap(void);

/* Onion ingress: the local P2P listener port that Tor forwards inbound
 * hidden-service streams to, or 0 when this node has no such route
 * installed. Armed/disarmed by tor_integration.c.
 *
 * Every Tor-forwarded inbound peer arrives as a plain TCP connection from
 * 127.0.0.1, so on an onion-reachable node a loopback source address is no
 * longer evidence of a same-host peer, and must not buy the trusted-peer
 * exemption from peer_misbehaving(). net_peer_is_onion_ingress() is true
 * for an INBOUND peer with a loopback source that was accepted on that
 * listener. Arming can only ever remove a trust exemption, never grant
 * one; the explicit escape for a genuine multi-node host is to whitelist
 * the listener. */
void net_set_onion_ingress_port(uint16_t local_port);
uint16_t net_onion_ingress_port(void);
bool net_peer_is_onion_ingress(const struct p2p_node *node);

/* reason is a short human-readable label ("threshold reached: <offence>"
 * etc, truncated) captured at ban time purely for operator diagnosis
 * (`z23 core network peers incidents` / node.log) — it is never matched
 * against on reload, so renaming an offence string cannot break restore. */
#define BAN_ENTRY_REASON_MAX 32
struct ban_entry {
    struct net_addr addr;
    uint8_t prefix_len;
    int64_t ban_until;
    int32_t score_at_ban;
    char reason[BAN_ENTRY_REASON_MAX];
};

#define MAX_BAN_ENTRIES 4096
/* Hard cap on the IN-MEMORY ban table (nm->banned[]). The list is attacker-
 * influenced state — every auto-ban is provoked by a peer — so its size and
 * the disk traffic it causes may not scale with how many bans an attacker can
 * fire. At the cap an insert evicts the soonest-expiring AUTO entry; manual
 * entries are never evicted (see ban_addr_ex()). Smaller than
 * MAX_BAN_ENTRIES (the persisted-file guard) on purpose: a persisted table
 * larger than the live cap simply keeps its first NET_BAN_TABLE_MAX rows. */
#define NET_BAN_TABLE_MAX 2048
#define MAX_WHITELIST_ENTRIES 256
#define MAX_RECV_MESSAGES 1024
#define MAX_ASKFOR_ENTRIES 50000
#define MAX_INVENTORY_KNOWN 50000

/* Bytes reserved per peer for the ONE deferred getheaders payload parked for
 * replay (see getheaders_deferred_req in struct p2p_node below). A getheaders
 * payload is nVersion (4) + the locator's compact_size (<= 3 for the counts
 * this node accepts) + MAX_LOCATOR_HASHES (64) * 32 + hash_stop (32) = 2087
 * bytes at this node's own ceiling; rounded up so the 65-entry locators some
 * legacy MagicBean peers send still fit whole. Fixed, never allocated: at the
 * 125-peer default this is ~272 KB of node state that the hostile path cannot
 * grow. An oversized payload is simply not parked. */
#define GETHEADERS_DEFERRED_REQ_MAX_BYTES 2176

/* Block requests held per peer when the send budget or a snapshot serve stops
 * a getdata (see getdata_kept in struct p2p_node below). zclassicd keeps at
 * most MAX_BLOCKS_IN_TRANSIT_PER_PEER = 16 blocks in flight from one peer, so
 * an honest legacy peer always fits. Past this a request gets notfound. */
#define GETDATA_KEPT_BLOCKS_MAX 16

struct askfor_entry {
    int64_t request_time;
    struct inv_item inv;
};

struct p2p_node {
    /* Cross-thread publication barrier: writers release-store state after
     * filling handshake metadata; diagnostic readers acquire-load it before
     * copying services/version/height/subversion.  Transition validation is
     * serialized in peer_set_state_checked(). */
    _Atomic enum peer_state state; /* explicit state machine — use peer_set_state_checked() */
    uint64_t services;
    zcl_socket_t socket;
    struct connman *owner; /* fixed at creation, outlives this peer */

    struct send_segment *send_head;
    struct send_segment *send_tail;
    struct send_plain_queue prio_plain;
    struct send_plain_queue bulk_plain;
    uint64_t next_bulk_sequence;
    size_t send_size;
    size_t send_offset;
    uint64_t reactor_send_oldest_ns; /* detached wire/plain batch, under cs_send */
    uint64_t drain_sample_start_ns, drain_sample_bytes, drain_rate_Bps;
    size_t bulk_hi_bytes, bulk_lo_bytes;
    bool bulk_send_paused;
    _Atomic uint64_t send_bytes;
    zcl_mutex_t cs_send;

    struct net_message *recv_msgs;
    size_t recv_msg_head;
    size_t recv_msg_count;
    size_t recv_msg_cap;
    size_t recv_handshake_queued;
    struct net_message *recv_prio;
    size_t recv_prio_head, recv_prio_count, recv_prio_cap;
    unsigned int recv_prio_streak;
    _Atomic uint64_t recv_bytes;
    int recv_version;
    zcl_mutex_t cs_recv;

    _Atomic int64_t last_send;
    _Atomic int64_t last_recv;
    /* Non-zero (wall-clock seconds) while a plaintext inbound link to a
     * NODE_NOISE_HYBRID peer is quarantined: received messages are left
     * unprocessed and nothing is relayed until the dialer upgrades to Noise or
     * the P2P_NOISE_QUARANTINE_SECS deadline expires. Written by the message
     * thread, read by the socket thread. */
    _Atomic int64_t noise_quarantine_since;
    int64_t time_connected;
    int64_t time_offset;
    struct net_address addr;
    char addr_name[256];
    /* Exact local listener port which accepted this inbound TCP stream.
     * Zero for outbound peers. This proves listener ingress, not by itself
     * that Tor supplied the stream. */
    uint16_t accepted_local_port;
    struct net_service addr_local;
    /* For an inbound connection, the peer's version.addr_from is its stable
     * listening endpoint while addr.svc contains the socket's ephemeral
     * source port. Valid only when the advertised IP matches the connected
     * IP; consumers may then resolve reciprocal-dial ownership exactly. */
    struct net_service advertised_service;
    bool advertised_service_valid;
    _Atomic int version; /* May arrive after a legacy peer's verack. */
    char sub_ver[MAX_SUBVERSION_LENGTH];
    char clean_sub_ver[MAX_SUBVERSION_LENGTH];
    bool whitelisted;
    bool one_shot;
    /* Feeler probe (Bitcoin Core pattern): a short-lived outbound dial that
     * completes the version handshake to validate an addrman NEW-table
     * address, then is torn down. Feelers are EXCLUDED from every outbound
     * slot / healthy-floor count so they never satisfy or perturb the floor
     * logic; the open-connections thread sweeps completed feelers, marks the
     * address addrman_good, and disconnects them. Zero-initialised by
     * p2p_node_create (calloc). */
    bool is_feeler;
    bool client;
    bool inbound;
    bool network_node;
    _Atomic bool disconnect;
    _Atomic int disconnect_reason;  /* enum p2p_disconnect_reason */
    _Atomic int disconnect_source;  /* enum p2p_disconnect_source */
    uint64_t endpoint_generation;
    _Atomic uint64_t disconnect_endpoint_generation;
    bool relay_txes;
    bool sent_addr;
    int ref_count;
    node_id_t id;

    struct uint256 hash_continue;
    _Atomic int starting_height; /* May arrive after a legacy peer's verack. */
    /* The highest block height this peer has shown us: its announced start height, raised to the height of the last
     * header of every batch we accepted from it. -1 until known. Bookkeeping for getpeerinfo only; no validation,
     * acceptance or scoring reads it. Written by the message thread, read under cs_nodes by the RPC. */
    _Atomic int best_height;

    struct net_address *addr_to_send;
    size_t addr_to_send_count;
    size_t addr_to_send_cap;
    struct rolling_bloom_filter addr_known;
    bool get_addr;

    /* Mempool sync-on-connect (msg_tx.c::msg_tx_maybe_request_mempool):
     * set the instant we queue our one outbound "mempool" pull for this
     * peer so a later duplicate verack (or any other call site) never
     * sends a second request. */
    bool mempool_requested;

    /* Per-peer addr-message rate limit (msgprocessor_inv.c::process_addr).
     * Admission is always capped at MAX_ADDR_TO_SEND. During staggered
     * rollout, a ZCL23 peer may use the bounded historical 2500-entry wire
     * envelope; its rate window also accommodates that one eager batch plus
     * the ordinary getaddr response and announcement batches. Every wire
     * entry still counts here and excess entries are parsed but not admitted.
     * Fixed window: addr_rate_window_count
     * accumulates entries received since addr_rate_window_start; once the
     * window rolls over (ADDR_RATE_WINDOW_SECS) it resets. Zero-initialised
     * (memset in p2p_node_create) so window_start==0 correctly reads as "no
     * window yet" on the very first addr message. */
    int64_t addr_rate_window_start;
    uint32_t addr_rate_window_count;

    /* Per-peer bound on transactions we could not verify
     * (msg_tx.c::msg_tx_accept, TX_ACCEPT_UNVERIFIABLE). Same fixed-window
     * shape as the addr limit above. An unverifiable transaction is our
     * failure, not the sender's, so it earns no ban-score — this counter is
     * what stops "no ban-score" from meaning "unlimited free traffic" while
     * our verifying keys are absent. Zero-initialised by p2p_node_create
     * (calloc), so window_start==0 reads as "no window yet". */
    int64_t unverifiable_tx_window_start;
    uint32_t unverifiable_tx_window_count;

    /* Per-peer mempool-conflict rate window (msg_tx.c::msg_tx_accept).
     * Single/occasional conflicts happen legitimately on zclassicd peers
     * around block and expiry boundaries (0 DoS score in zclassicd); only
     * a sustained conflict flood in one window is scored as FLOOD. */
    int64_t conflict_tx_window_start;
    uint32_t conflict_tx_window_count;
    int64_t retry_tx_window_start;
    uint32_t retry_tx_window_count;
    /* Local failures must never consume the scored retry allowance. */
    int64_t internal_tx_window_start;
    uint32_t internal_tx_window_count;

    /* Per-peer getheaders SERVE window
     * (msg_headers.c::process_getheaders). Same fixed-window shape as the
     * addr limit above: getheaders_rate_window_count accumulates requests
     * this node ANSWERED since getheaders_rate_window_start, and the whole
     * window resets once GETHEADERS_SERVE_WINDOW_SECS have elapsed. Beyond
     * the allowance the request is DEFERRED — no reply, no disconnect, no
     * offence: an honest peer never reaches the gate, so a punishment there
     * could only hurt a peer we mis-measured. Zero-initialised by
     * p2p_node_create (calloc), so window_start==0 reads as "no window yet";
     * and because the state dies with the connection, a reconnecting peer
     * starts from a fresh window exactly like any other per-peer slot here. */
    int64_t getheaders_rate_window_start;
    uint32_t getheaders_rate_window_count;

    /* The ONE getheaders request that serve window deferred, parked so it can
     * be answered once the window rolls (msg_headers.c::
     * getheaders_park_deferred / getheaders_replay_deferred, driven from
     * msgprocessor.c::msg_send_messages).
     *
     * A defer is silent by design — no reply, no offence. A ZCL23 peer
     * re-asks on its own scheduler poll, so silence costs it a poll. A stock
     * legacy client (Bitcoin-Core-0.11 lineage: MAX_HEADERS_RESULTS=160, no
     * `sendheaders`, no headers-sync timeout) only sends its next getheaders
     * after a full reply to the last one, and has no retry timer: a deferred
     * request leaves it with nothing in flight and nothing to wake it, so it
     * stalls until an unrelated block inv arrives — minutes per exhausted
     * window, and a bootstrapping client can lose a quarter hour that way.
     * Parking the request bytes lets this node, not the peer, close that gap.
     *
     * The replay draws an admission from the NEW window exactly like any
     * other request, so the header budget is untouched; only the rate-window
     * defer arms the slot (the snapshot-serving defer does not), and the slot
     * is disarmed before the replay runs — or by any request of the peer's
     * that gets served first, since its newest ask supersedes the parked one
     * — so a peer gets at most one replay per window and a request/defer
     * loop cannot form. The one replay of a locator the peer has moved past
     * is the ask it could not have answered anyway: an empty or oversized
     * request is never parked and never evicts the park it found (see
     * getheaders_park_deferred). Fixed bytes, so the hostile path allocates
     * nothing; zero-initialised by p2p_node_create (calloc), where len==0
     * reads as "nothing parked", and, like the window above, the whole slot
     * dies with the connection.
     *
     * Written and read only on the single message-handler thread (the
     * dispatcher and the send tick both run there), so no lock. */
    uint8_t getheaders_deferred_req[GETHEADERS_DEFERRED_REQ_MAX_BYTES];
    uint16_t getheaders_deferred_len;
    int64_t getheaders_deferred_replay_after;

    /* Blocks this peer asked for that the send budget or a snapshot serve stopped,
     * oldest first, served from the send tick once the serve is over and the peer
     * is under budget (msg_blocks.c::getdata_replay_kept). zclassicd does not ask again and ignores notfound,
     * so nobody else would finish them. Fixed bytes, so the hostile path
     * allocates nothing; zero-initialised by p2p_node_create (calloc), where a
     * count of 0 means nothing is kept, and gone with the connection. Written
     * and read only on the single message-handler thread, so no lock. */
    struct uint256 getdata_kept[GETDATA_KEPT_BLOCKS_MAX];
    uint8_t getdata_kept_count;

    struct inv_item *inventory_to_send;
    size_t inventory_to_send_count;
    size_t inventory_to_send_cap;
    struct uint256 *inventory_known_hashes;
    size_t inventory_known_count;
    size_t inventory_known_cap;
    /* O(1) membership index over inventory_known_hashes: open-addressing
     * slots holding ring_position+1 (0 = empty), kept at load <= 1/2 and
     * rebuilt only on the ring's two structural changes (capacity realloc,
     * oldest-half eviction). NULL means "index unavailable" — lookups then
     * fall back to a linear scan with identical semantics. */
    uint32_t *inventory_known_slots;
    size_t inventory_known_slot_mask;   /* table length - 1; 0 = none */
    zcl_mutex_t cs_inventory;

    struct uint256 *askfor_set;
    size_t askfor_set_count;
    size_t askfor_set_cap;
    struct askfor_entry *askfor_map;
    size_t askfor_map_count;
    size_t askfor_map_cap;

    struct bloom_filter *pfilter;
    zcl_mutex_t cs_filter;

    uint64_t ping_nonce_sent;
    int64_t ping_usec_start;
    int64_t ping_usec_time;
    int64_t min_ping_usec_time;
    bool ping_queued;
    /* Socket/message threads share these monotonic stamps.  last_recv remains
     * wall time solely for protocol-compatible operator statistics. */
    _Atomic int64_t connected_monotonic_us;
    _Atomic int64_t last_activity_monotonic_us;
    _Atomic int64_t keepalive_ping_sent_monotonic_us;
    bool prefer_headers;
    bool send_compact;

    /* BIP152: pending compact block reconstruction (at most one per peer) */
    struct block *compact_pending_block;       /* partial block from cmpctblock */
    struct uint256 compact_pending_hash;       /* block hash we're waiting for */
    uint64_t *compact_missing_indices;         /* which tx slots are empty */
    size_t compact_num_missing;                /* count of missing indices */
    int64_t compact_request_time;              /* when getblocktxn was sent (timeout) */

    /* Cross-thread: the msg-handler thread writes these (no cs_nodes) while
     * the self_heal thread reads/resets them (under cs_nodes). cs_nodes gives
     * zero mutual exclusion because one side never takes it, so make them
     * _Atomic and use relaxed atomics at every site. This removes torn reads
     * / lost stall-counter updates without changing any net policy (these are
     * heuristic stall counters; relaxed ordering is sufficient). */
    _Atomic int64_t last_getheaders_time;
    _Atomic int     getheaders_stale_count;   /* consecutive empty header batches */

    /* Per-peer header delivery tracking (stall detection). Same cross-thread
     * rationale as above — _Atomic + relaxed. */
    _Atomic int64_t  last_useful_headers_time;  /* last time peer delivered accepted headers */
    uint64_t total_headers_delivered;   /* lifetime count of accepted headers from peer */
    /* Last time we answered an all-rejected (bad-prevblk) headers batch from
     * this peer with a recovery getheaders probe from our best header.
     * Per-peer rate limit (SYNC_REJECT_PROBE_INTERVAL_SECS) so a peer serving
     * unconnectable headers cannot make us ping-pong getheaders. */
    _Atomic int64_t  last_reject_probe_time;
    /* An all-rejected bad-prevblk batch means the peer is likely AHEAD of us
     * (missed intermediate headers) and the conversation has no follow-up
     * trigger once the announcement burst ends. Pending stays set until any
     * batch from this peer accepts a header again; the periodic per-peer
     * tick (msg_send_messages) re-fires the probe under last_reject_probe_time's
     * rate limit while pending. */
    _Atomic bool     reject_probe_pending;

    _Atomic int misbehavior;  /* cumulative misbehavior score; banned at 100 */
    /* Monotonic timestamp (ms since UNIX epoch) of last accepted / valid
     * message from this peer. Used by peer_scoring.c to decay `misbehavior`
     * when a peer has been behaving. 0 means "never" — treated as "now"
     * on first decay call so freshly-connected peers don't get a free
     * score drop. */
    _Atomic int_least64_t peer_score_last_good_ms;

    /* Framing-layer offence tag (holds an enum peer_offence value; 0 =
     * PEER_OFFENCE_NONE). The message framing parse functions
     * (net_message_read_header / net_message_read_data) and
     * p2p_node_receive_bytes run WITHOUT a net_manager back-pointer, so they
     * cannot call peer_scoring_record() directly. Instead p2p_node_receive_bytes
     * tags the offence here; the connman receive caller (which holds nm) drains
     * it exactly once via p2p_node_score_framing_offence() — the single scoring
     * point, disjoint from the pure parse code. Atomic because the tag is set
     * on the recv path and drained by the same thread but must never tear. */
    _Atomic int framing_offence;

    /* connection quality metrics */
    int64_t last_block_time;  /* timestamp of last valid block received */
    int64_t last_tx_time;     /* timestamp of last novel tx accepted from this peer */
    int64_t avg_latency_us;   /* rolling average ping latency in microseconds */
    int blocks_received;      /* count of valid blocks from this peer */

    /* zclassic23 fast sync state (tracked via enum peer_state) */
    uint64_t zsync_offset;    /* total UTXOs received/sent (progress) */
    uint64_t zsync_total;     /* total UTXOs expected */
    uint64_t zsync_sent;      /* chunks sent so far */
    uint8_t zsync_cursor_txid[32]; /* keyset cursor: last txid sent (legacy) */
    int32_t zsync_cursor_vout;     /* keyset cursor: last vout sent (legacy) */
    bool zsync_cursor_valid;       /* true after first batch (legacy) */
    int64_t zsync_file_offset;     /* byte offset into pre-serialized snapshot */
    int64_t zsync_file_size;       /* total bytes in snapshot file */
    uint8_t zsync_offered_root[32]; /* SHA3 root from offer (verify on end) */
    uint8_t zsync_offered_mmr[32];  /* MMR root from offer (PoW chain proof) */
    int32_t zsync_offered_height;   /* height of offered snapshot */
    uint8_t zsync_offered_block[32]; /* block hash of offered snapshot */
    uint64_t zsync_offered_count;   /* UTXO count in offered snapshot */
    uint64_t zsync_offer_version;   /* offer cache generation sent to peer */
    uint64_t zsync_snapshot_version; /* snapshot buffer generation sent to peer */

    /* Swarm parallel chunk sync state (UTXO) */
    bool swarm_manifest_sent;     /* sent once at the handshake; holds nothing up */
    bool swarm_manifest_received; /* true if we received manifest from peer */
    int32_t swarm_inflight_chunk; /* chunk index assigned to this peer, -1 = none */
    int64_t swarm_chunk_req_time; /* when chunk was requested (for timeout) */

    /* Block swarm state (parallel block download) */
    bool blk_manifest_advertise_armed; /* ZCL23 handshake completed */
    bool blk_manifest_sent;       /* true if we sent block manifest to this peer */
    uint64_t blk_manifest_sent_version; /* cache generation sent to peer */
    bool blk_manifest_received;   /* true if we received block manifest from peer */
    struct {
        int32_t piece_index;      /* -1 = empty slot */
        int64_t request_time;
    } blk_pipeline[PIECE_PIPELINE_DEPTH];
    uint8_t *blk_bitmap;          /* peer's piece availability bitmap (heap) */
    uint32_t blk_bitmap_len;      /* bytes in bitmap */
    int32_t blk_peer_height;      /* peer's manifest end_height */

    /* The live reactor owns transport I/O. Plaintext fallback detaches under
     * cs_recv then cs_send. Final node destruction frees the transport. */
    struct noise_transport *transport;
    struct noise_transport_snapshot established_noise_snap;
    _Atomic bool noise_snap_ready;
    bool noise_large_records_advertised; /* local version queued by message handler */
    bool noise_large_records_peer;       /* peer advertised during pre-handshake version */
    /* Grant belongs to this exact authenticated Noise transport. Read the
     * lease and transport serial under cs_recv or cs_send. Publish the lease
     * and detach a live transport with both held, cs_recv first. The bandwidth
     * mutex protects the credit. */
    uint64_t paired_bw_serial;
    uint64_t paired_bw_revision;
    int64_t paired_bw_expires_at;
    int64_t paired_bw_retry_us;
    struct peer_bw_credit paired_bw_credit;
};

/* The caller holds a node reference. Managed peers publish once at Noise
 * establishment. Detached callers that drive Noise directly use its lock. */
bool p2p_node_noise_snapshot(const struct p2p_node *node,
                             struct noise_transport_snapshot *out);

/* Raises the peer's best shown height to height. It never falls, and a negative height (no accepted header) changes
 * nothing. */
static inline void p2p_node_note_best_height(struct p2p_node *node, int height)
{
    int seen = atomic_load(&node->best_height);
    while (height > seen && !atomic_compare_exchange_weak(&node->best_height, &seen, height)) {
    }
}

struct node_signals {
    int (*get_height)(void *ctx);
    bool (*process_messages)(void *ctx, struct p2p_node *node);
    bool (*send_messages)(void *ctx, struct p2p_node *node, bool send_trickle);
    void (*initialize_node)(void *ctx, node_id_t id, struct p2p_node *node);
    void (*finalize_node)(void *ctx, node_id_t id);
    void *ctx;
};

struct listen_socket {
    zcl_socket_t socket;
    bool whitelisted;
    uint16_t local_port;
};

/* Shared by the pairing store and socket reactor. The lock serializes
 * paired I/O with the start and end of a revocation; it never covers SQL. */
struct net_pairing_state {
    zcl_mutex_t lock;
    _Atomic uint64_t revision;
    unsigned revocations;
};

struct net_manager {
    /* Owning connection manager.  This back-pointer exists so the version
     * handshake can ask the existing dialer for the single controlled
     * plaintext-to-Noise reconnect after learning NODE_NOISE_HYBRID. */
    struct connman *owner;
    bool discover;
    bool listen;
    uint64_t local_services;
    uint64_t local_host_nonce;
    char sub_version[MAX_SUBVERSION_LENGTH];
    int max_connections;
    bool addresses_initialized;

    struct addr_man addrman;

    zcl_mutex_t cs_nodes;
    struct p2p_node **nodes;
    size_t num_nodes;
    size_t nodes_cap;

    struct p2p_node **nodes_disconnected;
    size_t num_disconnected;
    size_t disconnected_cap;

    zcl_mutex_t cs_local_host;
    struct net_addr *local_hosts;
    struct local_service_info *local_host_info;
    size_t num_local_hosts;
    size_t local_hosts_cap;
    bool limited[NET_MAX];

    zcl_mutex_t cs_banned;
    struct ban_entry *banned;
    size_t num_banned;
    size_t banned_cap;
    /* Ban-write debounce, both guarded by cs_banned. An auto-ban storm used
     * to re-serialize the whole table to banlist.dat on EVERY insert/extend
     * — O(n) disk writes for O(1) work. AUTO bans (score_at_ban != 0) now
     * skip the write when one happened within the debounce window and just
     * set ban_db_dirty; ban_db_write() stamps ban_db_last_write_unix and
     * clears ban_db_dirty on success, and net_manager_free() flushes a
     * still-dirty table before the mutex goes away. Manual bans (operator
     * paths) ignore the debounce and always write. */
    int64_t ban_db_last_write_unix;
    bool ban_db_dirty;
    /* Bumped by EVERY ban-table mutation site (extend, cap eviction, insert,
     * unban swap-remove, clear) — but NOT by is_banned()'s lazy prune, which
     * only drops rows the next write would skip anyway. ban_db_write()
     * snapshots the counter under cs_banned while it serializes, and after
     * the file lands clears ban_db_dirty ONLY when the counter still
     * matches: a write that unconditionally cleared the flag would drop any
     * mutation that raced it — the row is missing from the file just written
     * AND no longer marked dirty, so the next rewrite (and the destroy
     * flush) never happens and a restart amnesties the ban. */
    uint64_t ban_db_generation;
    /* Single-flight banlist.dat writes. Two concurrent flushes each
     * serialize their own snapshot, and the OLDER one can install last,
     * making the file staler than an already-completed newer write. A
     * second flush WAITS rather than bailing: every caller is either an
     * operator path whose ban must reach disk or the destroy flush, and
     * connman.c ignores the return value, so a bail would drop writes
     * silently. Writes are rare (debounced) so the wait is bounded in
     * practice. Lock order: cs_ban_db_write is always taken BEFORE
     * cs_banned — mutation sites call ban_db_write() only after releasing
     * cs_banned. */
    zcl_mutex_t cs_ban_db_write;
#ifdef ZCL_TESTING
    /* Deterministic rendezvous for the lost-update persistence acceptance.
     * Production builds contain neither fields nor callback. */
    void (*ban_db_after_snapshot_test_hook)(void *ctx);
    void *ban_db_after_snapshot_test_ctx;
#endif
    /* Borrowed pointer (owned by boot/connman context), NULL until the
     * owner wires it — see connman_load_addrman()/connman_save_addrman().
     * When set, ban_addr()/unban_addr()/clear_banned() persist the ban
     * table to <datadir>/banlist.dat on every mutation so a restart does
     * not amnesty banned attackers. NULL is the safe default: every
     * existing net_manager_init() caller (tests included) simply gets
     * no persistence, unchanged from before this field existed. */
    const char *datadir;

    struct net_addr *whitelisted;
    uint8_t *whitelist_prefix;
    size_t num_whitelisted;
    size_t whitelist_cap;

    struct listen_socket *listen_sockets;
    size_t num_listen_sockets;
    size_t listen_sockets_cap;

    node_id_t last_node_id;
    zcl_mutex_t cs_last_node_id;

    struct node_signals signals;
    zcl_cond_t msg_handler_cond;
    zcl_mutex_t msg_handler_mutex;

    uint64_t total_bytes_recv;
    uint64_t total_bytes_sent;
    zcl_mutex_t cs_total_bytes_recv;
    zcl_mutex_t cs_total_bytes_sent;

    _Atomic bool stop_requested;

    unsigned char message_start[MESSAGE_START_SIZE];
    uint16_t default_port;

    /* Noise transport (default OFF). Armed only when -noisetransport is passed;
     * identity_{priv,pub} is the persistent 32-byte X25519 static loaded/
     * generated at connman_init. When disabled, transport is never allocated on
     * any node and the wire is bit-for-bit v1. */
    uint8_t identity_priv[32], identity_pub[32];
    bool    noise_enabled;

    /* Installed before connman starts. The message thread resolves leases;
     * the reactor only observes the revision and expiry. */
    struct net_pairing_state *pairing_state;
    int64_t (*pairing_expiry)(const uint8_t remote_static[32]);
};

void net_manager_init(struct net_manager *nm);

/* Queue raw (already-sealed or handshake) bytes onto a node's send stream,
 * verbatim, under cs_send. Used by the Noise transport read seam to emit handshake
 * replies and the initiator's first message. */
struct noise_transport;
void p2p_node_queue_raw(struct p2p_node *node, const uint8_t *bytes, size_t len);
/* Consumes bytes even on failure. */
void p2p_node_queue_owned_raw(struct p2p_node *node, uint8_t *bytes, size_t len);
void net_manager_free(struct net_manager *nm);

struct p2p_node *p2p_node_create(struct net_manager *nm, zcl_socket_t sock,
                                  const struct net_address *addr,
                                  const char *addr_name, bool inbound);
void p2p_node_free(struct p2p_node *node);

void p2p_node_add_ref(struct p2p_node *node);
void p2p_node_release(struct p2p_node *node);
int p2p_node_get_ref(struct p2p_node *node);

bool p2p_node_receive_bytes(struct p2p_node *node, const char *data,
                             unsigned int nbytes,
                             const unsigned char msgstart[MESSAGE_START_SIZE]);

/* Drain the framing-layer offence tag set by p2p_node_receive_bytes and, if
 * non-zero, score the peer once via peer_scoring_record(). Resets the tag to
 * PEER_OFFENCE_NONE so a reconnecting peer that repeats the abuse keeps
 * accruing toward the ban threshold. This is the SINGLE scoring point for the
 * framing layer — the pure parse functions stay free of any net_manager
 * dependency. Safe to call after every receive (no-op when the tag is zero). */
void p2p_node_score_framing_offence(struct net_manager *nm,
                                    struct p2p_node *node);

void p2p_node_close_socket(struct p2p_node *node);

/* Atomically preserve the first causal reason and request cleanup.  A nonzero
 * endpoint_generation must match the live node generation, preventing a stale
 * scheduler result from disconnecting a replacement session. */
bool p2p_node_request_disconnect(
    struct p2p_node *node, enum p2p_disconnect_reason reason,
    enum p2p_disconnect_source source, uint64_t endpoint_generation);
const char *p2p_disconnect_reason_name(enum p2p_disconnect_reason reason);
const char *p2p_disconnect_source_name(enum p2p_disconnect_source source);

/* True while the node is disconnecting or its plaintext link is quarantined. */
bool p2p_node_processing_halted(const struct p2p_node *node);

/* Structured close line — the pair to the "peer_connected" JSON line emitted
 * when a session opens.  Before this the close side reached only the event
 * ring (EV_TCP_DISCONNECTED), so a connection could vanish from node.log with
 * no line, no reason and no counter; that silence is what made the onion
 * handshake failure undiagnosable from the log alone.  Every path that retires
 * a p2p_node routes through here, so node.log carries exactly one
 * "peer_disconnected" line per "peer_connected" line, carrying the named
 * reason and source.
 *
 * `event` names the line: "peer_disconnected" is the single terminal record.
 * A pre-terminal incident that a peer can survive in principle (a handshake or
 * TCP-connect timeout, which requests cleanup but may lose the causal CAS to a
 * concurrent reason) uses its own event name so the terminal record stays
 * unique and countable.
 *
 * Hot path: stack escape buffers only, no allocation, and no lock is taken —
 * callers already hold cs_nodes and log_jsonf only formats and appends. */
void p2p_log_peer_close(const struct p2p_node *node, const char *event,
                        enum p2p_disconnect_reason reason,
                        enum p2p_disconnect_source source);

void p2p_node_copy_stats(const struct p2p_node *node, struct node_stats *stats);

void p2p_node_push_address(struct p2p_node *node, const struct net_address *addr);
void p2p_node_add_inventory_known(struct p2p_node *node, const struct inv_item *inv);
bool p2p_node_push_inventory(struct p2p_node *node, const struct inv_item *inv);

bool p2p_node_begin_message(struct p2p_node *node, const char *command,
                             const unsigned char msgstart[MESSAGE_START_SIZE]);
bool p2p_node_begin_message_sized(
    struct p2p_node *node, const char *command,
    const unsigned char msgstart[MESSAGE_START_SIZE], size_t expected_payload_len);
void p2p_node_write_message_data(struct p2p_node *node,
                                  const uint8_t *data, size_t len);
bool p2p_node_end_message(struct p2p_node *node);
/* Only bulk mesh DATA is queued below ordinary P2P messages. A stream CLOSE
 * remains high priority but must follow previously accepted DATA for its ID. */
bool p2p_node_end_bulk_message(struct p2p_node *node, uint64_t stream_id);
bool p2p_node_end_stream_close(struct p2p_node *node, uint64_t stream_id);

/* Logical receive-queue order. Caller holds cs_recv and supplies a valid
 * logical index within the ring's capacity. */
static inline struct net_message *p2p_node_recv_message_at(
    const struct p2p_node *node, size_t index)
{
    size_t slot = node->recv_msg_head + index;
    if (slot >= node->recv_msg_cap)
        slot -= node->recv_msg_cap;
    return &node->recv_msgs[slot];
}

static inline size_t p2p_node_recv_queue_count(const struct p2p_node *node)
{
    return node->recv_msg_count + node->recv_prio_count;
}

static inline bool p2p_node_recv_ready(const struct p2p_node *node)
{
    return node->recv_prio_count ||
           (node->recv_msg_count &&
            net_message_complete(p2p_node_recv_message_at(node, 0)));
}

/* Release queued messages under cs_recv, retaining the descriptor allocation. */
void p2p_node_clear_recv_messages(struct p2p_node *node);

void socket_send_data(struct p2p_node *node);
/* Caller holds cs_send. Returns actual bytes written, up to budget. */
size_t socket_send_data_budget(struct p2p_node *node, size_t budget);

/* Userspace send queue observations. Bulk producers check before reading
 * more data. Control and interactive sends use the ordinary send path. */
bool p2p_node_bulk_send_congested(struct p2p_node *node);
uint64_t p2p_node_send_sojourn_ns(struct p2p_node *node);

/* Returns NULL or a node with a +1 CALLER-owned ref. The caller MUST release
 * that ref under cs_nodes after it is done deref'ing the node (symmetric-ref
 * contract — see the connect_node body in net.c). Both the new-node and the
 * dedupe path return a releasable +1 ref. */
struct p2p_node *connect_node(struct net_manager *nm,
                               struct net_address *addr_connect,
                               const char *dest);

/* Register an ALREADY-CONNECTED, non-blocking `sock` (from
 * connect_socket_start + a completed poll(POLLOUT)) as a managed outbound
 * node. The parallel dialer uses this to complete many concurrent dials
 * without the blocking select() inside connect_node. Same +1 CALLER-ref
 * contract as connect_node; re-dedupes under the publish lock and, if a
 * duplicate service already connected, closes `sock` and returns the existing
 * node. Returns NULL (closing `sock`) if node creation fails. */
struct p2p_node *connect_node_from_socket(struct net_manager *nm,
                                          struct net_address *addr_connect,
                                          const char *dest,
                                          zcl_socket_t sock,
                                          bool *created_out);

bool accept_connection(struct net_manager *nm, const struct listen_socket *ls);
bool is_banned(struct net_manager *nm, const struct net_addr *addr);
void ban_addr(struct net_manager *nm, const struct net_addr *addr,
              int64_t ban_offset, bool since_epoch);

/* Increase misbehavior score. Auto-bans at threshold (100). */
void peer_misbehaving(struct net_manager *nm, struct p2p_node *node,
                      int howmuch, const char *reason);
bool unban_addr(struct net_manager *nm, const struct net_addr *addr);
void clear_banned(struct net_manager *nm);

/* Ban persistence — <datadir>/banlist.dat, one self-verifying file (a
 * 48-byte embedded SHA3 integrity header shared with peers.dat /
 * block_index.bin via storage/sha3_sidecar_io.h prefixes the serialized
 * ban entries; one fsync, one rename, no separate sidecar file so a
 * crash mid-write can never strand a body under a stale commitment).
 *
 * ban_db_write() serializes every currently-live (non-expired) entry in
 * nm->banned[]. Called automatically by ban_addr()/unban_addr()/
 * clear_banned() whenever nm->datadir is set (see connman_load_addrman())
 * — callers do not need to invoke it directly in normal operation.
 *
 * ban_db_read() loads the persisted table into nm->banned[], skipping
 * (lazily pruning) any entry whose ban_until has already passed. Call
 * once at boot BEFORE the first inbound/outbound connection is accepted
 * (see connman_load_addrman()). A missing file is a clean cold-start
 * miss (returns false, not an error); a corrupt file is quarantined
 * (renamed aside) and treated the same as missing — bans are advisory
 * hardening, never fatal to boot. */
bool ban_db_write(struct net_manager *nm, const char *datadir);
bool ban_db_read(struct net_manager *nm, const char *datadir);

/* Test-visible probe over the two fields whose relationship is the flush
 * invariant: if a mutation moved ban_db_generation during a ban_db_write(),
 * that write must leave ban_db_dirty set (its file predates the mutation).
 * Plain data reads under cs_banned; no behaviour of its own. */
struct ban_db_flush_state {
    uint64_t generation;
    bool dirty;
};
struct ban_db_flush_state ban_db_flush_state_read(struct net_manager *nm);

bool add_local(struct net_manager *nm, const struct net_service *addr,
               int score);
bool remove_local(struct net_manager *nm, const struct net_service *addr);
bool is_local(struct net_manager *nm, const struct net_service *addr);
bool is_reachable_net(struct net_manager *nm, enum zcl_network net);
void set_limited(struct net_manager *nm, enum zcl_network net, bool limited);

bool bind_listen_port(struct net_manager *nm, const struct net_service *addr,
                      bool whitelisted);

bool addr_db_write(const struct net_manager *nm, const char *datadir);
bool addr_db_read(struct net_manager *nm, const char *datadir);

#endif
