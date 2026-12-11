/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Distributed under the MIT software license, see the accompanying
 * file COPYING or http://www.opensource.org/licenses/mit-license.php. */

/* Internal header shared between connman.c and connman_dialer.c.
 * NOT part of the public API — only included by those two files.
 *
 * The split is by responsibility:
 *   connman.c        — lifecycle (init/start/stop/join/free), addrman
 *                       persistence, seed discovery, outbound-target
 *                       selection + diversity-cap accounting, the
 *                       socket reactor thread, the message-cycle thread,
 *                       and the public stats/health accessors.
 *   connman_dialer.c  — the parallel batch dialer: anchors-first
 *                       candidate gathering, feeler probes, and the
 *                       thread_open_connections loop that drives them.
 *
 * Everything declared here used to be `static` in connman.c; it is
 * promoted to external linkage (single definition, still in whichever
 * file owns it) purely so the other file can call it — no behavior
 * changed by the split. */

#ifndef ZCL_NET_CONNMAN_INTERNAL_H
#define ZCL_NET_CONNMAN_INTERNAL_H

#include "platform/socket_compat.h"
#include "net/connman.h"
#include "util/thread_liveness.h"
#include <stdbool.h>
#include <stdint.h>
#include <stdatomic.h>

#ifdef ZCL_TESTING
struct connman_test_send_vectors {
    platform_socket_send_buffer *buffers;
    size_t count;
};
#endif

/* Shared P2P-thread shutdown flag. Set false at connman_start(), true by
 * connman_signal_stop(); every long-running loop in both files polls it. */
extern _Atomic bool g_stop;

/* Take and commit hold cs_send. Seal and write use a reactor-owned batch. */
struct reactor_send_batch {
    struct send_segment *head, *tail, *plain;
    size_t offset, released, written;
    bool io_error;
};

struct reactor_send_batch socket_take_send_batch(struct p2p_node *node, size_t budget);
void socket_seal_send_batch(struct p2p_node *node, struct reactor_send_batch *batch);
void socket_write_send_batch(struct connman *owner, struct reactor_send_batch *batch,
                              zcl_socket_t fd, size_t budget);
void socket_commit_send_batch(struct p2p_node *node, struct reactor_send_batch *batch);
bool send_queue_would_exceed_hard_cap(const struct p2p_node *node, size_t add);
bool p2p_node_send_pending_locked(const struct p2p_node *node);
bool p2p_node_drain_plain_locked(struct p2p_node *node);
void p2p_node_clear_send_locked(struct p2p_node *node);
void send_segment_reduce_size(struct send_segment *seg, size_t size);

/* -connect mode: only connect to specified peers, no seeds. Defined
 * (non-static) in connman.c; declared here for connman_dialer.c. */
extern bool g_connect_only;

/* Supervisor liveness for the outbound-dialer thread. Registered/retired
 * from connman_start()/connman_join() in connman.c; beaten from
 * thread_open_connections() in connman_dialer.c. Defined in
 * connman_dialer.c (the thread that owns its progress marker). */
extern struct thread_liveness_child g_open_liveness;

/* ── Sybil diversity: IPv4 /16, IPv6 /32, and onion outbound caps ────
 *
 * count_outbound_in_group() only ever inspects IPv4-mapped peers — a real
 * IPv6 or .onion outbound peer was invisible to the /16 diversity cap
 * entirely, so an attacker with many distinct IPv6 addresses or (far
 * cheaper) many distinct ephemeral .onion identities could fill every
 * outbound slot with sock-puppets and eclipse the node, bypassing
 * MAX_OUTBOUND_PER_GROUP16 completely.
 *
 * IPv6: group by the /32 prefix (first 4 bytes of the real, non-mapped
 * 16-byte address — net_addr_is_ipv6() already excludes the IPv4-mapped
 * ::ffff:a.b.c.d form). /32 is a coarser allocation unit than IPv4's /16
 * convention but mirrors it: cheap for an attacker to acquire ONE real
 * /32, expensive to acquire MANY.
 *
 * Onion: a v3 onion address is a self-generated Ed25519 public key —
 * free and unlimited to mint, with no ISP/RIR allocation cost at all.
 * There is no "group" to diversify within; the only meaningful bound is
 * a flat cap on TOTAL outbound onion connections. MAX_OUTBOUND_ONION=3 is
 * enough for every remote edge in a four-node operator mesh while still
 * reserving a majority (5 of the default 8 slots) for non-onion network
 * diversity. A wall of attacker-minted .onion identities therefore still
 * cannot consume the whole outbound set.
 *
 * connman_kick_onion_seeds() / run_onion_seed_pass() is UNAFFECTED by
 * this cap: it fetches /directory.json directly over Tor via
 * tor_integration_fetch_onion_blocking(), so eclipse-recovery via onion
 * seeds still works even when the onion outbound bucket is full. The onion
 * relay hints it reads (with a known P2P port) become addrman rows that the
 * dialer reaches through the outbound onion slot below the cap: while Tor
 * can dial and no outbound onion peer is connected, one slot is reserved
 * for one onion candidate. The cap stays a ceiling. */
#define MAX_OUTBOUND_PER_GROUP16 2
#define MAX_OUTBOUND_IPV6_GROUP32 2
#define MAX_OUTBOUND_ONION 3

/* The outbound onion slot (connman_onion_seeds.c). True, with the chosen row
 * in `out`, when Tor can dial, at least ZCL_PEER_FLOOR_HEALTHY healthy peers
 * exist, no outbound onion peer is connected, the last offer is more than
 * 240 s old (monotonic) and an addrman onion row is past its failure
 * cooldown. The dialer then reserves one batch position for it. Read-only:
 * the caller charges the attempt and stamps the offer. */
bool connman_onion_slot_pick(struct connman *cm, struct addr_info *out);
/* Stamp the slot as offered; the next offer waits ONION_SLOT_MIN_GAP_SECS. */
void connman_onion_slot_note_offered(struct connman *cm);

/* May an addrman onion row enter the ordinary dial draw (and the feeler)?
 * Needs Tor dial-ready; with no healthy peer (`starving`) only under
 * -onlynet=onion. Refused rows are not charged an attempt. */
bool connman_onion_row_offered(bool starving);

/* Extract /16 subnet group from IPv4-mapped address (bytes 12-13). */
uint16_t ipv4_group16(const unsigned char ip[16]);

/* Extract IPv6 /32 group from a genuine (non-IPv4-mapped) address. */
uint32_t ipv6_group32(const unsigned char ip[16]);

/* Count outbound peers in the same IPv4 /16 / IPv6 /32 / onion bucket. */
int connman_outbound_group_count(struct connman *cm, uint16_t group);
int connman_outbound_ipv6_group_count(struct connman *cm, uint32_t group);
int connman_outbound_onion_count(struct connman *cm);

/* True if `addr` is already connected (any matching node, any state,
 * conflicting-port rules per connman_node_conflicts_with_target). */
bool connman_addr_is_connected(struct connman *cm,
                               const struct net_address *addr);

/* Mutual-dial tie-break (connman_zcl23_dial.c); callers hold cs_nodes.
 * _learn records the key an outbound authenticated at its addnode target.
 * _holds is true when `node` is the peer's inbound session that the
 * tie-break keeps for `target`: it carries the learned key, below ours. */
void connman_mutual_dial_learn(struct connman *cm,
                               const struct p2p_node *outbound);
bool connman_mutual_dial_holds(struct connman *cm,
                               const struct p2p_node *node,
                               const struct net_service *target);

/* Shared failure-aware addrman policy. Discovered ZCL23 endpoints must pass
 * this same durable cooldown/diversity gate instead of owning a retry loop. */
int connman_addrman_retry_cooldown_for_attempts(int attempts);
int connman_addrman_retry_cooldown(const struct addr_info *info, bool starving);
bool connman_addrman_candidate_usable(struct connman *cm,
                                      const struct addr_info *info,
                                      bool starving);

bool connman_gather_known_zcl23_candidate(
    struct connman *cm, const struct net_service *batch_services,
    size_t batch_count, struct connman_dial_candidate *out);

/* Release the +1 caller-owned ref that connect_node/connect_node_from_socket
 * ALWAYS return. See the definition in connman.c for the full ref-lifecycle
 * contract. */
void connman_release_connect_node_ref(struct connman *cm,
                                      struct p2p_node *node);

/* The outbound-dialer thread body (connman_dialer.c). Spawned from
 * connman_start() in connman.c. */
void *thread_open_connections(void *arg);

/* ── Socket-reactor steps (connman_reactor.c) ─────────────────────────────
 * The per-iteration pieces of thread_socket_handler in connman.c. Every
 * LOG_* call stays in the thread function; these return the status it
 * logs from. Stats and unlink run with cs_nodes held by the caller.
 * Dispatch takes its own short peer snapshot before doing I/O. */

/* Recv-size cap that leaves room for the queue's remaining slots. */
size_t connman_recv_cap_for_queue(size_t queued, size_t base_cap);

struct connman_reactor_node_fd {
    zcl_socket_t fd;
    size_t node_idx;
    int64_t node_id;
};

/* Fill REACTOR_MAX_FDS + 1 slots with listeners, connected peers and the
 * wake socket last. Snapshot peers and count Noise ads under cs_nodes. */
extern struct peer_bandwidth g_peer_bw;
extern _Atomic bool g_peer_bw_active;

/* Flush at most one reactor turn's upload budget with cs_send held. */
void connman_flush_send_budget(const struct net_manager *nm, struct p2p_node *node);

size_t connman_reactor_build_pollset(struct connman *cm, size_t listen_count,
                                     platform_socket_pollfd *pfds,
                                     struct connman_reactor_node_fd *node_fds,
                                     size_t *n_node_fds,
                                     size_t *noise_advertising,
                                     size_t *noise_handshaked, int *timeout_ms);
void connman_reactor_accept_ready(struct connman *cm,
                                  const platform_socket_pollfd *pfds,
                                  size_t listen_count);
/* Caller holds cs_nodes. */
void connman_reactor_dispatch_ready(
    struct connman *cm, const platform_socket_pollfd *pfds, size_t npfds,
    const struct connman_reactor_node_fd *node_fds, size_t n_node_fds,
    size_t listen_count);
/* Caller holds cs_nodes. */
void connman_reactor_log_peer_stats(struct connman *cm);
/* P2P_DISCONNECT_NONE, or the keepalive reason with *timeout_name and
 * *silent_secs set (the event and lifecycle note are already recorded;
 * the caller logs and requests the disconnect). */
enum p2p_disconnect_reason connman_reactor_liveness_timeout(
    struct p2p_node *n, int64_t now_mono_us, const char **timeout_name,
    int64_t *silent_secs);
/* True when the outbound connect timed out and a disconnect was requested. */
bool connman_reactor_connect_timeout(struct connman *cm, struct p2p_node *n,
                                     int64_t now_check, bool is_addnode,
                                     size_t addnode_index);

enum connman_reactor_park {
    CONNMAN_REACTOR_PARK_DONE,
    CONNMAN_REACTOR_PARK_REALLOC_FAILED,
    CONNMAN_REACTOR_PARK_HARDCAP_LOG,
};
/* Terminal record, state reset and queue cleanup of a flagged node. */
void connman_reactor_close_flagged_node(struct p2p_node *node);
/* Remove nodes[i], drop the manager ref and free or park the node. */
enum connman_reactor_park connman_reactor_unlink_node(
    struct connman *cm, size_t i, struct p2p_node *node,
    uint64_t *hardcap_leaked);

#endif /* ZCL_NET_CONNMAN_INTERNAL_H */
