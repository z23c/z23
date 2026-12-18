/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * SPDX-License-Identifier: Apache-2.0
 *
 * Purpose: the mesh-status lane's private cross-TU contract. The combined
 * file passed the 800-line shape ceiling, so the requester lane lives in
 * boot_mesh_status_requester.c, owner-key helpers live in
 * boot_mesh_status_owner.c, and boot_mesh_status.c keeps shared state,
 * chain authorization, receipt ingress, poll, and lifecycle. Production
 * code outside those three translation units must not include this header;
 * focused tests include it to exercise the exact bounded-table contract.
 */

#ifndef ZCL_CONFIG_BOOT_MESH_STATUS_INTERNAL_H
#define ZCL_CONFIG_BOOT_MESH_STATUS_INTERNAL_H

#include "config/boot_mesh_status.h"
#include "config/mesh_stream.h"
#include "models/mesh_pairing.h"
#include "plugin/plugin_store.h"
#include "session/mesh_status_proto.h"
#include "services/mesh_pairing_service.h"
#include "vcs/zcode_dht_delegation.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct boot_svc_ctx;
struct mesh_status_request_v1;
struct msg_processor;
struct net_manager;
struct noise_transport_snapshot;
struct p2p_node;

/* Local retention bounds storage. The signed expiry bounds usefulness. */
static inline enum boot_mesh_status_poll_state mesh_status_result_at(
    const struct mesh_status_receipt_v1 *receipt, int64_t now,
    struct mesh_status_receipt_v1 *out)
{
    if (now <= 0 || (uint64_t)now >= receipt->expires_unix)
        return MESH_STATUS_POLL_EXPIRED;
    if (out)
        *out = *receipt;
    return receipt->status == MESH_STATUS_RECEIPT_OK
        ? MESH_STATUS_POLL_OK : MESH_STATUS_POLL_REFUSED;
}

#define MESH_REFRESH_PAIRING_MAX 64u

struct mesh_refresh_cooldown {
    bool used;
    char pairing_id[MESH_PAIRING_ID_HEX + 1];
    int64_t next_attempt;
};

#ifdef ZCL_TESTING
bool mesh_status_test_retain(const struct mesh_status_receipt_v1 *receipt,
                             bool expired);
int mesh_refresh_test_select(struct db_mesh_pairing *rows, int count, int64_t now,
                             const uint8_t request_id[32], int64_t deadline);
bool mesh_refresh_test_poll(int64_t now, struct mesh_refresh_cooldown *snapshot);
#endif

void mesh_refresh_prune(struct mesh_refresh_cooldown *entries, size_t capacity,
                        const struct db_mesh_pairing *rows, int count);

/* Locked snapshot of the wired composition context and its generation.
 * Defined in boot_mesh_status.c. */
struct boot_svc_ctx *mesh_status_service(uint64_t *generation_out);

/* Pending-table primitives for the requester lane; each takes the lane lock
 * internally. admit evicts expired entries and refuses a still-full table;
 * it never destroys a live request. retract clears the entry only when it
 * still names this exact request and has not completed. */
bool mesh_status_request_id_free(const uint8_t request_id[32]);
bool mesh_status_pending_admit(const struct mesh_status_request_v1 *request,
                               const uint8_t expected_responder_master[32],
                               const uint8_t expected_responder_online[32],
                               uint64_t generation, bool owner_key);
void mesh_status_pending_retract(const uint8_t request_id[32]);

/* Owner-key helpers never consult a chain identity or held delegation. */
enum mesh_status_receipt_status mesh_status_from_pairing_reason(
    enum mesh_pairing_reason reason);
enum boot_mesh_status_begin_result mesh_status_begin_pairing_verdict(
    struct node_db *ndb, const char *pairing_id_hex, int64_t now,
    struct db_mesh_pairing *row_out);
bool boot_mesh_status_owner_request_fill(
    struct mesh_status_request_v1 *request, const uint8_t network_genesis[32],
    const uint8_t requester_noise_static[32],
    const struct db_mesh_pairing *row, const uint8_t pairing_id[32],
    const struct noise_transport_snapshot *session, uint64_t now_unix);
enum mesh_status_receipt_status boot_mesh_status_owner_decide(
    struct node_db *ndb, const struct mesh_status_request_v1 *request,
    const struct noise_transport_snapshot *session,
    const uint8_t local_noise_static[32], uint64_t now_unix,
    struct db_mesh_pairing *owner_row_out,
    uint64_t *revocation_generation_out);
bool boot_mesh_status_owner_identity(
    const char *datadir, const struct db_mesh_pairing *owner_row,
    uint8_t master_out[32], uint8_t online_pub_out[32],
    uint8_t online_seed_out[32]);

/* Prefix+kind frame send on zpkgswm. Defined in boot_mesh_status.c. */
bool mesh_status_send(struct msg_processor *mp, struct p2p_node *node,
                      uint8_t kind, const uint8_t *wire, size_t wire_len);

/* Mesh-lane shared helpers, defined in boot_mesh_status.c. The responder's
 * own receipt identity (filed local delegation + ACTIVE ZID master + online
 * key, fail-closed on every mismatch), and the connected-peer lookup: a
 * referenced p2p_node whose established Noise session names `peer_noise`,
 * with its session snapshot out; caller releases the reference. Both are
 * used by the mesh terminal lane too — one implementation, so fail-closed
 * identity and session lookup can never drift between the two lanes. */
bool boot_mesh_local_identity(struct node_db *ndb, const char *datadir,
                              uint8_t master_out[32],
                              uint8_t online_pub_out[32],
                              uint8_t online_seed_out[32]);
/* A positively identified ready session, including inbound direct TCP. */
struct p2p_node *boot_mesh_find_transport_peer(
    struct net_manager *nm, const uint8_t peer_noise[32], bool direct,
    struct noise_transport_snapshot *session_out);
/* Shared outbound admission for paired mesh services. */
bool boot_mesh_new_session_admitted(const uint8_t peer_noise[32], uint64_t required_cap);
enum boot_mesh_session_result {
    BOOT_MESH_SESSION_OK,
    BOOT_MESH_SESSION_ADMISSION_REFUSED,
    BOOT_MESH_SESSION_UNAVAILABLE_ONION_ONLY,
    BOOT_MESH_SESSION_NOT_CONNECTED,
    BOOT_MESH_SESSION_UNAVAILABLE,
};
/* Select an established Noise session for a new stream under active policy.
 * Under -onlynet=onion, only Tor sessions (including ingress) are eligible.
 * When direct_out is non-NULL, sets *direct_out to true iff a direct session
 * was selected. Never dials and releases its temporary node ref before returning. */
enum boot_mesh_session_result boot_mesh_select_session(
    struct net_manager *nm, const uint8_t peer_noise[32], uint64_t required_cap,
    struct noise_transport_snapshot *session_out, bool *direct_out,
    bool allow_degraded_tcp);
/* Legacy STATUS_READ compatibility wrapper for mesh_tun.c and mesh_tunnel.c
 * until they migrate to boot_mesh_select_session() with service-specific
 * capabilities and distinct refusal handling. Allow TCP-only snapshots for
 * callers looking up an already-open stream. */
static inline bool boot_mesh_select_preferred_session(
    struct net_manager *nm, const uint8_t peer_noise[32],
    struct noise_transport_snapshot *session_out, bool *direct_out)
{
    return boot_mesh_select_session(nm, peer_noise, MESH_PAIRING_CAP_STATUS_READ,
                                    session_out, direct_out, true) == BOOT_MESH_SESSION_OK;
}
/* Record the synchronous result of a new, bound TCP OPEN. No stream or
 * session fields are modified. Local service/admission refusals are ignored. */
void boot_mesh_record_session_open(const struct noise_transport_snapshot *session,
                                   bool direct, enum mesh_stream_refusal result);
void boot_mesh_session_routes_reset(void);
#ifdef ZCL_TESTING
/* Zero restores production time and clears the session trackers. */
void boot_mesh_session_test_time(uint64_t monotonic_ms);
void boot_mesh_session_test_direct(const uint8_t peer_noise[32], uint64_t *serial,
                                   uint64_t *generation, uint64_t *rtt_us);
uint64_t boot_mesh_session_test_capture_order(void);
enum boot_mesh_session_result boot_mesh_session_test_select(
    const struct noise_transport_snapshot *tcp, uint64_t capture_order,
    struct noise_transport_snapshot *session_out);
#endif
/* Select an established Tor Noise session (outbound .onion or inbound onion
 * ingress) for peer_noise without dialing, releasing the temporary node ref. */
enum boot_mesh_session_result boot_mesh_select_onion_session(
    struct net_manager *nm, const uint8_t peer_noise[32], uint64_t required_cap,
    struct noise_transport_snapshot *session_out);
static inline bool boot_mesh_select_tor_session(
    struct net_manager *nm, const uint8_t peer_noise[32],
    struct noise_transport_snapshot *session_out)
{
    return boot_mesh_select_onion_session(nm, peer_noise, MESH_PAIRING_CAP_STATUS_READ,
                                          session_out) == BOOT_MESH_SESSION_OK;
}
struct p2p_node *boot_mesh_find_session_peer(
    struct net_manager *nm, const uint8_t peer_noise[32],
    struct noise_transport_snapshot *session_out);
/* Least userspace send backlog among ready sessions for this exact Noise static.
 * Ties keep node-table order; the returned snapshot must bind any later OPEN.
 * This observes queued bytes, not the kernel TCP buffer, and never dials. */
bool boot_mesh_find_session_least_queued(
    struct net_manager *nm, const uint8_t peer_noise[32],
    struct noise_transport_snapshot *session_out);
/* The bound variant: only the ready node whose session carries exactly this
 * transcript hash and connection generation (see boot_mesh_status.c). Use it
 * wherever a later step must stay on the session an earlier one chose. */
struct p2p_node *boot_mesh_find_session_bound(
    struct net_manager *nm, const uint8_t peer_noise[32],
    const uint8_t transcript_hash[32], uint64_t connection_generation,
    struct noise_transport_snapshot *session_out);

/* Most ready nodes one observation captures. The net manager's default is
 * 125 connections and a configured maximum is clamped near 1000, so this
 * covers any real table; the array is 8 KiB of stack. */
#define BOOT_MESH_OBSERVE_MAX_READY 1024u

/* "Does this node hold an established session with `peer_noise`". Membership
 * is fixed once, when the node table lock is held to capture every ready
 * node. Each captured node's session is read afterwards, one at a time, under
 * that node's own transport lock while its reference is held. This is not an
 * atomic view of all sessions: each read reports its node at its own later
 * moment, so a session that ends or changes between the capture and that read
 * is reported as read. A node that joins the table or becomes ready after the
 * capture is not seen until the next call. LIVE: a captured node's locked read
 * is established and names this peer. ABSENT: every ready node in the captured
 * membership was read under its transport lock, and none held an established
 * session naming this peer when read. INCOMPLETE (the zero value): more ready
 * nodes than the capture bound, a captured node had lost its transport when
 * read, or an argument was NULL. No reference is held on return. */
enum boot_mesh_session_observation {
    BOOT_MESH_SESSION_INCOMPLETE = 0,
    BOOT_MESH_SESSION_LIVE,
    BOOT_MESH_SESSION_ABSENT,
};
enum boot_mesh_session_observation boot_mesh_observe_session_peer(
    struct net_manager *nm, const uint8_t peer_noise[32]);

/* The paired peer's greatest-seq held delegation for the exact identity the
 * pairing row binds; two different online keys at that sequence are
 * ambiguous and fail closed. Used by both requester lanes — an open or a
 * status request must pre-flight the same authority the responder will
 * re-verify. Defined in boot_mesh_status.c. */
bool boot_mesh_peer_delegation_unheld(const struct db_mesh_pairing *row);
bool boot_mesh_peer_delegation(const struct db_mesh_pairing *row,
                               struct vcs_zcode_dht_delegation *out);


/* ── Plugins block of the status capsule (boot_mesh_status_plugins.c) ────
 * Which signed plugins this machine has installed and which generation is
 * current, read-only from the HOME store. At most MAX_ITEMS rows; ids are cut
 * to PREFIX hex characters. */
#define MESH_STATUS_PLUGINS_MAX_ITEMS 8u
#define MESH_STATUS_PLUGIN_PREFIX 16u

struct mesh_status_plugin_row {
    char name[PLUGIN_NAME_MAX + 1];
    char current[MESH_STATUS_PLUGIN_PREFIX + 1];
    char last_good[MESH_STATUS_PLUGIN_PREFIX + 1];
};

struct mesh_status_plugins {
    bool available;
    const char *reason; /* when !available: home_unset|store_absent|store_unreadable */
    size_t count;       /* all installed plugins */
    size_t listed;      /* rows filled in items, <= MAX_ITEMS */
    struct mesh_status_plugin_row items[MESH_STATUS_PLUGINS_MAX_ITEMS];
};

/* Snapshot the store under `home` (NULL or relative: home_unset). Never fails:
 * every problem is reported as available=false with a reason. */
void mesh_status_plugins_read(const char *home,
                              struct mesh_status_plugins *out);

/* Append the plugins block to the rendered identity capsule `base` (a JSON
 * object, <= the cap). Rows are dropped from the end, truncated=true, until
 * the result fits; if not even zero rows fit, out is `base` byte for byte.
 * Returns false only when base is not a JSON object. */
bool mesh_status_capsule_with_plugins(const char *base, size_t base_len,
                                      const struct mesh_status_plugins *p,
                                      uint8_t out[MESH_STATUS_CAPSULE_MAX],
                                      size_t *out_len);


/* Opt-in lane, -meshstatusplugins (default off). Off: the capsule is exactly
 * the identity render; HOME and the store are never touched. On: the
 * responder copies a cached snapshot (a short mutex, no syscalls); the
 * supervised refresh tick re-reads the store at most once per
 * MESH_STATUS_PLUGINS_REFRESH_S. Before the first refresh the block says
 * available=false reason "not_yet_read". */
#define MESH_STATUS_PLUGINS_REFRESH_S 60

bool mesh_status_plugins_enabled(void);
void mesh_status_plugins_cache_snapshot(struct mesh_status_plugins *out);
void mesh_status_plugins_cache_set(const struct mesh_status_plugins *snapshot,
                                   int64_t now);
void mesh_status_plugins_cache_reset(void);
void mesh_status_plugins_cache_refresh(const char *home, int64_t now);

/* Final capsule bytes from the rendered identity `base`: unchanged when the
 * lane is off, otherwise base plus the cached plugins block. */
void mesh_status_capsule_finish(const char *base, size_t base_len,
                                uint8_t out[MESH_STATUS_CAPSULE_MAX],
                                size_t *out_len);

#endif /* ZCL_CONFIG_BOOT_MESH_STATUS_INTERNAL_H */
