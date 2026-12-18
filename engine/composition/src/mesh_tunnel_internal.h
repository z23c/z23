/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * SPDX-License-Identifier: Apache-2.0
 * purpose: Internal seam between mesh_tunnel.c and mesh_tunnel_relay.c for
 * automatic 1-hop "rel" NAT-traversal fallback (Direct -> Tor -> Relay).
 */

#ifndef ZCL_MESH_TUNNEL_INTERNAL_H
#define ZCL_MESH_TUNNEL_INTERNAL_H

#include "mesh_stream_internal.h"
#include "config/mesh_tunnel.h"
#include "platform/socket_compat.h"
#include "services/mesh_buffer_budget.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct boot_svc_ctx;
struct db_mesh_pairing;
struct mesh_tcp_poll_set;
struct node_db;

/* Clean remote CLOSE can transfer pending output to a detached drain. */
struct mesh_tunnel_session {
    platform_socket_t sock;
    size_t poll_index;
    bool connecting;
    bool read_hangup; /* drain queued TCP reads on credit before closing */
    bool write_busy;
    bool paired_window;
    bool seed_pending;
    uint32_t write_reserved;
    uint64_t listener_id;
    char peer[65];
    uint16_t target_port;
    int64_t next_pairing_check_unix;
    uint32_t pending_len;
    uint32_t pending_off;
    uint32_t prefix_len;
    uint32_t prefix_off;
    uint64_t bytes_to_peer;
    uint64_t bytes_from_peer;
    int64_t send_retry_ms;
    uint8_t prefix[32];
    uint8_t *pending;
    uint32_t receive_capacity;
    uint32_t target_bytes;
    uint64_t delivered_sample_bytes;
    uint64_t rate_Bps;
    uint64_t min_rtt_ns;
    int64_t rtt_epoch_ns;
    int64_t next_rtt_check_ns;
    int64_t sample_start_ns;
    int64_t last_progress_ns;
    struct mesh_buffer_lease receive_lease;
    struct mesh_buffer_lease drain_lease;
    struct stream_data_authority drain_authority;
    bool has_drain_authority;
    int64_t last_byte_unix;
    int64_t drain_deadline_ms; /* detached after a clean peer CLOSE */
    struct mesh_tunnel_session *next_drain;
};

int64_t mesh_tunnel_now_unix(void);
void mesh_tunnel_end(struct mesh_stream *st, enum mesh_tunnel_refusal why);
struct mesh_tunnel_session *mesh_tunnel_session_alloc(void);
void mesh_tunnel_lock(void);
void mesh_tunnel_unlock(void);
/* Budget lifecycle and lease changes run under the tunnel mutex. */
bool mesh_tunnel_budget_start_locked(const struct mesh_buffer_budget_config *config);
void mesh_tunnel_budget_stop_locked(void);
bool mesh_tunnel_reserve_initial(struct mesh_tunnel_session *s,
                                 const uint8_t peer_static[32],
                                 enum mesh_buffer_tier tier, uint32_t capacity);
/* Caller holds the tunnel mutex while reclaiming a session. */
void mesh_tunnel_session_free(struct mesh_tunnel_session *s);
void mesh_tunnel_flush_credit(struct mesh_stream *st, struct mesh_tunnel_session *s,
                              bool flush_remainder);
void mesh_tunnel_paired_window(struct mesh_stream *st);
void mesh_tunnel_session_retire(struct mesh_tunnel_session *s);
void mesh_tunnel_write_ready(struct mesh_stream *st, struct mesh_tunnel_session *s);
enum mesh_stream_send_state mesh_tunnel_drain_socket(
    struct mesh_stream *st, uint32_t allowance, void *ctx);
void mesh_tunnel_service_data(struct mesh_stream *st, const uint8_t *payload,
                              size_t payload_len, void *ctx);

/* The tunnel mutex protects all detached sessions and their poll indices. */
bool mesh_tunnel_defer_close(struct mesh_tunnel_session *s);
int64_t mesh_tunnel_snapshot_drains(struct mesh_tcp_poll_set *set);
void mesh_tunnel_dispatch_drains(const struct mesh_tcp_poll_set *set);
void mesh_tunnel_cancel_drains(uint64_t listener_id, const char *peer,
                               uint16_t port);
#ifdef ZCL_TESTING
size_t mesh_tunnel_count_drains_locked(void);
size_t mesh_tunnel_test_draining_count(void);
#endif

/* Shared admission and decode helpers in mesh_tunnel.c. */
bool mesh_tunnel_decode_open_hdr(const uint8_t *buf, size_t len,
                                 uint16_t *port_out);
enum mesh_tunnel_refusal mesh_tunnel_admit_inbound(
    const uint8_t peer_static[32], uint16_t port, char peer_id_out[65]);
bool mesh_tunnel_recheck_inbound(const uint8_t peer_static[32],
                                 const char *peer_id, uint16_t port);
void mesh_tunnel_note_stream_opened(void);
void mesh_tunnel_pairing_changed(struct node_db *ndb, const struct db_mesh_pairing *row);

/* 1-hop relay tunnel lifecycle and fallback open (mesh_tunnel_relay.c). */
void mesh_tunnel_relay_wire(struct boot_svc_ctx *svc);
void mesh_tunnel_relay_shutdown(void);
void mesh_tunnel_relay_step(void);
enum mesh_stream_refusal mesh_tunnel_relay_open(
    const uint8_t target_static[32], const uint8_t *header, size_t header_len,
    platform_socket_t sock, const uint8_t *prefix, size_t prefix_len,
    uint64_t listener_id, uint64_t *stream_id_out);

#ifdef ZCL_TESTING
void mesh_tunnel_relay_test_bind(struct boot_svc_ctx *svc);
void mesh_tunnel_relay_test_reset(void);
struct node_db;
void mesh_tunnel_relay_test_authorities(struct node_db *initiator, struct node_db *acceptor,
                                      const uint8_t acceptor_pub[32]);
bool mesh_tunnel_relay_test_wiped(void);
bool mesh_tunnel_relay_test_pairing_wiped(const struct node_db *ndb);
bool mesh_tunnel_relay_test_wait_for_fin(void);
struct mesh_stream_e2e;
struct mesh_pairing_relay_credential;
bool mesh_tunnel_relay_test_client(struct mesh_stream_e2e *session,
    const uint8_t local[32], const uint8_t peer[32],
    const struct mesh_pairing_relay_credential *credential, uint8_t *initial);
#endif

#endif /* ZCL_MESH_TUNNEL_INTERNAL_H */
