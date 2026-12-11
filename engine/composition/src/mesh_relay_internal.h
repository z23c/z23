/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * SPDX-License-Identifier: Apache-2.0
 *
 * Purpose: private cross-TU contract between mesh_relay.c (splice core,
 * wire lifecycle, dial step, stats) and mesh_relay_endpoint.c (local
 * client/delivered endpoint slots and hooks) so each translation unit
 * stays well under the 800-line house bound.
 *
 * LOCK ORDER: relay_lock() is strictly INNER to mesh_stream's lane lock
 * and vpn_lock. Never call mesh_stream_open*, mesh_stream_visit,
 * mesh_stream_request_tick, or node_db helpers while holding relay_lock().
 */

#ifndef ZCL_CONFIG_MESH_RELAY_INTERNAL_H
#define ZCL_CONFIG_MESH_RELAY_INTERNAL_H

#include "config/mesh_relay.h"
#include "mesh_receive_ring.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define RELAY_TAG "net.mesh_relay"
#define RELAY_ENDPOINTS_MAX MESH_RELAY_MAX_SESSIONS

enum relay_role {
    RELAY_ROLE_NONE = 0,
    RELAY_ROLE_SPLICE_A = 1,
    RELAY_ROLE_SPLICE_B = 2,
    RELAY_ROLE_DELIVERED = 3,
    RELAY_ROLE_CLIENT = 4,
};

/* Shared lock, tagging, identity, pairing, and transport helpers
 * defined in mesh_relay.c. */
void relay_lock(void);
void relay_unlock(void);
void *relay_make_tag(enum relay_role role, size_t idx, uint32_t gen);
enum relay_role relay_parse_tag(void *ptr, size_t *idx_out, uint32_t *gen_out);
bool relay_local_pubkey(uint8_t out[32]);
bool relay_peer_has_tunnel_cap(const uint8_t peer_pub[32]);
bool relay_peer_is_paired(const uint8_t peer_pub[32]);
bool relay_pick_relay_peer(const uint8_t target_pub[32], uint8_t relay_out[32]);
enum mesh_stream_refusal relay_open_stream(
    const uint8_t peer_static[32], const uint8_t open_wire[MESH_RELAY_OPEN_LEN],
    void *service_state, uint64_t *stream_id_out);
void relay_mark_need_tick_locked(void);
void relay_record_refused_locked(void);

/* Handoff from stream callbacks to the readiness worker. Signaling takes
 * the poll mutex. Dispatch runs outside both the relay and stream locks. */
void mesh_tcp_poll_signal_relay_tick(void);
bool mesh_relay_dispatch_tick(void);

/* Endpoint lane callbacks and cleanup defined in mesh_relay_endpoint.c. */
enum mesh_stream_refusal relay_ep_accept_deliver(struct mesh_stream *st,
                                                 const uint8_t *payload,
                                                 size_t len);
void relay_ep_on_data(struct mesh_stream *st, size_t idx, uint32_t gen,
                      const uint8_t *payload, size_t len);
void relay_ep_tick(struct mesh_stream *st, size_t idx, uint32_t gen);
void relay_ep_on_close(struct mesh_stream *st, size_t idx, uint32_t gen,
                       enum mesh_stream_refusal reason);
void relay_ep_on_release(size_t idx, uint32_t gen);
void relay_ep_reset_locked(void);
bool relay_ep_uses_pairing(size_t idx, uint32_t gen);
void mesh_relay_endpoint_shutdown(uint32_t handle);

#endif /* ZCL_CONFIG_MESH_RELAY_INTERNAL_H */
