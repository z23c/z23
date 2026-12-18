/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * SPDX-License-Identifier: Apache-2.0
 * purpose: Authenticated "rel" Mesh VPN NAT-traversal relay stream service.
 * Splices 1-hop streams between paired peers (A -> R -> B) with zero
 * transitive trust amplification, bounded per-session backpressure, and
 * strict lock ordering (g_relay_lock strictly inner to mesh_stream lock).
 */

#ifndef ZCL_CONFIG_MESH_RELAY_H
#define ZCL_CONFIG_MESH_RELAY_H

#include "config/mesh_stream.h"
#include "services/mesh_relay_proto.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct boot_svc_ctx;
struct mesh_receive_ring;

#define MESH_RELAY_BUF_CAP MESH_RELAY_WINDOW
#define MESH_RELAY_SERVICE_MAGIC_LEN 4u
#define MESH_RELAY_SERVICES_MAX      4u

struct mesh_relay_stats {
    uint64_t sessions_opened;
    uint64_t sessions_spliced;
    uint64_t sessions_refused;
    uint64_t bytes_relayed;
    uint32_t active_sessions;
};

/* Optional endpoint callbacks for local termination of relayed streams
 * (inbound "ZRLD" deliveries and outbound "ZRL1" client streams opened via
 * mesh_relay_open_via). Each endpoint stream receives a globally unique
 * non-zero `handle` (unlike per-peer mesh_stream ids). Stream callbacks run
 * under the mesh_stream lane lock; they may call mesh_relay_send() /
 * mesh_relay_close() but must not call mesh_stream_open() or
 * mesh_stream_visit(). */
typedef bool (*mesh_relay_on_deliver_fn)(const uint8_t origin_pubkey[32],
                                         const uint8_t relay_pubkey[32],
                                         uint32_t handle, void *ctx);
typedef void (*mesh_relay_on_data_fn)(const uint8_t peer_pubkey[32],
                                      uint32_t handle, const uint8_t *data,
                                      size_t len, bool is_client, void *ctx);
typedef void (*mesh_relay_on_close_fn)(const uint8_t peer_pubkey[32],
                                       uint32_t handle,
                                       enum mesh_stream_refusal reason,
                                       bool is_client, void *ctx);
typedef void (*mesh_relay_on_tx_ready_fn)(uint32_t handle, bool is_client,
                                          void *ctx);
typedef bool (*mesh_relay_check_tx_fn)(uint32_t handle, void *ctx);

struct mesh_relay_hooks {
    mesh_relay_on_deliver_fn on_deliver;
    mesh_relay_on_data_fn on_data;
    mesh_relay_on_close_fn on_close;
    mesh_relay_on_tx_ready_fn on_tx_ready;
    /* Revalidate endpoint authority before a queued transmit burst. */
    mesh_relay_check_tx_fn check_tx;
    void *ctx;
    /* Return credit explicitly for consumed data. The relay credits the
     * inbound demux magic itself, even though on_data sees it. */
    bool defer_rx_credit;
    /* Adopt a pre-reserved initial ring
     * when nonnull, or try to grow the adopted ring when null. Return the
     * backed capacity, or zero when the endpoint is unavailable. Initial
     * outbound adoption runs before OPEN, outside the stream lane lock. */
    uint32_t (*on_receive_capacity)(uint32_t handle, const uint8_t peer_static[32],
                                    struct mesh_receive_ring *initial,
                                    bool is_client, void *ctx);
};

/* Wire and tear down the "rel" mesh_stream service (gated by
 * MESH_PAIRING_CAP_TUNNEL). */
void mesh_relay_wire(struct boot_svc_ctx *svc);
void mesh_relay_shutdown(void);

/* Advance pending outbound relay dials and request a stream pump tick when
 * buffered bytes or closures are ready. Must be called outside mesh_stream's
 * lane lock (called from vpn_supervisor_tick). */
void mesh_relay_step(void);

/* Thread-safe snapshot of relay counters. */
void mesh_relay_get_stats(struct mesh_relay_stats *out);

/* Install or clear legacy single-consumer endpoint callbacks (pass NULL to
 * clear). When set, raw delivered streams bypass magic-based sub-service
 * demux (preserving raw-byte splice tests). */
void mesh_relay_set_hooks(const struct mesh_relay_hooks *hooks);

/* Register or unregister a 4-byte in-band magic sub-service ("ZTR2", "ZPNG",
 * "Z23C") on the shared 1-hop "rel" endpoint demux. */
bool mesh_relay_register_service(
    const uint8_t magic[MESH_RELAY_SERVICE_MAGIC_LEN],
    const struct mesh_relay_hooks *hooks);
void mesh_relay_unregister_service(
    const uint8_t magic[MESH_RELAY_SERVICE_MAGIC_LEN]);

/* True when any live paired 1-hop relay peer R (R != target, R != local) is
 * currently connected and eligible to bridge to `target_pubkey`. */
bool mesh_relay_has_relay_peer(const uint8_t target_pubkey[32]);

/* Pick any live paired 1-hop relay peer R (R != target, R != local) and open
 * a relayed stream bound to the registered sub-service `magic`. Must be called
 * outside mesh_stream's lane lock. */
enum mesh_stream_refusal mesh_relay_open_service(
    const uint8_t target_pubkey[32],
    const uint8_t magic[MESH_RELAY_SERVICE_MAGIC_LEN],
    uint32_t *handle_out);

/* Open a 1-hop relayed stream to `target_pubkey` through `relay_pubkey`.
 * Must be called outside mesh_stream's lane lock. */
enum mesh_stream_refusal mesh_relay_open_via(const uint8_t relay_pubkey[32],
                                             const uint8_t target_pubkey[32],
                                             uint32_t *handle_out);

/* Queue payload bytes on a local endpoint or client relayed stream. Safe from
 * both endpoint callbacks and external threads; drained on the stream pump. */
bool mesh_relay_send(uint32_t handle, const uint8_t *data, size_t len);

/* Return credit for delivered bytes consumed by a deferred-credit endpoint.
 * Safe from callbacks and socket workers. The stream pump sends the WINDOW. */
void mesh_relay_endpoint_grant_rx(uint32_t handle, uint32_t bytes);
void mesh_relay_grant(uint32_t handle, uint32_t bytes);

/* Available TX buffer space (bytes) on a live relayed endpoint stream, or 0
 * when backpressured / closed. Safe outside g_relay_lock. */
size_t mesh_relay_tx_room(uint32_t handle);

/* Request graceful close of a local endpoint or client relayed stream. */
bool mesh_relay_close(uint32_t handle);
/* Drop queued bytes and close both legs with a failure. */
bool mesh_relay_abort(uint32_t handle);

#ifdef ZCL_TESTING
void mesh_relay_test_bind(struct boot_svc_ctx *svc);
void mesh_relay_test_reset(void);
void mesh_relay_test_set_local_pubkey(const uint8_t pubkey[32]);
void mesh_relay_test_clear_local_pubkey(void);
typedef void (*mesh_relay_test_forward_fn)(bool toward_target, uint8_t *data, size_t size, void *ctx);
void mesh_relay_test_forward_hook(mesh_relay_test_forward_fn fn, void *ctx);
#endif

#endif /* ZCL_CONFIG_MESH_RELAY_H */
