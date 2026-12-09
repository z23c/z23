/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * SPDX-License-Identifier: Apache-2.0
 * purpose: Authenticated mesh "ping" service over the Noise mesh_stream
 * primitive. Measures authenticated RTT and confirms the responder's
 * deterministic overlay IPv4/IPv6 addresses with zero new ports or listeners.
 */

#ifndef ZCL_CONFIG_MESH_PING_H
#define ZCL_CONFIG_MESH_PING_H

#include "config/mesh_stream.h"
#include "services/mesh_overlay_addr.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct boot_svc_ctx;

#define MESH_PING_SERVICE_NAME "ping"
#define MESH_PING_REQ_BYTES 16u
#define MESH_PING_RESP_BYTES 44u
#define MESH_PING_DEFAULT_TIMEOUT_MS 5000u

struct mesh_ping_result {
    bool ok;
    bool timed_out;
    enum mesh_stream_refusal refusal;
    uint8_t nonce[8];
    int64_t rtt_us;
    int64_t responder_unix_ms;
    struct mesh_overlay_ip responder_ip;
};

/* Wire and tear down the "ping" mesh_stream service (gated by
 * MESH_PAIRING_CAP_STATUS_READ). */
void mesh_ping_wire(struct boot_svc_ctx *svc);
void mesh_ping_shutdown(void);

/* Non-blocking start + poll for deterministic single-thread loopback tests
 * or async callers. */
bool mesh_ping_start(const uint8_t peer_static[32], uint32_t *token_out,
                     enum mesh_stream_refusal *refusal_out);
bool mesh_ping_take_result(uint32_t token, struct mesh_ping_result *out);
void mesh_ping_cancel(uint32_t token);

/* Blocking authenticated ping over an established Noise session.
 * Returns true iff the responder echoed the exact nonce and sender
 * timestamp within timeout_ms. */
bool mesh_ping_peer(const uint8_t peer_static[32],
                    struct mesh_ping_result *result_out, uint32_t timeout_ms);

uint64_t mesh_ping_handled_total(void);

#ifdef ZCL_TESTING
void mesh_ping_test_bind(struct boot_svc_ctx *svc);
void mesh_ping_test_reset(void);
#endif

#endif /* ZCL_CONFIG_MESH_PING_H */
