/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: Select the data path at an admitted Flyover match's tick boundary. */
#ifndef ZCL_CONFIG_FLY_ROUTE_SWITCH_H
#define ZCL_CONFIG_FLY_ROUTE_SWITCH_H

#include "config/fly_direct_session.h"
#include "config/fly_game_link.h"

struct fly_route_traffic {
    uint64_t sent_bytes, received_bytes, stalled_ns;
};

struct fly_route_switch_status {
    enum fly_route_active active;
    size_t payload_budget;
    uint64_t switches;
    struct fly_route_traffic traffic[FLY_ROUTE_DIRECT + 1];
};

typedef void (*fly_route_receive_fn)(void *ctx, const uint8_t *bytes, size_t len);

/* One serialized match. The paired link supplies the stable session id and
 * stays pinned through fallback. The direct session must own the same local
 * mesh game handle. Only the owner calls boundary, once per game cadence. */
struct fly_route_switch {
    struct fly_game_link *paired;
    struct fly_direct_session *direct;
    uint64_t session_id, sent, received;
    uint64_t peer_generation;
    uint32_t epoch;
    size_t min_payload;
    int64_t sampled_ns;
    bool stalled, awaiting_echo, echo_pending;
    struct fly_route_switch_status status;
};

bool fly_route_switch_init(struct fly_route_switch *route, struct fly_game_link *paired,
    struct fly_direct_session *direct, uint64_t match, uint32_t epoch, size_t min_payload);

/* Payload budgets exclude the transport and match envelopes. Traffic counts
 * match datagram payload bytes (including boundary probes), excluding
 * offers, keepalives and probes. Stalls are charged to the route selected
 * during the interval. */
void fly_route_switch_boundary(struct fly_route_switch *route, bool request_direct,
    fly_route_receive_fn receive, void *ctx);
void fly_route_switch_poll(struct fly_route_switch *route,
    fly_route_receive_fn receive, void *ctx);
enum gamelink_status fly_route_switch_send(struct fly_route_switch *route,
    const uint8_t *bytes, size_t len);
void fly_route_switch_stall(struct fly_route_switch *route, bool stalled);

#endif
