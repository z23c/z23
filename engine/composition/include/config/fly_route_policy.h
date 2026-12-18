/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: Node-side route consent and status for a paired Flyover match. */
#ifndef ZCL_CONFIG_FLY_ROUTE_POLICY_H
#define ZCL_CONFIG_FLY_ROUTE_POLICY_H

#include "gamelink/directlink_channel.h"

enum fly_route_active {
    FLY_ROUTE_DISCONNECTED,
    FLY_ROUTE_APPROVED,
    FLY_ROUTE_DIRECT,
};

enum fly_route_direct_status {
    FLY_ROUTE_DIRECT_IDLE,
    FLY_ROUTE_DIRECT_POLICY,
    FLY_ROUTE_DIRECT_UNSUPPORTED,
    FLY_ROUTE_DIRECT_UNAVAILABLE,
    FLY_ROUTE_DIRECT_PENDING,
    FLY_ROUTE_DIRECT_CONFIRMED,
};

/* App-facing route status. Transport addresses and key material stay local. */
struct fly_route_status_record {
    enum fly_route_active active;
    enum fly_route_direct_status direct;
    enum directlink_refusal refusal;
};

struct fly_route_match {
    struct directlink_policy policy;
    struct directlink_peer peer;
    bool match_active;
    bool approved_available;
    bool direct_supported;
};

/* Callbacks are serialized with route use and bound to the mesh game handle.
 * Read a fresh snapshot from node settings and the authenticated match. A
 * missing match leaves the zero-initialized snapshot disconnected. The
 * incumbent route has independent admission and stays open during probing.
 * The existing transport owner starts or observes the candidate and owns
 * retries. It reports OPEN only for the confirmed candidate for this handle
 * and peer. Withdraw synchronously stops only that optional path and is safe
 * to call when no candidate exists. */
struct fly_route_owner {
    void *ctx;
    void (*read)(void *ctx, uint64_t match_handle, struct fly_route_match *out);
    enum directlink_channel_state (*candidate)(void *ctx, uint64_t match_handle,
        const struct directlink_policy *policy, const struct directlink_peer *peer);
    void (*withdraw)(void *ctx, uint64_t match_handle);
};

/* Evaluate a request and refresh the selection before subsequent route use.
 * request_direct stays set while the app wants the optional path. The
 * caller applies active to route traffic and publishes the status record. */
struct fly_route_status_record fly_route_policy_update(
    const struct fly_route_owner *owner, uint64_t match_handle, bool request_direct);

#endif
