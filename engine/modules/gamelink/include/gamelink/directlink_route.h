/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Directlink route selection and reconnect scheduling. The caller supplies
 * observations and monotonic time, and executes any requested probe. */

#ifndef ZCL_GAMELINK_DIRECTLINK_ROUTE_H
#define ZCL_GAMELINK_DIRECTLINK_ROUTE_H

#include "gamelink/directlink_channel.h"

enum directlink_transport {
    DIRECTLINK_TRANSPORT_DIRECT_UDP = 0,
    DIRECTLINK_TRANSPORT_DIRECT_TCP = 1,
    DIRECTLINK_TRANSPORT_RELAY = 2,
    DIRECTLINK_TRANSPORT_ONION = 3,
    DIRECTLINK_TRANSPORT_COUNT = 4
};

const char *directlink_transport_label(enum directlink_transport t);

enum directlink_route_reason {
    DIRECTLINK_ROUTE_POLICY_ONION_ONLY,
    DIRECTLINK_ROUTE_SELECTED_DIRECT_UDP,
    DIRECTLINK_ROUTE_SELECTED_DIRECT_TCP,
    DIRECTLINK_ROUTE_FALLBACK_RELAY,
    DIRECTLINK_ROUTE_FALLBACK_ONION,
    DIRECTLINK_ROUTE_HYSTERESIS_HOLD,
    DIRECTLINK_ROUTE_RECOVERED_DIRECT,
    DIRECTLINK_ROUTE_ALL_UNREACHABLE,
    DIRECTLINK_ROUTE_INVALID
};

const char *directlink_route_reason_label(enum directlink_route_reason r);

struct directlink_route_sample {
    bool available;
    bool reachable;
    uint64_t rtt_us;
    uint32_t loss_pct_x100;
    uint64_t observed_at_ms;
};

struct directlink_route_config {
    uint64_t stale_after_ms;
    uint64_t min_hold_ms;
    uint64_t switch_margin_us;
    uint32_t max_healthy_loss_x100;
    uint64_t min_backoff_ms;
    uint64_t max_backoff_ms;
    uint64_t sleep_jump_ms;
    uint64_t direct_upgrade_probe_ms;
};

void directlink_route_config_default(struct directlink_route_config *cfg);

struct directlink_route_candidate {
    struct directlink_route_sample sample;
    uint64_t cooldown_until_ms;
    uint64_t next_probe_at_ms;
    uint32_t consecutive_failures;
    bool probed_at_clock_limit;
};

struct directlink_route_tracker {
    struct directlink_route_config config;
    struct directlink_route_candidate candidates[DIRECTLINK_TRANSPORT_COUNT];
    uint8_t peer_identity[32];
    uint64_t last_eval_ms;
    uint64_t selected_at_ms;
    enum directlink_transport current;
    bool initialized;
};

struct directlink_route_decision {
    enum directlink_transport selected; /* COUNT when there is no route */
    bool has_route;
    enum directlink_route_reason reason;
    enum directlink_refusal policy_refusal;
    bool switched; /* includes acquiring or losing a route */
    bool probe_due;
    enum directlink_transport probe_transport; /* COUNT with no scheduled probe */
    uint64_t next_probe_at_ms; /* deadline of the returned probe, zero if absent */
};

/* NULL cfg uses defaults. peer_identity is required. A zero sleep threshold
 * disables jump detection. Backoff and periodic probe intervals must be positive. */
void directlink_route_tracker_init(struct directlink_route_tracker *tr,
                                   const struct directlink_route_config *cfg,
                                   const uint8_t peer_identity[32]);
void directlink_route_record_sample(struct directlink_route_tracker *tr,
                                    enum directlink_transport t,
                                    const struct directlink_route_sample *s);
void directlink_route_record_failure(struct directlink_route_tracker *tr,
                                     enum directlink_transport t, uint64_t now_ms);
/* OPEN clears UDP backoff. Supply a sample to refresh reachability and metrics. */
void directlink_route_on_channel_state(struct directlink_route_tracker *tr,
                                       enum directlink_channel_state st,
                                       uint64_t now_ms);
void directlink_route_on_network_change(struct directlink_route_tracker *tr,
                                        uint64_t now_ms);

/* A due probe is issued once per interval. Feed its result back as a sample
 * or failure. Non-onion decisions require the peer identity used at init. */
struct directlink_route_decision directlink_route_select(
    struct directlink_route_tracker *tr, const struct directlink_policy *policy,
    const struct directlink_peer *peer, uint64_t now_ms);

#endif /* ZCL_GAMELINK_DIRECTLINK_ROUTE_H */
