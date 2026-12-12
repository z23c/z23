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
    uint64_t rtt_observed_at_ms; /* set when a session refresh reuses a stored ping */
    uint64_t generation; /* zero for a synchronous observation */
    bool requires_validation; /* a discovery hint, not proof of reachability */
};

#define DIRECTLINK_ROUTE_RTT_UNKNOWN UINT64_MAX

struct directlink_route_config {
    uint64_t stale_after_ms;
    uint64_t min_hold_ms;
    uint64_t switch_margin_us;
    uint32_t max_healthy_loss_x100;
    uint64_t min_backoff_ms;
    uint64_t max_backoff_ms;
    uint64_t sleep_jump_ms;
    uint64_t direct_upgrade_probe_ms;
    bool compare_transport_rtt; /* enable RTT comparisons across route tiers */
    uint8_t confirmation_samples; /* zero uses the default */
    uint64_t service_cost_floor_us; /* zero uses the default */
};

void directlink_route_config_default(struct directlink_route_config *cfg);

enum directlink_route_validation {
    DIRECTLINK_ROUTE_UNVALIDATED,
    DIRECTLINK_ROUTE_VALIDATING,
    DIRECTLINK_ROUTE_VALIDATED,
};

struct directlink_route_candidate {
    struct directlink_route_sample sample;
    uint64_t cooldown_until_ms;
    uint64_t next_probe_at_ms;
    uint32_t consecutive_failures;
    bool probed_at_clock_limit;
    enum directlink_route_validation validation;
    uint64_t probe_generation;
    uint64_t probe_started_at_ms;
    uint64_t srtt_us;
    uint64_t jitter_us;
    uint32_t smoothed_loss_x100;
    uint8_t confidence;
    uint8_t improving_samples;
    bool requires_validation;
    bool session_snapshot;
};

struct directlink_route_tracker {
    struct directlink_route_config config;
    struct directlink_route_candidate candidates[DIRECTLINK_TRANSPORT_COUNT];
    uint8_t peer_identity[32];
    uint64_t last_eval_ms;
    uint64_t selected_at_ms;
    enum directlink_transport current;
    bool initialized;
    bool evaluated; /* time zero is a valid first evaluation */
    uint64_t generation;
    uint64_t route_generation;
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
    uint64_t route_generation;
    uint64_t probe_generation; /* echo on the result of the issued probe */
};

/* NULL cfg uses defaults. peer_identity is required. A zero sleep threshold
 * disables jump detection. Backoff and periodic probe intervals must be positive. */
void directlink_route_tracker_init(struct directlink_route_tracker *tr,
                                   const struct directlink_route_config *cfg,
                                   const uint8_t peer_identity[32]);
void directlink_route_record_sample(struct directlink_route_tracker *tr,
                                    enum directlink_transport t,
                                    const struct directlink_route_sample *s);
/* Refresh an established-session snapshot without clearing open-failure
 * history. A stored ping counts once toward switch confirmation. */
void directlink_route_refresh_sample(struct directlink_route_tracker *tr,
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

/* A due probe is issued once per interval. Feed its single result back as a
 * sample with the issued probe_generation (reachable=false for a failed probe).
 * A synchronous reachable sample represents existing reachability evidence.
 * Discovery hints require a successful generation-tagged probe.
 * Non-onion decisions require the peer identity used at init. */
struct directlink_route_decision directlink_route_select(
    struct directlink_route_tracker *tr, const struct directlink_policy *policy,
    const struct directlink_peer *peer, uint64_t now_ms);

/* Measured counters become one observation. Both gamelink and route types are
 * complete here, so a caller that includes this header gets the bridge with
 * no second include and no macro. `baseline` NULL reads `stats` as a fresh
 * window: reachable means pongs_recv is nonzero, and loss is pings against
 * pongs when a probe was sent, otherwise loss_ppm / 100. A non-NULL baseline
 * is the previous snapshot of the same counters. The window is the exact
 * difference. A counter that moves backward is refused and `*out` is zeroed.
 * A window with no new pong is unreachable, with rtt_us 0 and loss 10000 when
 * any ping was sent, otherwise 0. `rtt_us` is already microseconds. Loss is
 * an integer percentage times 100, in 0..10000. `transport` must name a real
 * transport. `now_ms` must be at least 1. A NULL `out` fails; every other
 * failure zeroes `*out`. */
bool gamelink_stats_to_route_sample(const struct gamelink_stats *stats,
                                    const struct gamelink_stats *baseline,
                                    enum directlink_transport transport,
                                    uint64_t now_ms,
                                    struct directlink_route_sample *out);

/* Read `link`, record the sample for `transport`, count a failure when that
 * sample is unreachable, and return directlink_route_select(). `baseline`
 * NULL treats the link counters as a fresh window. A non-NULL baseline is the
 * previous snapshot, so a live link that later returns no new pong is
 * unreachable and fails over without reopening. The landed observation entry
 * is directlink_route_record_sample(). Policy is enforced at selection: the default
 * onion-only setting never selects a direct transport. A NULL tracker or
 * link, an unknown transport, now_ms of 0, or a counter regression returns an
 * invalid decision and leaves the tracker unchanged. */
struct directlink_route_decision gamelink_probe_update_route(
    struct directlink_route_tracker *tracker, const struct gamelink *link,
    enum directlink_transport transport,
    const struct gamelink_stats *baseline,
    const struct directlink_policy *policy, const struct directlink_peer *peer,
    uint64_t now_ms);

/* For asynchronous observations, use the generation and counter baseline
 * captured when the probe was issued. A zero generation uses the synchronous
 * bridge contract. */
struct directlink_route_decision gamelink_probe_update_route_generation(
    struct directlink_route_tracker *tracker, const struct gamelink *link,
    enum directlink_transport transport,
    const struct gamelink_stats *baseline,
    const struct directlink_policy *policy, const struct directlink_peer *peer,
    uint64_t now_ms, uint64_t generation);

#endif /* ZCL_GAMELINK_DIRECTLINK_ROUTE_H */
