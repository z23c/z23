/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Directlink route selection. See gamelink/directlink_route.h. */

#include "gamelink/directlink_route.h"

#include <string.h>

const char *directlink_transport_label(enum directlink_transport t)
{
    switch (t) {
    case DIRECTLINK_TRANSPORT_DIRECT_UDP: return "direct_udp";
    case DIRECTLINK_TRANSPORT_DIRECT_TCP: return "direct_tcp";
    case DIRECTLINK_TRANSPORT_RELAY: return "relay";
    case DIRECTLINK_TRANSPORT_ONION: return "onion";
    case DIRECTLINK_TRANSPORT_COUNT: break;
    }
    return "unknown";
}

const char *directlink_route_reason_label(enum directlink_route_reason r)
{
    static const char *const labels[] = {
        [DIRECTLINK_ROUTE_POLICY_ONION_ONLY] = "policy_onion_only",
        [DIRECTLINK_ROUTE_SELECTED_DIRECT_UDP] = "selected_direct_udp",
        [DIRECTLINK_ROUTE_SELECTED_DIRECT_TCP] = "selected_direct_tcp",
        [DIRECTLINK_ROUTE_FALLBACK_RELAY] = "fallback_relay",
        [DIRECTLINK_ROUTE_FALLBACK_ONION] = "fallback_onion",
        [DIRECTLINK_ROUTE_HYSTERESIS_HOLD] = "hysteresis_hold",
        [DIRECTLINK_ROUTE_RECOVERED_DIRECT] = "recovered_direct",
        [DIRECTLINK_ROUTE_ALL_UNREACHABLE] = "all_unreachable",
        [DIRECTLINK_ROUTE_INVALID] = "invalid",
    };
    return (unsigned)r < sizeof labels / sizeof labels[0] ? labels[r] : "unknown";
}

void directlink_route_config_default(struct directlink_route_config *cfg)
{
    if (cfg)
        *cfg = (struct directlink_route_config){
            .stale_after_ms = 60000,
            .min_hold_ms = 10000,
            .switch_margin_us = 15000,
            .max_healthy_loss_x100 = 500,
            .min_backoff_ms = 1000,
            .max_backoff_ms = 60000,
            .sleep_jump_ms = 30000,
            .direct_upgrade_probe_ms = 30000,
        };
}

void directlink_route_tracker_init(struct directlink_route_tracker *tr,
                                   const struct directlink_route_config *cfg,
                                   const uint8_t peer_identity[32])
{
    if (!tr)
        return;
    struct directlink_route_tracker initial = {.current = DIRECTLINK_TRANSPORT_COUNT};
    if (cfg)
        initial.config = *cfg;
    else
        directlink_route_config_default(&initial.config);
    if (peer_identity)
        memcpy(initial.peer_identity, peer_identity, sizeof initial.peer_identity);
    initial.initialized = peer_identity && initial.config.min_backoff_ms > 0 &&
        initial.config.min_backoff_ms <= initial.config.max_backoff_ms &&
        initial.config.max_healthy_loss_x100 <= 10000 &&
        initial.config.direct_upgrade_probe_ms > 0;
    *tr = initial;
}

static uint64_t sat_add(uint64_t left, uint64_t right)
{
    return right > UINT64_MAX - left ? UINT64_MAX : left + right;
}

static bool is_direct(enum directlink_transport t)
{
    return (unsigned)t <= DIRECTLINK_TRANSPORT_DIRECT_TCP;
}

static void clear_failure(struct directlink_route_candidate *candidate)
{
    candidate->consecutive_failures = 0;
    candidate->cooldown_until_ms = 0;
}

static void record_sample(struct directlink_route_tracker *tr,
                          enum directlink_transport t,
                          const struct directlink_route_sample *s,
                          bool clear_backoff)
{
    if (!tr || !tr->initialized || (unsigned)t >= DIRECTLINK_TRANSPORT_COUNT || !s)
        return;
    struct directlink_route_candidate *candidate = &tr->candidates[t];
    if (s->observed_at_ms < candidate->sample.observed_at_ms)
        return;
    candidate->sample = *s;
    if (s->loss_pct_x100 > 10000)
        candidate->sample.reachable = false;
    if (clear_backoff && s->available && candidate->sample.reachable &&
        s->observed_at_ms >= candidate->cooldown_until_ms)
        clear_failure(candidate);
}

void directlink_route_record_sample(struct directlink_route_tracker *tr,
                                    enum directlink_transport t,
                                    const struct directlink_route_sample *s)
{
    record_sample(tr, t, s, true);
}

void directlink_route_refresh_sample(struct directlink_route_tracker *tr,
                                     enum directlink_transport t,
                                     const struct directlink_route_sample *s)
{
    record_sample(tr, t, s, false);
}

/* FNV-1a over explicit bytes keeps jitter stable across architectures.
 * Unsigned wrap is intentional in the hash. */
static uint64_t jitter_seed(const struct directlink_route_tracker *tr,
                            enum directlink_transport t, uint32_t attempt)
{
    uint64_t hash = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < sizeof tr->peer_identity; i++)
        hash = (hash ^ tr->peer_identity[i]) * UINT64_C(1099511628211);
    hash = (hash ^ (unsigned)t) * UINT64_C(1099511628211);
    for (unsigned shift = 0; shift < 32; shift += 8)
        hash = (hash ^ ((attempt >> shift) & 255u)) * UINT64_C(1099511628211);
    return hash;
}

static uint64_t backoff(const struct directlink_route_tracker *tr,
                         enum directlink_transport t, uint32_t attempt)
{
    uint64_t delay = tr->config.min_backoff_ms;
    uint64_t cap = tr->config.max_backoff_ms;
    for (uint32_t step = 1; step < attempt && delay < cap; step++)
        delay = delay > cap / 2 ? cap : delay * 2;

    /* Jitter spans up to 25% below the nominal delay, including at the cap. */
    uint64_t spread = delay / 4;
    if (spread > delay - tr->config.min_backoff_ms)
        spread = delay - tr->config.min_backoff_ms;
    return delay - jitter_seed(tr, t, attempt) % (spread + 1);
}

void directlink_route_record_failure(struct directlink_route_tracker *tr,
                                     enum directlink_transport t, uint64_t now_ms)
{
    if (!tr || !tr->initialized || (unsigned)t >= DIRECTLINK_TRANSPORT_COUNT)
        return;
    struct directlink_route_candidate *candidate = &tr->candidates[t];
    if (now_ms < candidate->sample.observed_at_ms)
        return;
    candidate->sample.reachable = false;
    candidate->sample.observed_at_ms = now_ms;
    if (candidate->consecutive_failures < UINT32_MAX)
        candidate->consecutive_failures++;
    candidate->cooldown_until_ms = sat_add(
        now_ms, backoff(tr, t, candidate->consecutive_failures));
    candidate->next_probe_at_ms = candidate->cooldown_until_ms;
}

void directlink_route_on_channel_state(struct directlink_route_tracker *tr,
                                       enum directlink_channel_state st,
                                       uint64_t now_ms)
{
    if (!tr || !tr->initialized)
        return;
    struct directlink_route_candidate *udp =
        &tr->candidates[DIRECTLINK_TRANSPORT_DIRECT_UDP];
    if (st == DIRECTLINK_CHANNEL_FALLBACK)
        directlink_route_record_failure(tr, DIRECTLINK_TRANSPORT_DIRECT_UDP, now_ms);
    else if (st == DIRECTLINK_CHANNEL_OPEN && now_ms >= udp->sample.observed_at_ms) {
        clear_failure(udp);
        udp->next_probe_at_ms = 0;
    }
}

void directlink_route_on_network_change(struct directlink_route_tracker *tr,
                                        uint64_t now_ms)
{
    if (!tr || !tr->initialized)
        return;
    for (unsigned i = 0; i < DIRECTLINK_TRANSPORT_COUNT; i++) {
        struct directlink_route_candidate *candidate = &tr->candidates[i];
        clear_failure(candidate);
        candidate->next_probe_at_ms = 0;
        candidate->probed_at_clock_limit = false;
        if (is_direct((enum directlink_transport)i)) {
            candidate->sample.reachable = false;
            candidate->sample.observed_at_ms = now_ms;
        }
    }
    tr->last_eval_ms = now_ms;
}

static bool usable(const struct directlink_route_tracker *tr,
                   enum directlink_transport t, uint64_t now)
{
    const struct directlink_route_candidate *candidate = &tr->candidates[t];
    const struct directlink_route_sample *s = &candidate->sample;
    return s->available && s->reachable && now >= candidate->cooldown_until_ms &&
        now >= s->observed_at_ms && now - s->observed_at_ms <= tr->config.stale_after_ms;
}

static bool healthy(const struct directlink_route_tracker *tr,
                    enum directlink_transport t)
{
    return tr->candidates[t].sample.loss_pct_x100 <= tr->config.max_healthy_loss_x100;
}

static uint64_t score(const struct directlink_route_tracker *tr,
                      enum directlink_transport t)
{
    const struct directlink_route_sample *s = &tr->candidates[t].sample;
    return sat_add(s->rtt_us, UINT64_C(100) * s->loss_pct_x100);
}

static bool compare_scores(const struct directlink_route_tracker *tr,
                           enum directlink_transport a,
                           enum directlink_transport b)
{
    if (is_direct(a) && is_direct(b))
        return true;
    return tr->config.compare_transport_rtt &&
           tr->candidates[a].sample.rtt_us != DIRECTLINK_ROUTE_RTT_UNKNOWN &&
           tr->candidates[b].sample.rtt_us != DIRECTLINK_ROUTE_RTT_UNKNOWN &&
           tr->candidates[a].sample.rtt_us != tr->candidates[b].sample.rtt_us;
}

static bool preferred(const struct directlink_route_tracker *tr,
                      enum directlink_transport candidate,
                      enum directlink_transport best)
{
    if (best == DIRECTLINK_TRANSPORT_COUNT)
        return true;
    if (healthy(tr, candidate) != healthy(tr, best))
        return healthy(tr, candidate);
    /* Iteration order breaks ties and preserves the fallback ladder. */
    return compare_scores(tr, candidate, best) &&
           score(tr, candidate) < score(tr, best);
}

static bool should_hold(const struct directlink_route_tracker *tr,
                        enum directlink_transport best, uint64_t now)
{
    enum directlink_transport current = tr->current;
    if (current == best || current == DIRECTLINK_TRANSPORT_COUNT ||
        !usable(tr, current, now) || !healthy(tr, current))
        return false;
    if (now - tr->selected_at_ms < tr->config.min_hold_ms)
        return true;

    return compare_scores(tr, current, best) &&
        (score(tr, best) >= score(tr, current) ||
         score(tr, current) - score(tr, best) < tr->config.switch_margin_us);
}

static void schedule_probe(struct directlink_route_tracker *tr,
                           struct directlink_route_decision *decision, uint64_t now)
{
    /* Probe higher rungs while on fallback, or any configured candidate
     * while disconnected. Earliest deadline wins, then transport order. */
    if (is_direct(decision->selected))
        return;
    for (unsigned i = 0; i < (unsigned)decision->selected; i++) {
        struct directlink_route_candidate *candidate = &tr->candidates[i];
        if (!candidate->sample.available || candidate->probed_at_clock_limit)
            continue;
        uint64_t due = candidate->next_probe_at_ms;
        if (due < candidate->cooldown_until_ms)
            due = candidate->cooldown_until_ms;
        if (decision->probe_transport != DIRECTLINK_TRANSPORT_COUNT &&
            decision->next_probe_at_ms <= due)
            continue;
        decision->probe_transport = (enum directlink_transport)i;
        decision->next_probe_at_ms = due;
    }
    if (decision->probe_transport == DIRECTLINK_TRANSPORT_COUNT)
        return;
    if (decision->next_probe_at_ms > now)
        return;
    decision->probe_due = true;
    decision->next_probe_at_ms = now;
    struct directlink_route_candidate *candidate =
        &tr->candidates[decision->probe_transport];
    candidate->next_probe_at_ms = sat_add(now, tr->config.direct_upgrade_probe_ms);
    candidate->probed_at_clock_limit = now == UINT64_MAX;
}

static void choose_route(const struct directlink_route_tracker *tr,
                         struct directlink_route_decision *decision, uint64_t now)
{
    static const enum directlink_route_reason reasons[] = {
        DIRECTLINK_ROUTE_SELECTED_DIRECT_UDP, DIRECTLINK_ROUTE_SELECTED_DIRECT_TCP,
        DIRECTLINK_ROUTE_FALLBACK_RELAY, DIRECTLINK_ROUTE_FALLBACK_ONION,
    };
    bool allow = decision->policy_refusal == DIRECTLINK_ALLOW;
    enum directlink_transport best = DIRECTLINK_TRANSPORT_COUNT;
    unsigned first = allow ? 0u : DIRECTLINK_TRANSPORT_ONION;
    for (unsigned i = first; i < DIRECTLINK_TRANSPORT_COUNT; i++) {
        enum directlink_transport candidate = (enum directlink_transport)i;
        if (usable(tr, candidate, now) && preferred(tr, candidate, best))
            best = candidate;
    }

    decision->reason = DIRECTLINK_ROUTE_ALL_UNREACHABLE;
    if (best == DIRECTLINK_TRANSPORT_COUNT)
        return;
    decision->reason = reasons[best];
    if (!allow)
        decision->reason = DIRECTLINK_ROUTE_POLICY_ONION_ONLY;
    else if (should_hold(tr, best, now)) {
        best = tr->current;
        decision->reason = DIRECTLINK_ROUTE_HYSTERESIS_HOLD;
    } else if (is_direct(best) && (tr->current == DIRECTLINK_TRANSPORT_RELAY ||
                                  tr->current == DIRECTLINK_TRANSPORT_ONION))
        decision->reason = DIRECTLINK_ROUTE_RECOVERED_DIRECT;
    decision->selected = best;
    decision->has_route = true;
}

struct directlink_route_decision directlink_route_select(
    struct directlink_route_tracker *tr, const struct directlink_policy *policy,
    const struct directlink_peer *peer, uint64_t now_ms)
{
    enum directlink_refusal refusal = directlink_policy_decide(policy, peer);
    struct directlink_route_decision decision = {
        .selected = DIRECTLINK_TRANSPORT_COUNT,
        .reason = DIRECTLINK_ROUTE_INVALID,
        .policy_refusal = refusal,
        .probe_transport = DIRECTLINK_TRANSPORT_COUNT,
    };
    if (!tr || !tr->initialized || now_ms < tr->last_eval_ms)
        return decision;
    if (refusal == DIRECTLINK_ALLOW &&
        memcmp(tr->peer_identity, peer->identity, sizeof tr->peer_identity) != 0) {
        refusal = DIRECTLINK_REFUSE_INVALID;
        decision.policy_refusal = refusal;
    }

    if (tr->last_eval_ms > 0 && tr->config.sleep_jump_ms > 0 &&
        now_ms - tr->last_eval_ms >= tr->config.sleep_jump_ms)
        directlink_route_on_network_change(tr, now_ms);
    tr->last_eval_ms = now_ms;

    choose_route(tr, &decision, now_ms);
    decision.switched = decision.selected != tr->current;
    if (decision.switched) {
        tr->current = decision.selected;
        tr->selected_at_ms = now_ms;
    }
    if (refusal == DIRECTLINK_ALLOW)
        schedule_probe(tr, &decision, now_ms);
    return decision;
}
