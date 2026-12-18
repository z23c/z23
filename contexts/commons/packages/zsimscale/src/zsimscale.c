/* SPDX-License-Identifier: Apache-2.0 */
#include "zsimscale/zsimscale.h"

#include <math.h>
#include <stddef.h>

zss_config zss_default_config(void)
{
    return (zss_config){
        .target_ms = 1000.0 / 60, .entity_budget = 250, .inbound_pps_budget = 5000,
        .split_threshold = 400, .split_hold_ticks = 120,
        .peer_packets_per_sec = 120, .peer_bytes_per_sec = 128 * 1024
    };
}

bool zss_init(zss_governor *g, const zss_config *config)
{
    if (!g || !config || !isfinite(config->target_ms) ||
        config->target_ms < 0.001 || config->target_ms > 1e9 ||
        !config->entity_budget || !config->inbound_pps_budget ||
        !config->split_threshold || !config->split_hold_ticks ||
        !config->peer_packets_per_sec || !config->peer_bytes_per_sec)
        return false;
    /* Written in place: assigning a whole-struct compound literal makes Clang
     * stage a second governor-sized (10 KiB at 256 peers) temporary on the
     * stack. Every field stays listed here, as none may be left unset. */
    g->config = *config;
    g->tier = ZSS_PRESSURE_GREEN;
    g->ewma_ms = 0.0;
    g->active_entities = 0;
    g->inbound_pps = 0;
    g->dense_ticks = 0;
    g->rise_ticks = 0;
    g->fall_ticks = 0;
    g->sampled = false;
    for (unsigned i = 0; i < ZSS_MAX_PEERS; ++i)
        g->peers[i] = (zss_peer){ 0 };
    return true;
}

static void adjust_tier(zss_governor *g, double load)
{
    static const double enter[] = { 1.0, 1.25, 1.75 };
    static const double leave[] = { 0.0, 0.90, 1.10, 1.50 };

    if (g->tier < ZSS_PRESSURE_RED && load > enter[g->tier]) {
        g->fall_ticks = 0;
        if (++g->rise_ticks == 2) {
            ++g->tier;
            g->rise_ticks = 0;
        }
    } else if (load < leave[g->tier]) {
        g->rise_ticks = 0;
        if (++g->fall_ticks == 8) {
            --g->tier;
            g->fall_ticks = 0;
        }
    } else {
        g->rise_ticks = g->fall_ticks = 0;
    }
}

static bool ready(const zss_governor *g)
{
    return g && g->config.entity_budget && (unsigned)g->tier <= ZSS_PRESSURE_RED;
}

bool zss_step_governor(zss_governor *g, double frame_ms,
                       uint32_t active_entities, uint32_t inbound_pps)
{
    if (!ready(g) || !isfinite(frame_ms) || frame_ms < 0 || frame_ms > 1e9)
        return false;

    const zss_config *c = &g->config;
    if (g->sampled)
        g->ewma_ms += (frame_ms - g->ewma_ms) * 0.25;
    else
        g->ewma_ms = frame_ms;
    g->sampled = true;
    g->active_entities = active_entities;
    g->inbound_pps = inbound_pps;

    if (active_entities <= c->split_threshold)
        g->dense_ticks = 0;
    else if (g->dense_ticks < c->split_hold_ticks)
        ++g->dense_ticks;

    double load = g->ewma_ms / c->target_ms;
    double density = (double)active_entities / c->entity_budget;
    double traffic = (double)inbound_pps / c->inbound_pps_budget;
    if (density > load) load = density;
    if (traffic > load) load = traffic;
    adjust_tier(g, load);
    return true;
}

bool zss_compute_shed_plan(const zss_governor *g, zss_shed_plan *out)
{
    static const zss_shed_plan plans[] = {
        { 60, 60, 100, 0, false },
        { 60, 30,  70, 1, false },
        { 60, 10,  35, 2, false },
        { 60,  2,  10, 3, false }
    };
    if (!ready(g) || !out) return false;
    *out = plans[g->tier];
    out->recommend_cell_split = g->dense_ticks >= g->config.split_hold_ticks;
    return true;
}

/* A second of inactivity guarantees both buckets have fully refilled.
 * Search all live entries before reusing a slot, even across gaps. */
static zss_peer *lookup(zss_governor *g, uint64_t id, uint64_t now)
{
    zss_peer *slot = NULL;
    for (unsigned i = 0; i < ZSS_MAX_PEERS; ++i) {
        zss_peer *p = &g->peers[i];
        if (p->used && p->id == id) return p;
        if (!slot && (!p->used || (now >= p->updated_ms && now - p->updated_ms >= 1000)))
            slot = p;
    }
    if (slot) {
        *slot = (zss_peer){
            .id = id, .updated_ms = now, .used = true,
            .packet_credit = 1000ULL * g->config.peer_packets_per_sec,
            .byte_credit = 1000ULL * g->config.peer_bytes_per_sec
        };
    }
    return slot;
}

/* Milli-tokens keep sub-packet refills exact. Bound elapsed before multiplying. */
static uint64_t refill(uint64_t credit, uint32_t rate, uint64_t elapsed)
{
    uint64_t cap = 1000ULL * rate;
    if (elapsed >= 1000) return cap;
    credit += elapsed * rate;
    return credit > cap ? cap : credit;
}

zss_admission zss_peer_admit(zss_governor *g, uint64_t peer_id,
                             uint64_t now_ms, uint32_t packet_bytes)
{
    if (!ready(g) || !packet_bytes || packet_bytes > g->config.peer_bytes_per_sec)
        return ZSS_ADMIT_DROPPED;

    zss_peer *p = lookup(g, peer_id, now_ms);
    if (!p || now_ms < p->updated_ms) return ZSS_ADMIT_DROPPED;

    uint64_t elapsed = now_ms - p->updated_ms;
    p->packet_credit = refill(p->packet_credit, g->config.peer_packets_per_sec, elapsed);
    p->byte_credit = refill(p->byte_credit, g->config.peer_bytes_per_sec, elapsed);
    p->updated_ms = now_ms;
    uint64_t cost = 1000ULL * packet_bytes;
    if (p->packet_credit < 1000 || p->byte_credit < cost)
        return ZSS_ADMIT_THROTTLED;

    p->packet_credit -= 1000;
    p->byte_credit -= cost;
    return ZSS_ADMIT_OK;
}
