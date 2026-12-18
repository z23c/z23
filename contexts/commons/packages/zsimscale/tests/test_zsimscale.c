/* SPDX-License-Identifier: Apache-2.0 */
#include "zsimscale/zsimscale.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void check(bool ok, int line, const char *expr)
{
    if (ok) return;
    fprintf(stderr, "line %d failed: %s\n", line, expr);
    exit(EXIT_FAILURE);
}

#define CHECK(expr) check((expr), __LINE__, #expr)

/* zss_governor is 10312 bytes. Every test keeps its governors in static
 * storage so no function frame approaches the 16 KiB stack limit. */

static void transitions(void)
{
    zss_config c = zss_default_config();
    static zss_governor g;
    CHECK(zss_init(&g, &c));
    const unsigned npc[] = {60, 30, 10, 2};
    const unsigned particles[] = {100, 70, 35, 10};
    for (unsigned tick = 0; tick <= 6; ++tick) {
        if (tick) CHECK(zss_step_governor(&g, 10, 500, 1));
        CHECK((unsigned)g.tier == tick / 2);
        zss_shed_plan p;
        CHECK(zss_compute_shed_plan(&g, &p));
        CHECK(p.hero_hz == 60);
        CHECK(p.npc_hz == npc[g.tier]);
        CHECK(p.particle_budget_pct == particles[g.tier]);
        CHECK(p.distant_lod_bias == (unsigned)g.tier);
    }
    for (unsigned i = 1; i <= 24; ++i) {
        CHECK(zss_step_governor(&g, 10, 10, 10));
        CHECK((unsigned)g.tier == 3 - i / 8);
    }
}

static void hysteresis(void)
{
    static zss_governor g;
    zss_config c = zss_default_config();
    CHECK(zss_init(&g, &c));
    CHECK(zss_step_governor(&g, 10, 500, 0));
    CHECK(zss_step_governor(&g, 10, 250, 0));
    CHECK(zss_step_governor(&g, 10, 251, 0));
    CHECK(g.tier == ZSS_PRESSURE_GREEN);
    CHECK(zss_step_governor(&g, 10, 251, 0));
    for (int i = 0; i < 30; ++i)
        CHECK(zss_step_governor(&g, 10, 225, 0));
    CHECK(g.tier == ZSS_PRESSURE_YELLOW);
    for (int i = 0; i < 7; ++i)
        CHECK(zss_step_governor(&g, 10, 1, 0));
    CHECK(zss_step_governor(&g, 10, 240, 0));
    CHECK(zss_step_governor(&g, 10, 1, 0));
    CHECK(g.tier == ZSS_PRESSURE_YELLOW);
}

static void signals(void)
{
    zss_config c = zss_default_config();
    static zss_governor g;
    CHECK(zss_init(&g, &c));
    CHECK(zss_step_governor(&g, 8, 0, 0));
    CHECK(zss_step_governor(&g, 40, 0, 0));
    CHECK(g.ewma_ms == 16);
    CHECK(g.tier == ZSS_PRESSURE_GREEN);
    for (int i = 0; i < 12; ++i) CHECK(zss_step_governor(&g, 40, 0, 0));
    CHECK(g.tier == ZSS_PRESSURE_RED);
    CHECK(zss_init(&g, &c));
    for (int i = 0; i < 6; ++i) CHECK(zss_step_governor(&g, 0, 0, 10000));
    CHECK(g.tier == ZSS_PRESSURE_RED);
    CHECK(g.inbound_pps == 10000);
    CHECK(g.dense_ticks == 0);
}

static void split(void)
{
    zss_config c = zss_default_config();
    c.split_hold_ticks = 3;
    static zss_governor g;
    CHECK(zss_init(&g, &c));
    const unsigned counts[] = {401, 401, 400, 401, 401, 401, 500, 399};
    for (unsigned i = 0; i < sizeof counts / sizeof *counts; ++i) {
        zss_shed_plan p;
        CHECK(zss_step_governor(&g, 10, counts[i], 1));
        CHECK(g.active_entities == counts[i]);
        CHECK(zss_compute_shed_plan(&g, &p));
        CHECK(p.recommend_cell_split == (i == 5 || i == 6));
        CHECK(g.dense_ticks <= 3);
    }
}

static void quotas(void)
{
    zss_config c = zss_default_config();
    c.peer_packets_per_sec = 2;
    c.peer_bytes_per_sec = 100;
    static zss_governor g;
    CHECK(zss_init(&g, &c));
    CHECK(zss_peer_admit(&g, 0, 0, 90) == ZSS_ADMIT_OK);
    CHECK(zss_peer_admit(&g, 0, 0, 11) == ZSS_ADMIT_THROTTLED);
    CHECK(zss_peer_admit(&g, 0, 0, 10) == ZSS_ADMIT_OK);
    for (unsigned i = 0; i < 500; ++i)
        CHECK(zss_peer_admit(&g, 0, i, 1) == ZSS_ADMIT_THROTTLED);
    CHECK(zss_peer_admit(&g, 1, 499, 100) == ZSS_ADMIT_OK);
    CHECK(zss_peer_admit(&g, 0, 500, 51) == ZSS_ADMIT_THROTTLED);
    CHECK(zss_peer_admit(&g, 0, 500, 50) == ZSS_ADMIT_OK);
    CHECK(zss_peer_admit(&g, 0, 499, 1) == ZSS_ADMIT_DROPPED);
    CHECK(zss_peer_admit(&g, 0, 999, 1) == ZSS_ADMIT_THROTTLED);
    CHECK(zss_peer_admit(&g, 0, UINT64_MAX, 100) == ZSS_ADMIT_OK);
    CHECK(zss_peer_admit(&g, 0, UINT64_MAX, 1) == ZSS_ADMIT_THROTTLED);
}

static void capacity(void)
{
    zss_config c = zss_default_config();
    c.peer_bytes_per_sec = UINT32_MAX;
    c.peer_packets_per_sec = 1;
    static zss_governor g;
    CHECK(zss_init(&g, &c));
    for (unsigned i = 0; i < ZSS_MAX_PEERS; ++i)
        CHECK(zss_peer_admit(&g, i, i, UINT32_MAX) == ZSS_ADMIT_OK);
    CHECK(zss_peer_admit(&g, UINT64_MAX, 999, 1) == ZSS_ADMIT_DROPPED);
    CHECK(zss_peer_admit(&g, ZSS_MAX_PEERS - 1, 1000, 1) == ZSS_ADMIT_THROTTLED);
    CHECK(zss_peer_admit(&g, UINT64_MAX, 1000, 1) == ZSS_ADMIT_OK);
    CHECK(zss_peer_admit(&g, 0, 1000, 1) == ZSS_ADMIT_DROPPED);
    CHECK(zss_peer_admit(&g, 1, 1001, UINT32_MAX) == ZSS_ADMIT_OK);
}

/* 256 players: every slot is admitted and rate-limited on its own, a 257th
 * peer fails closed without displacing a live peer, and only a slot idle for
 * the full 1000 ms is reused. Buckets: 2000 packet and 100000 byte
 * milli-tokens, i.e. 2 packets and 100 bytes. */
static void full_table(void)
{
    const uint64_t extra = ZSS_MAX_PEERS;
    zss_config c = zss_default_config();
    c.peer_packets_per_sec = 2;
    c.peer_bytes_per_sec = 100;
    static zss_governor g;
    CHECK(ZSS_MAX_PEERS == 256);
    CHECK(zss_init(&g, &c));
    for (unsigned i = 0; i < ZSS_MAX_PEERS; ++i)
        CHECK(zss_peer_admit(&g, i, 0, 100) == ZSS_ADMIT_OK);
    CHECK(zss_peer_admit(&g, extra, 1, 1) == ZSS_ADMIT_DROPPED);
    for (unsigned i = 0; i < ZSS_MAX_PEERS; ++i) {
        /* 1 ms refills 100 milli-tokens, short of the 1000 a packet costs:
         * the byte bucket binds. */
        CHECK(zss_peer_admit(&g, i, 1, 1) == ZSS_ADMIT_THROTTLED);
        CHECK(zss_peer_admit(&g, i, 500, 1) == ZSS_ADMIT_OK);
        CHECK(zss_peer_admit(&g, i, 500, 1) == ZSS_ADMIT_OK);
        /* Two packets spent: the packet bucket binds while bytes remain. */
        CHECK(zss_peer_admit(&g, i, 500, 1) == ZSS_ADMIT_THROTTLED);
    }
    /* Keep every peer but 0 live, so 0 alone goes idle. */
    for (unsigned i = 1; i < ZSS_MAX_PEERS; ++i)
        CHECK(zss_peer_admit(&g, i, 1000, 1) == ZSS_ADMIT_OK);
    CHECK(zss_peer_admit(&g, extra, 1499, 1) == ZSS_ADMIT_DROPPED);
    CHECK(zss_peer_admit(&g, extra, 1500, 1) == ZSS_ADMIT_OK);
    CHECK(zss_peer_admit(&g, 0, 1500, 1) == ZSS_ADMIT_DROPPED);
    for (unsigned i = 1; i < ZSS_MAX_PEERS; ++i)
        CHECK(zss_peer_admit(&g, i, 1500, 1) == ZSS_ADMIT_OK);
    CHECK(zss_peer_admit(&g, ZSS_MAX_PEERS - 1, 1500, 1) == ZSS_ADMIT_THROTTLED);
}

static void guards(void)
{
    zss_config c = zss_default_config();
    static zss_governor g = {0};
    zss_shed_plan p = {0};
    CHECK(!zss_init(NULL, &c));
    CHECK(!zss_init(&g, NULL));
    CHECK(!zss_step_governor(NULL, 0, 0, 0));
    CHECK(!zss_compute_shed_plan(NULL, &p));
    CHECK(!zss_compute_shed_plan(&g, &p));
    CHECK(zss_peer_admit(NULL, 1, 0, 1) == ZSS_ADMIT_DROPPED);
    CHECK(zss_init(&g, &c));
    CHECK(!zss_compute_shed_plan(&g, NULL));
    CHECK(zss_peer_admit(&g, 1, 0, 0) == ZSS_ADMIT_DROPPED);
    CHECK(zss_peer_admit(&g, 1, 0, UINT32_MAX) == ZSS_ADMIT_DROPPED);
    const double invalid[] = {NAN, INFINITY, -INFINITY, -1, 1e10};
    for (unsigned i = 0; i < sizeof invalid / sizeof *invalid; ++i) {
        c.target_ms = invalid[i];
        CHECK(!zss_init(&g, &c));
        CHECK(!zss_step_governor(&g, invalid[i], 500, 1));
    }
    CHECK(!g.sampled);
    CHECK(g.dense_ticks == 0);
    c = zss_default_config();
    c.split_hold_ticks = 0;
    CHECK(!zss_init(&g, &c));
    CHECK(zss_step_governor(&g, 10, 1, 1));
}

static bool same_config(const zss_config *a, const zss_config *b)
{
    return a->target_ms == b->target_ms && a->entity_budget == b->entity_budget &&
           a->inbound_pps_budget == b->inbound_pps_budget &&
           a->split_threshold == b->split_threshold &&
           a->split_hold_ticks == b->split_hold_ticks &&
           a->peer_packets_per_sec == b->peer_packets_per_sec &&
           a->peer_bytes_per_sec == b->peer_bytes_per_sec;
}

/* zss_init writes fields in place: every one must be reset, whatever the
 * caller's storage held before. */
static void init_resets(void)
{
    zss_config c = zss_default_config();
    static zss_governor g;
    memset(&g, 0xA5, sizeof g);
    CHECK(zss_init(&g, &c));
    CHECK(same_config(&g.config, &c));
    CHECK(g.tier == ZSS_PRESSURE_GREEN && g.ewma_ms == 0.0);
    CHECK(g.active_entities == 0 && g.inbound_pps == 0 && g.dense_ticks == 0);
    CHECK(g.rise_ticks == 0 && g.fall_ticks == 0 && !g.sampled);
    for (unsigned i = 0; i < ZSS_MAX_PEERS; ++i) {
        const zss_peer *p = &g.peers[i];
        CHECK(p->id == 0 && p->updated_ms == 0);
        CHECK(p->packet_credit == 0 && p->byte_credit == 0 && !p->used);
    }
    /* Re-initializing from the governor's own config keeps that config. */
    CHECK(zss_step_governor(&g, 10, 500, 1));
    CHECK(zss_init(&g, &g.config));
    CHECK(same_config(&g.config, &c) && !g.sampled);
}

static void replay(void)
{
    zss_config c = zss_default_config();
    static zss_governor a, b;
    CHECK(zss_init(&a, &c));
    CHECK(zss_init(&b, &c));
    for (unsigned i = 0; i < 2000; ++i) {
        double ms = (i % 73) * 0.6;
        CHECK(zss_step_governor(&a, ms, i % 600, i * 4));
        CHECK(zss_step_governor(&b, ms, i % 600, i * 4));
        CHECK(a.tier == b.tier);
        CHECK(a.ewma_ms == b.ewma_ms);
        CHECK(a.dense_ticks == b.dense_ticks);
        CHECK(zss_peer_admit(&a, i % 3, i, i + 1) ==
              zss_peer_admit(&b, i % 3, i, i + 1));
    }
}

int main(void)
{
    transitions();
    hysteresis();
    signals();
    split();
    quotas();
    capacity();
    full_table();
    guards();
    init_resets();
    replay();
    puts("zsimscale tests passed");
    return 0;
}
