/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/*
 * zhlod qualification: a 64-actor city district across 3 HLOD tiers.
 *
 * Builds the district, sweeps a camera from 10 m to 800 m asserting the
 * zero double-render / zero hole invariants on every frame, checks the
 * >= 4x far-distance draw-call reduction, proves hysteresis stability on a
 * threshold-hovering camera, verifies strict zero-on-failure behavior, and
 * finishes with a deterministic FNV-1a-64 digest of the whole sweep.
 */
#include "zhlod/zhlod.h"

#include <float.h>
#include <math.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define CHK(c) do { if (!(c)) return __LINE__; } while (0)

#define CITY_ACTORS   64u
#define CITY_ROWS     8u
#define CITY_SPACING  8.0f
#define DRAW_CAP      (ZHLOD_MAX_ACTORS + ZHLOD_MAX_CLUSTERS)
#define FNV_BASIS     UINT64_C(14695981039346656037)

#include "zhlod_stream_checks.h"

static void make_city(zhlod_actor *a)
{
    for (uint32_t i = 0; i < CITY_ACTORS; ++i) {
        const float h = 8.0f + (float)(i % 5u) * 4.0f; /* 8..24 m towers */
        a[i].x = (float)(i % CITY_ROWS) * CITY_SPACING;
        a[i].y = (float)(i / CITY_ROWS) * CITY_SPACING;
        a[i].z = h * 0.5f;
        a[i].hx = 2.0f;
        a[i].hy = 2.5f;
        a[i].hz = h * 0.5f;
        a[i].triangles = 96u + ((i * 13u) % 97u);
        a[i].draw_calls = (i % 5u == 0u) ? 2u : 1u;
    }
}

static zhlod_config city_cfg(float hysteresis)
{
    zhlod_config c;
    c.tier1_cell = 32.0f;
    c.tier2_cell = 128.0f;
    c.tier1_screen = 0.12f;
    c.tier2_screen = 0.08f;
    c.hysteresis = hysteresis;
    c.max_tris = 16384u;
    c.max_draws = 128u;                 /* covers tier-2 district rollups */
    c.max_children = 32u;
    return c;
}

/* Structural checks: tiers, parent links, budgets, exact merged bounds. */
static int check_structure(const zhlod_world *w)
{
    CHK(w->built == 1u);
    CHK(w->actor_count == CITY_ACTORS);
    CHK(w->tier1_count == 4u);          /* 64 m span / 32 m cells -> 2x2  */
    CHK(w->cluster_count == 5u);        /* 4 block proxies + 1 district   */
    CHK(w->total_draws == 77u);         /* 64 actors, 13 draw twice       */
    CHK(w->cluster_parent[4u] == ZHLOD_NO_PARENT);
    for (uint32_t c = 0; c < w->tier1_count; ++c) {
        const zhlod_cluster *cl = &w->clusters[c];
        CHK(w->cluster_parent[c] == 4u);
        CHK(cl->tier == 1u && cl->children > 0u);
        CHK(cl->triangles <= w->cfg.max_tris);
        CHK(cl->draw_calls <= w->cfg.max_draws);
        CHK(cl->children <= w->cfg.max_children);
    }
    CHK(w->clusters[4u].tier == 2u && w->clusters[4u].children == 4u);
    for (uint32_t i = 0; i < w->actor_count; ++i) {
        const zhlod_actor *a = &w->actors[i];
        const zhlod_cluster *cl = &w->clusters[w->actor_cluster[i]];
        CHK(w->actor_cluster[i] < w->tier1_count);
        CHK(cl->min[0] <= a->x - a->hx && a->x + a->hx <= cl->max[0]);
        CHK(cl->min[1] <= a->y - a->hy && a->y + a->hy <= cl->max[1]);
        CHK(cl->min[2] <= a->z - a->hz && a->z + a->hz <= cl->max[2]);
    }
    return 0;
}

/* One camera frame: zero double-render, zero hole, exact ratio fields. */
static int check_frame(const zhlod_world *w, const zhlod_stats *st,
                       const zhlod_draw *dr, uint32_t *seen_actor,
                       uint32_t *seen_cluster, unsigned *saw)
{
    uint32_t covered = 0u, gpu = 0u;
    CHK(st->covered_actors == CITY_ACTORS);
    CHK(st->total_draws >= 1u);
    CHK(st->source_draws == w->total_draws);
    CHK(st->reduction_num == st->source_draws);
    CHK(st->reduction_den == st->total_draws);
    memset(seen_actor, 0, CITY_ACTORS * sizeof seen_actor[0]);
    memset(seen_cluster, 0, ZHLOD_MAX_CLUSTERS * sizeof seen_cluster[0]);
    for (uint32_t i = 0; i < st->draw_entries; ++i) {
        const uint32_t idx = dr[i].index;
        CHK(dr[i].kind <= ZHLOD_DRAW_IMPOSTOR);
        if (dr[i].kind == ZHLOD_DRAW_ACTOR) {
            CHK(idx < w->actor_count);
            CHK(seen_actor[idx]++ == 0u);           /* never double-render */
            covered += 1u;
            gpu += w->actors[idx].draw_calls;
            saw[0] = 1u;
        } else if (dr[i].kind == ZHLOD_DRAW_PROXY) {
            CHK(idx < w->tier1_count);
            CHK(seen_cluster[idx]++ == 0u);
            covered += w->clusters[idx].children;
            gpu += 1u;
            saw[1] = 1u;
        } else {
            CHK(idx >= w->tier1_count && idx < w->cluster_count);
            CHK(seen_cluster[idx]++ == 0u);
            gpu += 1u;
            for (uint32_t j = 0; j < w->tier1_count; ++j) {
                if (w->cluster_parent[j] == idx)
                    covered += w->clusters[j].children;
            }
            saw[2] = 1u;
        }
    }
    CHK(st->draw_entries <= CITY_ACTORS + w->cluster_count);
    CHK(covered == CITY_ACTORS);                    /* zero holes          */
    for (uint32_t i = 0; i < CITY_ACTORS; ++i) {
        const uint32_t block = w->actor_cluster[i];
        CHK(seen_actor[i] + seen_cluster[block] + seen_cluster[w->cluster_parent[block]] == 1u);
    }
    CHK(gpu == st->total_draws);
    CHK(st->covered_actors == covered);
    return 0;
}

static int sweep(zhlod_world *w, uint64_t *digest)
{
    zhlod_draw dr[DRAW_CAP];
    static uint32_t seen_actor[CITY_ACTORS];
    static uint32_t seen_cluster[ZHLOD_MAX_CLUSTERS];
    unsigned saw[3] = { 0u, 0u, 0u };
    uint64_t h = FNV_BASIS;

    for (uint32_t d = 10u; d <= 800u; d += 10u) {   /* 10 m .. 800 m sweep */
        const float cam[3] = { 28.0f + (float)d, 28.0f, 20.0f };
        zhlod_stats st;
        const int rc = zhlod_select(w, cam, dr, DRAW_CAP, &st);
        CHK(rc == ZHLOD_OK);
        CHK(check_frame(w, &st, dr, seen_actor, seen_cluster, saw) == 0);
        if (d == 800u) {                            /* far distance: >= 4x */
            CHK(st.impostor_draws == 1u);
            CHK(st.proxy_draws == 0u && st.actor_draws == 0u);
            CHK(4u * st.total_draws <= st.source_draws);
        }
        h = zhlod_digest_draws(h, &st, dr, st.draw_entries);
    }
    CHK(saw[0] && saw[1] && saw[2]);                /* all 3 tiers live    */
    *digest = h;
    return 0;
}

/* Park just past the proxy-enter distance, then hover across the cutoff. */
static uint32_t hover_switches(zhlod_world *w)
{
    const zhlod_cluster *c0 = &w->clusters[0];
    const float k = w->cfg.tier1_screen;
    const float dstar = c0->radius * (1.0f + k) / k; /* s == k exactly     */
    const float offs[2] = { 2.0f, -2.0f };
    zhlod_draw dr[DRAW_CAP];
    zhlod_stats st;
    float cam[3];
    uint8_t prev;
    uint32_t switches = 0u;

    cam[0] = c0->center[0] + dstar + 50.0f;         /* settle: proxy ON    */
    cam[1] = c0->center[1];
    cam[2] = c0->center[2];
    if (zhlod_select(w, cam, dr, DRAW_CAP, &st) != ZHLOD_OK) return UINT32_MAX;
    prev = w->proxy_active[0];
    for (uint32_t i = 0; i < 40u; ++i) {            /* hover on the cutoff */
        cam[0] = c0->center[0] + dstar + offs[i & 1u];
        if (zhlod_select(w, cam, dr, DRAW_CAP, &st) != ZHLOD_OK) return UINT32_MAX;
        if (w->proxy_active[0] != prev) switches += 1u;
        prev = w->proxy_active[0];
    }
    return switches;
}

static int check_failures(void)
{
    static zhlod_actor big[ZHLOD_MAX_ACTORS + 1u];  /* capacity overflow   */
    zhlod_actor a[CITY_ACTORS];
    zhlod_actor one = { 4.0f, 4.0f, 6.0f, 2.0f, 2.0f, 6.0f, 100u, 1u };
    zhlod_world w;
    zhlod_config cfg = city_cfg(0.15f);
    zhlod_draw dr[4];
    zhlod_stats st;
    float cam[3] = { 100.0f, 100.0f, 20.0f };

    make_city(a);
    CHK(zhlod_build(NULL, &cfg, a, CITY_ACTORS) == ZHLOD_E_ARGS);
    CHK(zhlod_build(&w, NULL, a, CITY_ACTORS) == ZHLOD_E_ARGS);
    CHK(zhlod_build(&w, &cfg, NULL, CITY_ACTORS) == ZHLOD_E_ARGS);

    cfg.tier1_cell = 0.0f;                          /* invalid configs     */
    CHK(zhlod_build(&w, &cfg, a, CITY_ACTORS) == ZHLOD_E_ARGS);
    cfg = city_cfg(0.15f); cfg.tier2_cell = 16.0f;
    CHK(zhlod_build(&w, &cfg, a, CITY_ACTORS) == ZHLOD_E_ARGS);
    cfg = city_cfg(1.0f);                           /* margin out of range */
    CHK(zhlod_build(&w, &cfg, a, CITY_ACTORS) == ZHLOD_E_ARGS);
    cfg = city_cfg(0.15f); cfg.max_tris = 0u;
    CHK(zhlod_build(&w, &cfg, a, CITY_ACTORS) == ZHLOD_E_ARGS);

    cfg = city_cfg(0.15f);
    a[7].draw_calls = 0u;                           /* bad actor data      */
    CHK(zhlod_build(&w, &cfg, a, CITY_ACTORS) == ZHLOD_E_ARGS);
    a[7].draw_calls = 1u;
    a[3].hz = -1.0f;
    CHK(zhlod_build(&w, &cfg, a, CITY_ACTORS) == ZHLOD_E_ARGS);
    a[3].hz = 4.0f;
    cfg = city_cfg(0.15f);                          /* isolate the count   */
    CHK(zhlod_build(&w, &cfg, big, ZHLOD_MAX_ACTORS + 1u) == ZHLOD_E_CAPACITY);

    cfg = city_cfg(0.15f);                          /* strict zero/no-touch*/
    cfg.max_children = 1u;                          /* any merge violates  */
    memset(&w, 0xa5, sizeof w);
    CHK(zhlod_build(&w, &cfg, a, CITY_ACTORS) == ZHLOD_E_BUDGET);
    CHK(w.built != 1u && w.actor_count != CITY_ACTORS);

    memset(&w, 0, sizeof w);
    cam[0] = 1.0f;
    CHK(zhlod_select(&w, cam, dr, 4u, &st) == ZHLOD_E_STATE);
    cfg = city_cfg(0.15f);                          /* restore valid config */
    CHK(zhlod_build(&w, &cfg, a, CITY_ACTORS) == ZHLOD_OK);
    CHK(zhlod_select(&w, NULL, dr, 4u, &st) == ZHLOD_E_ARGS);
    w.proxy_active[0] = 7u;
    dr[0].kind = 0xeeu;
    st.actor_draws = 0x77u;
    CHK(zhlod_select(&w, cam, dr, 1u, &st) == ZHLOD_E_CAPACITY);
    CHK(w.proxy_active[0] == 7u && dr[0].kind == 0xeeu && st.actor_draws == 0x77u);
    CHK(zhlod_build(&w, &cfg, &one, 1u) == ZHLOD_OK); /* single-actor world */
    CHK(zhlod_select(&w, cam, dr, DRAW_CAP, &st) == ZHLOD_OK);
    CHK(st.covered_actors == 1u && st.total_draws == 1u);

    /* FNV-1a 64 known vectors. */
    CHK(zhlod_fnv1a(FNV_BASIS, "", 0u) == FNV_BASIS);
    CHK(zhlod_fnv1a(FNV_BASIS, "a", 1u) == UINT64_C(0xaf63dc4c8601ec8c));
    CHK(zhlod_fnv1a(FNV_BASIS, "foobar", 6u) == UINT64_C(0x85944171f73967e8));
    return 0;
}

static int check_limits(void)
{
    zhlod_config cfg = city_cfg(0.15f);
    zhlod_actor a[2] = { { .x = 1e6f, .hz = 1, .draw_calls = 1 },
                         { .x = -1e6f, .hz = 1, .draw_calls = 1 } };
    zhlod_world w;
    zhlod_stats st = { .total_draws = 42 };
    zhlod_draw dr[2] = { { .kind = 42 } };
    float cam[3] = { NAN, 0, 0 };
    cfg.tier1_cell = cfg.tier2_cell = 0.001f;
    cfg.max_tris = cfg.max_draws = UINT32_MAX;
    CHK(zhlod_build(&w, &cfg, a, 2) == ZHLOD_OK);
    CHK(w.clusters[0].cx == 999999952 && w.clusters[1].cx == -999999953);
    CHK(zhlod_select(&w, cam, dr, 2, &st) == ZHLOD_E_ARGS);
    cam[0] = INFINITY;
    CHK(zhlod_select(&w, cam, dr, 2, &st) == ZHLOD_E_ARGS);
    CHK(st.total_draws == 42 && dr[0].kind == 42 && !w.proxy_active[2]);
    a[0].draw_calls = UINT32_MAX;
    CHK(zhlod_build(&w, &cfg, a, 2) == ZHLOD_E_BUDGET);
    a[0].draw_calls = 1;
    a[0].triangles = UINT32_MAX;
    a[1].triangles = 1;
    CHK(zhlod_build(&w, &cfg, a, 2) == ZHLOD_E_BUDGET);
    a[0].hz = 0;
    CHK(zhlod_build(&w, &cfg, a, 1) == ZHLOD_E_ARGS);
    a[0].hz = INFINITY;
    CHK(zhlod_build(&w, &cfg, a, 1) == ZHLOD_E_ARGS);
    a[0].hz = FLT_MAX;
    CHK(zhlod_build(&w, &cfg, a, 1) == ZHLOD_OK);
    CHK(w.clusters[0].radius == FLT_MAX);
    cfg.tier2_screen = INFINITY;
    CHK(zhlod_build(&w, &cfg, a, 1) == ZHLOD_E_ARGS);
    return 0;
}

/* Huge extents are refused and huge distances project to nothing. */
static int check_extremes(void)
{
    const zhlod_config cfg = city_cfg(0.15f);
    zhlod_tree_config tc = { .block_cell = 40.0f, .district_shift = 2u,
                             .skyline_shift = 2u,
                             .enter_px = { 120.0f, 400.0f, 200.0f },
                             .exit_px = { 96.0f, 320.0f, 160.0f },
                             .proxy_bytes = { 1u, 1u, 1u },
                             .bytes_per_triangle = 1u };
    zhlod_actor a = { .hx = FLT_MAX, .hy = FLT_MAX, .triangles = 1u,
                      .draw_calls = 1u };
    static zhlod_world w;
    zhlod_tree t;
    uint32_t order[1];
    zhlod_node nodes[3];
    zhlod_draw dr[1];
    zhlod_stats st;

    memset(&w, 0, sizeof w);
    CHK(zhlod_build(&w, &cfg, &a, 1u) == ZHLOD_E_ARGS && w.built == 0u);
    CHK(zhlod_tree_build(&t, &tc, &a, 1u, order, nodes, 3u) == ZHLOD_E_ARGS);
    a.hx = INFINITY;
    a.hy = 0.0f;
    CHK(zhlod_tree_build(&t, &tc, &a, 1u, order, nodes, 3u) == ZHLOD_E_ARGS);
    a.hx = FLT_MAX;                 /* a float radius, too big for a tree  */
    CHK(zhlod_tree_build(&t, &tc, &a, 1u, order, nodes, 3u) == ZHLOD_E_ARGS);
    a.hx = a.hy = a.hz = FLT_MAX / 8.0f;     /* largest accepted scale     */
    CHK(zhlod_tree_build(&t, &tc, &a, 1u, order, nodes, 3u) == ZHLOD_OK);
    CHK(nodes[0].radius > FLT_MAX / 8.0f && nodes[0].radius < FLT_MAX / 4.0f);

    const zhlod_node unit = { .radius = 1.0f };
    const float far_eye[3] = { FLT_MAX, FLT_MAX, 0.0f };
    const float px = zhlod_node_px(&unit, far_eye, 900.0f);
    CHK(px >= 0.0f && px < 1e-30f);
    const float lost[3] = { INFINITY, 0.0f, 0.0f };
    CHK(zhlod_node_px(&unit, lost, 900.0f) == 0.0f);

    a.hx = a.hy = a.hz = 1.0f;
    CHK(zhlod_tree_build(&t, &tc, &a, 1u, order, nodes, 3u) == ZHLOD_OK);
    CHK(nodes[0].radius > 1.7f && nodes[0].radius < 1.8f);
    const zhlod_view v = { .eye = { FLT_MAX, FLT_MAX, 0.0f },
                           .focal_px = 900.0f };
    CHK(zhlod_tree_select(&t, &v, NULL, dr, 1u, &st) == ZHLOD_OK);
    CHK(st.impostor_draws == 1u && st.actor_draws == 0u);
    return 0;
}

int main(void)
{
    CHK(check_extremes() == 0);
    zhlod_actor a[CITY_ACTORS];
    zhlod_world w_main, w_hold, w_free, w_det;
    zhlod_config cfg, cfg_free;
    uint64_t digest1 = 0u, digest2 = 0u;
    uint32_t sw_hold, sw_free;
    int rc;

    make_city(a);
    cfg = city_cfg(0.15f);
    CHK(zhlod_build(&w_main, &cfg, a, CITY_ACTORS) == ZHLOD_OK);
    CHK(check_structure(&w_main) == 0);
    CHK(sweep(&w_main, &digest1) == 0);

    /* Hysteresis: hovering on the cutoff must not pop with a margin, and
     * must flip every step without one (proving the hover straddles it). */
    cfg = city_cfg(0.15f);
    CHK(zhlod_build(&w_hold, &cfg, a, CITY_ACTORS) == ZHLOD_OK);
    sw_hold = hover_switches(&w_hold);
    CHK(sw_hold == 0u);
    cfg_free = city_cfg(0.0f);
    CHK(zhlod_build(&w_free, &cfg_free, a, CITY_ACTORS) == ZHLOD_OK);
    sw_free = hover_switches(&w_free);
    CHK(sw_free != UINT32_MAX && sw_free >= 20u);

    /* Determinism: an independent rebuild + sweep reproduces the digest. */
    cfg = city_cfg(0.15f);
    CHK(zhlod_build(&w_det, &cfg, a, CITY_ACTORS) == ZHLOD_OK);
    CHK(sweep(&w_det, &digest2) == 0);
    CHK(digest1 == digest2);
    CHK(check_limits() == 0);
    rc = check_failures();
    CHK(rc == 0);

    printf("%016" PRIx64 "\n", digest1);
    CHK(check_world_scale(&digest2) == 0);
    printf("%016" PRIx64 "\n", digest2);
    return 0;
}
