/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/* Tree, impostor and streaming qualification, included by test_zhlod.c.
 * Prints and digests integers only, so both compilers agree byte for byte. */
#ifndef ZHLOD_STREAM_CHECKS_H
#define ZHLOD_STREAM_CHECKS_H

#include "zhlod/zhlod.h"

#define SKY_ITEMS 2048u
#define SKY_RES   SKY_ITEMS * ZHLOD_RESOURCES_PER_ITEM
#define IMP_GRID  16u

static zhlod_actor sky_items[SKY_ITEMS];

typedef struct {
    zhlod_tree tree;
    uint32_t order[SKY_ITEMS];
    zhlod_node nodes[SKY_ITEMS * ZHLOD_TREE_NODES_PER_ITEM];
} sky_world;

typedef struct {
    zhlod_stream s;
    uint8_t state[SKY_RES], pinned[SKY_RES];
    zhlod_stream_entry queue[SKY_RES];
    uint32_t loads[SKY_RES], evicts[SKY_RES];
} sky_stream;

static void make_skyline(void)
{
    for (uint32_t i = 0; i < SKY_ITEMS; ++i) {
        zhlod_actor *a = &sky_items[i];
        const float h = 6.0f + (float)(i % 7u) * 3.0f;
        a->x = (float)(i % 64u) * 10.0f - 320.0f; /* straddles the origin */
        a->y = (float)(i / 64u) * 10.0f - 160.0f;
        a->z = h * 0.5f;
        a->hx = a->hy = 3.0f;
        a->hz = h * 0.5f;
        a->triangles = 100u + i % 50u;
        a->draw_calls = 1u + (i % 9u == 0u);
    }
}

static zhlod_tree_config sky_cfg(float exit_ratio)
{
    zhlod_tree_config c = { .block_cell = 40.0f, .district_shift = 2u,
                            .skyline_shift = 2u,
                            .enter_px = { 120.0f, 400.0f, 200.0f },
                            .proxy_bytes = { 4000u, 16000u, 32000u },
                            .bytes_per_triangle = 32u };
    for (int l = 0; l < 3; ++l) c.exit_px[l] = c.enter_px[l] * exit_ratio;
    return c;
}

static int sky_build(sky_world *w, float exit_ratio)
{
    const zhlod_tree_config cfg = sky_cfg(exit_ratio);
    return zhlod_tree_build(&w->tree, &cfg, sky_items, SKY_ITEMS, w->order,
                            w->nodes, SKY_ITEMS * ZHLOD_TREE_NODES_PER_ITEM);
}

/* Every actor covered by exactly one draw. */
static int sky_covered(const zhlod_tree *t, const zhlod_draw *d,
                       const zhlod_stats *st)
{
    static uint8_t seen[SKY_ITEMS];
    memset(seen, 0, sizeof seen);
    CHK(st->covered_actors == SKY_ITEMS);
    for (uint32_t i = 0; i < st->draw_entries; ++i) {
        if (d[i].kind == ZHLOD_DRAW_ACTOR) {
            CHK(seen[d[i].index]++ == 0u);
            continue;
        }
        const zhlod_node *n = &t->nodes[d[i].index];
        for (uint32_t k = n->first; k < n->first + n->count; ++k)
            CHK(seen[t->order[k]]++ == 0u);
    }
    for (uint32_t i = 0; i < SKY_ITEMS; ++i) CHK(seen[i] == 1u);
    return 0;
}

/* Node spheres enclose members; levels nest and account exactly. */
static int sky_structure(const zhlod_tree *t)
{
    uint32_t members[3] = { 0u, 0u, 0u };
    CHK(t->level_count[0] > t->level_count[1]);
    CHK(t->level_count[1] > t->level_count[2] && t->level_count[2] > 0u);
    for (uint32_t i = 0; i < t->node_count; ++i) {
        const zhlod_node *n = &t->nodes[i];
        members[n->level] += n->count;
        CHK(n->savings == n->draw_calls - 1u);
        CHK((n->parent == ZHLOD_NO_PARENT) == (n->level == 2u));
        for (uint32_t k = n->first; k < n->first + n->count; ++k) {
            const zhlod_actor *a = &t->items[t->order[k]];
            const double dx = a->x - n->center[0], dy = a->y - n->center[1];
            const double dz = a->z - n->center[2];
            CHK(sqrt(dx * dx + dy * dy + dz * dz) <= n->radius + 1e-3);
        }
    }
    CHK(members[0] == SKY_ITEMS && members[1] == SKY_ITEMS &&
        members[2] == SKY_ITEMS);
    return 0;
}

static int check_collapse(uint64_t *h)
{
    static sky_world w;
    static zhlod_draw dr[SKY_ITEMS];
    zhlod_view v = { .eye = { 0.0f, 0.0f, 700.0f }, .focal_px = 900.0f };
    zhlod_stats st;

    CHK(sky_build(&w, 0.8f) == ZHLOD_OK);
    CHK(sky_structure(&w.tree) == 0);
    CHK(zhlod_tree_select(&w.tree, &v, NULL, dr, SKY_ITEMS, &st) == ZHLOD_OK);
    CHK(sky_covered(&w.tree, dr, &st) == 0);
    CHK(st.total_draws < 120u && 15u * st.total_draws <= st.source_draws);
    *h = zhlod_digest_draws(*h, &st, dr, st.draw_entries);
    printf("flyover draws=%u/%u\n", (unsigned)st.total_draws,
           (unsigned)st.source_draws);

    v.eye[0] = -450.0f;
    v.eye[2] = 5.0f;              /* street level, city edge: mixed detail */
    CHK(zhlod_tree_select(&w.tree, &v, NULL, dr, SKY_ITEMS, &st) == ZHLOD_OK);
    CHK(sky_covered(&w.tree, dr, &st) == 0);
    CHK(st.actor_draws > 0u && st.proxy_draws > 0u);
    *h = zhlod_digest_draws(*h, &st, dr, st.draw_entries);

    v.eye[0] = 0.0f;
    v.eye[2] = 50000.0f;                   /* orbit: skyline impostors only */
    CHK(zhlod_tree_select(&w.tree, &v, NULL, dr, SKY_ITEMS, &st) == ZHLOD_OK);
    CHK(sky_covered(&w.tree, dr, &st) == 0);
    CHK(st.total_draws == w.tree.level_count[2]);
    CHK(st.impostor_draws == st.total_draws);

    const zhlod_stats before = st;         /* failures touch nothing */
    v.eye[2] = 5.0f;
    CHK(zhlod_tree_select(&w.tree, &v, NULL, dr, 1u, &st) == ZHLOD_E_CAPACITY);
    CHK(memcmp(&before, &st, sizeof st) == 0);
    for (uint32_t i = 0; i < w.tree.node_count; ++i)
        CHK(w.nodes[i].level != 0u || !w.nodes[i].open);
    v.eye[0] = NAN;
    CHK(zhlod_tree_select(&w.tree, &v, NULL, dr, SKY_ITEMS, &st) == ZHLOD_E_ARGS);
    return 0;
}

/* Flips after one warm-up cycle of a +-2 m hover on a block boundary. */
static uint32_t sky_hover(sky_world *w)
{
    static zhlod_draw dr[SKY_ITEMS];
    static uint8_t prev[SKY_ITEMS * ZHLOD_TREE_NODES_PER_ITEM];
    const zhlod_node *n = &w->nodes[0];
    const double k = 2.0 * n->radius * 900.0 / w->tree.cfg.enter_px[0];
    const double d = sqrt(k * k + (double)n->radius * n->radius);
    zhlod_view v = { .focal_px = 900.0f };
    zhlod_stats st;
    uint32_t flips = 0u;

    v.eye[1] = n->center[1];
    v.eye[2] = n->center[2];
    for (uint32_t f = 0; f < 66u; ++f) {
        v.eye[0] = (float)(n->center[0] - d + ((f & 1u) ? -2.0 : 2.0));
        if (zhlod_tree_select(&w->tree, &v, NULL, dr, SKY_ITEMS, &st) != ZHLOD_OK)
            return UINT32_MAX;
        for (uint32_t i = 0; i < w->tree.node_count; ++i) {
            if (f >= 2u) flips += prev[i] != w->nodes[i].open;
            prev[i] = w->nodes[i].open;
        }
    }
    return flips;
}

static int check_hover(uint64_t *h)
{
    static sky_world band, sharp;
    CHK(sky_build(&band, 0.8f) == ZHLOD_OK);
    CHK(sky_build(&sharp, 1.0f) == ZHLOD_OK);
    const uint32_t held = sky_hover(&band), flipped = sky_hover(&sharp);
    CHK(held == 0u);
    CHK(flipped != UINT32_MAX && flipped >= 64u);
    *h = zhlod_fnv1a(*h, &flipped, sizeof flipped);
    return 0;
}

/* Blend into a dense weight vector, checking the per-sample invariants. */
static int imp_dense(const float dir[3], float w[IMP_GRID * IMP_GRID])
{
    zhlod_impostor b;
    CHK(zhlod_impostor_blend(IMP_GRID, dir, &b) == ZHLOD_OK);
    double sum = 0.0;
    memset(w, 0, IMP_GRID * IMP_GRID * sizeof w[0]);
    for (int k = 0; k < 3; ++k) {
        CHK(b.idx[k] < IMP_GRID * IMP_GRID);
        CHK(b.weight[k] >= 0.0f && b.weight[k] <= 1.0f);
        sum += b.weight[k];
        w[b.idx[k]] += b.weight[k];
    }
    CHK(fabs(sum - 1.0) <= 1e-6);
    return 0;
}

/* Sweep a line of directions; consecutive blends must stay close. */
static int imp_sweep(float y, float z)
{
    float prev[IMP_GRID * IMP_GRID], cur[IMP_GRID * IMP_GRID];
    for (int i = 0; i <= 4000; ++i) {
        const float dir[3] = { (float)(i - 2000) / 1000.0f, y, z };
        CHK(imp_dense(dir, cur) == 0);
        double diff = 0.0;
        for (uint32_t t = 0; i > 0 && t < IMP_GRID * IMP_GRID; ++t)
            diff += fabs((double)cur[t] - prev[t]);
        CHK(diff < 0.2);
        memcpy(prev, cur, sizeof prev);
    }
    return 0;
}

static int check_impostor(uint64_t *h)
{
    static const float lines[6][2] = { { 0.3f, 0.7f }, { 0.0f, 0.2f },
                                       { -0.9f, 0.05f }, { 0.5f, 0.0f },
                                       { 0.001f, -0.4f }, { -0.25f, 1.5f } };
    zhlod_impostor b;
    float dir[3];

    for (int i = 0; i < 6; ++i) CHK(imp_sweep(lines[i][0], lines[i][1]) == 0);
    for (uint32_t t = 0; t < IMP_GRID * IMP_GRID; ++t) { /* bake round trip */
        float w[IMP_GRID * IMP_GRID];
        CHK(zhlod_impostor_tile_dir(IMP_GRID, t, dir) == ZHLOD_OK);
        CHK(imp_dense(dir, w) == 0);
        CHK(w[t] > 0.999f);
        const uint32_t q = (uint32_t)(w[t] * 1000.0f + 0.5f);
        *h = zhlod_fnv1a(*h, &q, sizeof q);
    }
    const float down[3] = { 0.0f, 0.0f, -1.0f }, zero[3] = { 0.0f, 0.0f, 0.0f };
    const float bad[3] = { NAN, 0.0f, 1.0f };
    CHK(zhlod_impostor_blend(8u, down, &b) == ZHLOD_OK);
    CHK(zhlod_impostor_blend(8u, zero, &b) == ZHLOD_E_ARGS);
    CHK(zhlod_impostor_blend(8u, bad, &b) == ZHLOD_E_ARGS);
    CHK(zhlod_impostor_blend(1u, down, &b) == ZHLOD_E_ARGS);
    CHK(zhlod_impostor_tile_dir(8u, 64u, dir) == ZHLOD_E_ARGS);
    return 0;
}

#include "zhlod_budget_checks.h"

static int check_world_scale(uint64_t *digest)
{
    uint64_t h = FNV_BASIS;
    make_skyline();
    CHK(check_collapse(&h) == 0);
    CHK(check_hover(&h) == 0);
    CHK(check_impostor(&h) == 0);
    CHK(check_stream(&h) == 0);
    *digest = h;
    return 0;
}

#endif
