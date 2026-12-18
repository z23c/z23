/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/*
 * Multi-level spatial proxy hierarchy.  Actors are heap-sorted in place by
 * (skyline cell, district cell, block cell, index), so every node at every
 * level owns one contiguous range of order[].  Selection is two flat passes
 * over the node array (children precede parents): no recursion, no heap.
 */
#include "zhlod/zhlod.h"
#include "hlod_math.h"

#define F_SPLIT   1u /* draw the children instead of this proxy */
#define F_USABLE  2u /* this subtree can be drawn at all        */
#define F_VISIBLE 4u /* reached from a skyline node             */

static int32_t floor_shift(int32_t v, uint32_t shift)
{
    const int32_t d = (int32_t)(1u << shift);
    return v / d - (v % d < 0);
}

/* Cell of one actor at every level. */
static void item_cells(const zhlod_tree_config *c, const zhlod_actor *a,
                       int32_t cell[ZHLOD_TREE_LEVELS][3])
{
    const float p[3] = { a->x, a->y, a->z };
    for (int k = 0; k < 3; ++k) {
        (void)zhlod_cell_floor(p[k], c->block_cell, &cell[0][k]);
        cell[1][k] = floor_shift(cell[0][k], c->district_shift);
        cell[2][k] = floor_shift(cell[1][k], c->skyline_shift);
    }
}

static int item_less(const zhlod_tree *t, uint32_t a, uint32_t b)
{
    int32_t ca[ZHLOD_TREE_LEVELS][3], cb[ZHLOD_TREE_LEVELS][3];
    item_cells(&t->cfg, &t->items[a], ca);
    item_cells(&t->cfg, &t->items[b], cb);
    for (int l = 2; l >= 0; --l)
        for (int k = 2; k >= 0; --k)
            if (ca[l][k] != cb[l][k]) return ca[l][k] < cb[l][k];
    return a < b;
}

static void sift(zhlod_tree *t, uint32_t root, uint32_t n)
{
    uint32_t *o = t->order;
    for (uint32_t c = 2u * root + 1u; c < n; c = 2u * root + 1u) {
        if (c + 1u < n && item_less(t, o[c], o[c + 1u])) ++c;
        if (!item_less(t, o[root], o[c])) return;
        const uint32_t tmp = o[root];
        o[root] = o[c];
        o[c] = tmp;
        root = c;
    }
}

static void sort_items(zhlod_tree *t)
{
    const uint32_t n = t->item_count;
    for (uint32_t i = 0; i < n; ++i) t->order[i] = i;
    for (uint32_t i = n / 2u; i-- > 0u;) sift(t, i, n);
    for (uint32_t end = n; end-- > 1u;) {
        const uint32_t tmp = t->order[0];
        t->order[0] = t->order[end];
        t->order[end] = tmp;
        sift(t, 0u, end);
    }
}

/* AABB midpoint, then the farthest member sphere from it. */
static void node_sphere(const zhlod_tree *t, zhlod_node *n)
{
    float lo[3] = { FLT_MAX, FLT_MAX, FLT_MAX };
    float hi[3] = { -FLT_MAX, -FLT_MAX, -FLT_MAX };
    double radius = 0.0;
    for (uint32_t i = n->first; i < n->first + n->count; ++i) {
        const zhlod_actor *a = &t->items[t->order[i]];
        const float p[3] = { a->x, a->y, a->z }, h[3] = { a->hx, a->hy, a->hz };
        for (int k = 0; k < 3; ++k) {
            if (p[k] - h[k] < lo[k]) lo[k] = p[k] - h[k];
            if (p[k] + h[k] > hi[k]) hi[k] = p[k] + h[k];
        }
    }
    for (int k = 0; k < 3; ++k) n->center[k] = 0.5f * lo[k] + 0.5f * hi[k];
    for (uint32_t i = n->first; i < n->first + n->count; ++i) {
        const zhlod_actor *a = &t->items[t->order[i]];
        const float p[3] = { a->x, a->y, a->z };
        const double r = zhlod_sqrt_wide(zhlod_dist2(p, n->center)) +
                         zhlod_sqrt_wide(zhlod_extent2(a));
        if (r > radius) radius = r;
    }
    /* tree_items_ok bounds every member, so this never overflows; the
     * round-up keeps the stored sphere enclosing. */
    n->radius = (float)radius;
    if (n->radius < radius) n->radius += n->radius * FLT_EPSILON;
}

static zhlod_node *node_open(zhlod_tree *t, uint8_t level,
                             const int32_t cell[3], uint32_t first)
{
    zhlod_node *n = &t->nodes[t->node_count++];
    memset(n, 0, sizeof *n);
    for (int k = 0; k < 3; ++k) n->cell[k] = cell[k];
    n->level = level;
    n->first = first;
    n->parent = ZHLOD_NO_PARENT;
    t->level_count[level] += 1u;
    return n;
}

static int same_cell(const int32_t a[3], const int32_t b[3])
{
    return a[0] == b[0] && a[1] == b[1] && a[2] == b[2];
}

static void build_blocks(zhlod_tree *t)
{
    zhlod_node *n = NULL;
    for (uint32_t i = 0; i < t->item_count; ++i) {
        const zhlod_actor *a = &t->items[t->order[i]];
        int32_t cell[ZHLOD_TREE_LEVELS][3];
        item_cells(&t->cfg, a, cell);
        if (!n || !same_cell(n->cell, cell[0])) n = node_open(t, 0u, cell[0], i);
        n->count += 1u;
        n->triangles += a->triangles;
        n->draw_calls += a->draw_calls;
    }
}

/* Group consecutive nodes of level - 1 that share a parent cell. */
static void build_level(zhlod_tree *t, uint8_t level, uint32_t shift)
{
    const uint32_t first = t->level_first[level - 1u];
    const uint32_t end = first + t->level_count[level - 1u];
    zhlod_node *n = NULL;
    t->level_first[level] = t->node_count;
    for (uint32_t i = first; i < end; ++i) {
        zhlod_node *child = &t->nodes[i];
        int32_t cell[3];
        for (int k = 0; k < 3; ++k) cell[k] = floor_shift(child->cell[k], shift);
        if (!n || !same_cell(n->cell, cell)) {
            n = node_open(t, level, cell, child->first);
            n->child_first = i;
        }
        n->child_count += 1u;
        n->count += child->count;
        n->triangles += child->triangles;
        n->draw_calls += child->draw_calls;
        child->parent = (uint32_t)(n - t->nodes);
    }
}

static int tree_config_ok(const zhlod_tree_config *c)
{
    if (!(c->block_cell >= 0.01f) || !zhlod_finite(c->block_cell)) return 0;
    if (c->district_shift < 1u || c->district_shift > 8u) return 0;
    if (c->skyline_shift < 1u || c->skyline_shift > 8u) return 0;
    for (unsigned l = 0; l < ZHLOD_TREE_LEVELS; ++l) {
        if (!(c->exit_px[l] > 0.0f) || !(c->enter_px[l] >= c->exit_px[l]) ||
            !zhlod_finite(c->enter_px[l]) || c->proxy_bytes[l] == 0u) return 0;
    }
    return c->bytes_per_triangle != 0u;
}

static int tree_items_ok(const zhlod_actor *a, uint32_t count, uint32_t *draws)
{
    uint32_t tris = 0u, total = 0u;
    for (uint32_t i = 0; i < count; ++i) {
        /* Quarter range: a node sphere over such boxes still fits a float. */
        const double cap = 0.25 * (double)FLT_MAX;
        if (!zhlod_actor_ok(&a[i]) || zhlod_extent2(&a[i]) > cap * cap)
            return ZHLOD_E_ARGS;
        if (a[i].triangles > UINT32_MAX - tris ||
            a[i].draw_calls > UINT32_MAX - total) return ZHLOD_E_BUDGET;
        tris += a[i].triangles;
        total += a[i].draw_calls;
    }
    *draws = total;
    return ZHLOD_OK;
}

int zhlod_tree_build(zhlod_tree *t, const zhlod_tree_config *cfg,
                     const zhlod_actor *items, uint32_t count,
                     uint32_t *order, zhlod_node *nodes, uint32_t node_cap)
{
    uint32_t draws = 0u;
    if (!t || !cfg || !items || !order || !nodes || count == 0u ||
        !tree_config_ok(cfg)) return ZHLOD_E_ARGS;
    if (count > ZHLOD_TREE_MAX_ITEMS || node_cap < count * ZHLOD_TREE_NODES_PER_ITEM)
        return ZHLOD_E_CAPACITY;
    const int rc = tree_items_ok(items, count, &draws);
    if (rc != ZHLOD_OK) return rc;

    memset(t, 0, sizeof *t);
    t->cfg = *cfg;
    t->items = items;
    t->order = order;
    t->nodes = nodes;
    t->item_count = count;
    t->total_draws = draws;
    sort_items(t);
    build_blocks(t);
    build_level(t, 1u, cfg->district_shift);
    build_level(t, 2u, cfg->skyline_shift);
    for (uint32_t i = 0; i < t->node_count; ++i) {
        node_sphere(t, &nodes[i]);
        nodes[i].savings = nodes[i].draw_calls - 1u;
    }
    t->built = 1u;
    return ZHLOD_OK;
}

float zhlod_node_px(const zhlod_node *n, const float eye[3], float focal_px)
{
    const double d2 = zhlod_dist2(eye, n->center);
    const double r2 = (double)n->radius * n->radius;
    if (!(d2 <= DBL_MAX)) return 0.0f; /* non-finite eye: request no detail */
    if (d2 <= r2) return FLT_MAX;
    const double px = 2.0 * n->radius * focal_px / zhlod_sqrt_wide(d2 - r2);
    return px < FLT_MAX ? (float)px : FLT_MAX;
}

static int view_ok(const zhlod_view *v)
{
    return zhlod_finite(v->eye[0]) && zhlod_finite(v->eye[1]) &&
           zhlod_finite(v->eye[2]) && v->focal_px > 0.0f &&
           v->focal_px <= 1.0e9f;
}

/* Apply the hysteresis band to every node, into a local copy. */
static void refine_states(const zhlod_tree *t, const zhlod_view *v,
                          uint8_t *open)
{
    for (uint32_t i = 0; i < t->node_count; ++i) {
        const zhlod_node *n = &t->nodes[i];
        const float px = zhlod_node_px(n, v->eye, v->focal_px);
        open[i] = n->open ? !(px < t->cfg.exit_px[n->level])
                          : px > t->cfg.enter_px[n->level];
    }
}

static int children_usable(const zhlod_node *n, const uint8_t *flags)
{
    for (uint32_t c = n->child_first; c < n->child_first + n->child_count; ++c)
        if (!(flags[c] & F_USABLE)) return 0;
    return 1;
}

/* Bottom-up: split only if every finer representation below is resident. */
static int mark_usable(const zhlod_tree *t, const uint8_t *open,
                       const uint8_t *res, uint8_t *flags)
{
    for (uint32_t i = 0; i < t->node_count; ++i) {
        const zhlod_node *n = &t->nodes[i];
        int split = open[i];
        if (split && n->level == 0u)
            split = !res || res[t->node_count + i] == ZHLOD_RES_RESIDENT;
        else if (split)
            split = children_usable(n, flags);
        const int self = !res || res[i] == ZHLOD_RES_RESIDENT;
        flags[i] = (uint8_t)((split ? F_SPLIT : 0u) |
                             ((split || self) ? F_USABLE : 0u));
        if (n->level == 2u && !(flags[i] & F_USABLE)) return ZHLOD_E_STATE;
    }
    return ZHLOD_OK;
}

static void emit_one(zhlod_draw *out, zhlod_stats *st, uint8_t kind,
                     uint32_t index)
{
    if (out) {
        out[st->draw_entries].kind = kind;
        out[st->draw_entries].index = index;
    }
    st->draw_entries += 1u;
}

static void emit_node(const zhlod_tree *t, uint32_t i, uint8_t *flags,
                      zhlod_draw *out, zhlod_stats *st)
{
    const zhlod_node *n = &t->nodes[i];
    if (!(flags[i] & F_SPLIT)) {
        const int sky = n->level == 2u;
        emit_one(out, st, sky ? ZHLOD_DRAW_IMPOSTOR : ZHLOD_DRAW_PROXY, i);
        st->impostor_draws += sky ? 1u : 0u;
        st->proxy_draws += sky ? 0u : 1u;
        st->covered_actors += n->count;
    } else if (n->level == 0u) {
        for (uint32_t k = n->first; k < n->first + n->count; ++k) {
            emit_one(out, st, ZHLOD_DRAW_ACTOR, t->order[k]);
            st->actor_draws += t->items[t->order[k]].draw_calls;
            st->covered_actors += 1u;
        }
    } else {
        for (uint32_t c = n->child_first; c < n->child_first + n->child_count; ++c)
            flags[c] |= F_VISIBLE;
    }
}

/* Top-down (reverse index order); out == NULL only counts. */
static void walk(const zhlod_tree *t, uint8_t *flags, zhlod_draw *out,
                 zhlod_stats *st)
{
    memset(st, 0, sizeof *st);
    for (uint32_t i = t->node_count; i-- > 0u;) {
        if (t->nodes[i].level == 2u) flags[i] |= F_VISIBLE;
        if (flags[i] & F_VISIBLE) emit_node(t, i, flags, out, st);
    }
    st->total_draws = st->actor_draws + st->proxy_draws + st->impostor_draws;
    st->source_draws = t->total_draws;
    st->reduction_num = st->source_draws;
    st->reduction_den = st->total_draws;
}

int zhlod_tree_select(zhlod_tree *t, const zhlod_view *view,
                      const uint8_t *resident, zhlod_draw *out, uint32_t cap,
                      zhlod_stats *st)
{
    uint8_t open[ZHLOD_TREE_MAX_ITEMS * ZHLOD_TREE_NODES_PER_ITEM];
    uint8_t flags[ZHLOD_TREE_MAX_ITEMS * ZHLOD_TREE_NODES_PER_ITEM];
    zhlod_stats s;

    if (!t || !view || !out || !st || !view_ok(view)) return ZHLOD_E_ARGS;
    if (t->built != 1u) return ZHLOD_E_STATE;
    refine_states(t, view, open);
    const int rc = mark_usable(t, open, resident, flags);
    if (rc != ZHLOD_OK) return rc;
    walk(t, flags, NULL, &s);
    if (s.draw_entries > cap) return ZHLOD_E_CAPACITY;
    walk(t, flags, out, &s);
    for (uint32_t i = 0; i < t->node_count; ++i) t->nodes[i].open = open[i];
    *st = s;
    return ZHLOD_OK;
}
