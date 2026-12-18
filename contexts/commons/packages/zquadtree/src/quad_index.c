/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
/* Terrain quadtree tile index over caller-owned node slots. */
#include "zquadtree/zquadtree.h"

#include <stddef.h>

#define ZQT_NIL UINT32_MAX

static bool quad_in_grid(const struct zqt_quad_index *qi, struct zqt_tile t)
{
    uint32_t tiles;
    if (qi == NULL || qi->nodes == NULL || qi->node_cap == 0) return false;
    if (t.lod > qi->max_lod) return false;
    tiles = 1U << t.lod;
    return t.tx < tiles && t.ty < tiles;
}

/* Tiles tile the world; a seam is computed once, so neighbours share it. */
static void quad_bounds_of(const struct zqt_quad_index *qi, uint32_t lod,
                           uint32_t tx, uint32_t ty, struct zqt_aabb *out)
{
    uint32_t tiles = 1U << lod;
    double sx = (qi->world.max_x - qi->world.min_x) / (double)tiles;
    double sy = (qi->world.max_y - qi->world.min_y) / (double)tiles;
    out->min_x = qi->world.min_x + (double)tx * sx;
    out->min_y = qi->world.min_y + (double)ty * sy;
    out->max_x = tx + 1 == tiles ? qi->world.max_x : qi->world.min_x + (double)(tx + 1) * sx;
    out->max_y = ty + 1 == tiles ? qi->world.max_y : qi->world.min_y + (double)(ty + 1) * sy;
}

enum zqt_status zqt_quad_init(struct zqt_quad_index *qi, struct zqt_aabb world,
                              uint8_t max_lod, struct zqt_tile_node *nodes,
                              uint32_t node_cap)
{
    if (qi == NULL || nodes == NULL || node_cap == 0 || max_lod > ZQT_MAX_LOD)
        return ZQT_ERR_ARG;
    if (!zqt_aabb_valid(&world) || world.min_x >= world.max_x
        || world.min_y >= world.max_y)
        return ZQT_ERR_ARG;
    qi->world = world;
    qi->nodes = nodes;
    qi->node_cap = node_cap;
    qi->node_count = 1;
    qi->max_lod = max_lod;
    qi->free_head = node_cap > 1 ? 1 : ZQT_NIL;
    for (uint32_t i = 1; i < node_cap; i++)
        nodes[i].parent = i + 1 < node_cap ? i + 1 : ZQT_NIL;
    nodes[0] = (struct zqt_tile_node){ ZQT_NIL, { ZQT_NIL, ZQT_NIL, ZQT_NIL, ZQT_NIL },
                                       0, 0, 0 };
    return ZQT_OK;
}

static uint32_t quad_alloc(struct zqt_quad_index *qi)
{
    uint32_t slot = qi->free_head;
    if (slot == ZQT_NIL) return ZQT_NIL;
    qi->free_head = qi->nodes[slot].parent;
    qi->node_count++;
    return slot;
}

static void quad_release(struct zqt_quad_index *qi, uint32_t slot)
{
    qi->nodes[slot].parent = qi->free_head;
    qi->free_head = slot;
    qi->node_count--;
}

/* Descends from the root along t's quad path, stopping at the first leaf.
 * Returns the slot reached and reports its lod. */
static uint32_t quad_walk(const struct zqt_quad_index *qi, struct zqt_tile t,
                          uint32_t *reached)
{
    uint32_t slot = 0;
    for (*reached = 0; *reached < t.lod; (*reached)++) {
        uint32_t shift = t.lod - *reached - 1;
        uint32_t k = ((t.tx >> shift) & 1U) | (((t.ty >> shift) & 1U) << 1);
        uint32_t next = qi->nodes[slot].child[k];
        if (next == ZQT_NIL) break;
        slot = next;
    }
    return slot;
}

uint32_t zqt_quad_find(const struct zqt_quad_index *qi, struct zqt_tile t)
{
    uint32_t reached = 0;
    uint32_t slot;
    if (!quad_in_grid(qi, t)) return ZQT_NIL;
    slot = quad_walk(qi, t, &reached);
    return reached == t.lod ? slot : ZQT_NIL;
}

uint32_t zqt_quad_cover(const struct zqt_quad_index *qi, struct zqt_tile t)
{
    uint32_t reached = 0;
    if (!quad_in_grid(qi, t)) return ZQT_NIL;
    return quad_walk(qi, t, &reached);
}

enum zqt_status zqt_quad_split(struct zqt_quad_index *qi, struct zqt_tile t)
{
    struct zqt_tile_node *n;
    uint32_t slot;
    if (qi == NULL || qi->nodes == NULL) return ZQT_ERR_ARG;
    if (!quad_in_grid(qi, t)) return ZQT_ERR_RANGE;
    slot = zqt_quad_find(qi, t);
    if (slot == ZQT_NIL) return ZQT_ERR_ABSENT;
    n = &qi->nodes[slot];
    if (n->child[0] != ZQT_NIL) return ZQT_ERR_STATE;
    if (t.lod >= qi->max_lod) return ZQT_ERR_RANGE;
    if (qi->node_cap - qi->node_count < 4) return ZQT_ERR_CAPACITY;
    for (uint32_t k = 0; k < 4; k++) {
        uint32_t c = quad_alloc(qi);
        if (c == ZQT_NIL) {
            for (uint32_t j = 0; j < k; j++) quad_release(qi, n->child[j]);
            return ZQT_ERR_CAPACITY;
        }
        qi->nodes[c] = (struct zqt_tile_node){ slot,
            { ZQT_NIL, ZQT_NIL, ZQT_NIL, ZQT_NIL }, 2 * t.tx + (k & 1U),
            2 * t.ty + (k >> 1), (uint8_t)(t.lod + 1) };
        n->child[k] = c;
    }
    return ZQT_OK;
}

static void quad_prune(struct zqt_quad_index *qi, uint32_t slot)
{
    struct zqt_tile_node *n = &qi->nodes[slot];
    for (uint32_t k = 0; k < 4; k++) {
        uint32_t c = n->child[k];
        if (c == ZQT_NIL) continue;
        n->child[k] = ZQT_NIL;
        quad_prune(qi, c);
        quad_release(qi, c);
    }
}

enum zqt_status zqt_quad_merge(struct zqt_quad_index *qi, struct zqt_tile t)
{
    uint32_t slot;
    if (qi == NULL || qi->nodes == NULL) return ZQT_ERR_ARG;
    if (!quad_in_grid(qi, t)) return ZQT_ERR_RANGE;
    slot = zqt_quad_find(qi, t);
    if (slot == ZQT_NIL) return ZQT_ERR_ABSENT;
    if (qi->nodes[slot].child[0] == ZQT_NIL) return ZQT_ERR_STATE;
    quad_prune(qi, slot);
    return ZQT_OK;
}

enum zqt_status zqt_quad_bounds(const struct zqt_quad_index *qi, struct zqt_tile t,
                                struct zqt_aabb *out)
{
    if (qi == NULL || qi->nodes == NULL || out == NULL) return ZQT_ERR_ARG;
    if (!quad_in_grid(qi, t)) return ZQT_ERR_RANGE;
    quad_bounds_of(qi, t.lod, t.tx, t.ty, out);
    return ZQT_OK;
}

enum zqt_status zqt_quad_neighbor(const struct zqt_quad_index *qi, struct zqt_tile t,
                                  enum zqt_dir dir, struct zqt_tile *out)
{
    static const int32_t step_x[4] = { 0, 1, 0, -1 }; /* N, E, S, W */
    static const int32_t step_y[4] = { 1, 0, -1, 0 };
    uint32_t tiles, nx, ny;
    if (qi == NULL || qi->nodes == NULL || out == NULL || (unsigned)dir > ZQT_DIR_W)
        return ZQT_ERR_ARG;
    if (!quad_in_grid(qi, t)) return ZQT_ERR_RANGE;
    tiles = 1U << t.lod;
    nx = t.tx + (uint32_t)step_x[dir]; /* wraps below zero; the range test catches it */
    ny = t.ty + (uint32_t)step_y[dir];
    if (nx >= tiles || ny >= tiles) return ZQT_ERR_RANGE;
    *out = (struct zqt_tile){ t.lod, nx, ny };
    return ZQT_OK;
}

struct zqt_query_cur {
    struct zqt_tile *out;
    uint32_t cap, count;
    bool collect;
};

static void quad_visit(const struct zqt_quad_index *qi, uint32_t slot,
                       const struct zqt_aabb *area, struct zqt_query_cur *cur)
{
    const struct zqt_tile_node *n = &qi->nodes[slot];
    struct zqt_aabb box;
    quad_bounds_of(qi, n->lod, n->tx, n->ty, &box);
    if (!zqt_aabb_overlaps(&box, area)) return;
    if (n->child[0] == ZQT_NIL) {
        if (cur->collect && cur->count < cur->cap)
            cur->out[cur->count] = (struct zqt_tile){ n->lod, n->tx, n->ty };
        cur->count++;
        return;
    }
    for (uint32_t k = 0; k < 4; k++) quad_visit(qi, n->child[k], area, cur);
}

enum zqt_status zqt_quad_query(const struct zqt_quad_index *qi, struct zqt_aabb area,
                               struct zqt_tile *out, uint32_t out_cap,
                               uint32_t *out_count)
{
    struct zqt_query_cur cur;
    if (qi == NULL || qi->nodes == NULL || out_count == NULL) return ZQT_ERR_ARG;
    if (out == NULL && out_cap != 0) return ZQT_ERR_ARG;
    if (!zqt_aabb_valid(&area)) return ZQT_ERR_ARG;
    cur = (struct zqt_query_cur){ out, out_cap, 0, false };
    quad_visit(qi, 0, &area, &cur);
    *out_count = cur.count;
    if (cur.count > out_cap) return ZQT_ERR_CAPACITY;
    cur.collect = true;
    cur.count = 0;
    quad_visit(qi, 0, &area, &cur);
    return ZQT_OK;
}
