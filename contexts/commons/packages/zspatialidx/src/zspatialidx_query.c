/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zspatialidx_internal.h"

enum {
    /* A popped partial node pushes eight children and leaves at most seven
     * siblings pending on each of the 20 levels that can still split. */
    ZSI_STACK_MAX = 8 + 7 * (ZSPATIALIDX_AXIS_BITS - 1),
    ZSI_BRANCHES = 8,
    /* A boundary node holding at most this many entries is scanned entry by
     * entry instead of being split further. */
    ZSI_SCAN_MAX = 16
};

enum zsi_verdict {
    ZSI_PRUNE,  /* no cell of the node satisfies the query */
    ZSI_EMIT,   /* every cell of the node satisfies the query */
    ZSI_DESCEND /* the node straddles the query boundary */
};

typedef int zsi_classify_fn(const void *query, uint64_t lo, uint32_t level);
typedef bool zsi_test_fn(const void *query, struct zspatialidx_cell cell);

/* A query region: octree culling plus the exact test of a single cell. */
struct zsi_shape {
    zsi_classify_fn *classify;
    zsi_test_fn *test;
};

struct zsi_sink {
    const struct zspatialidx_entry *entries;
    uint32_t count;
    uint32_t *out;
    uint32_t cap, total;
};

struct zsi_node {
    uint64_t lo;          /* min-corner code */
    uint32_t level;
    uint32_t first, last; /* window of the parent to search for this node */
};

/* ---------- box ---------- */

static bool zsi_cell_le(struct zspatialidx_cell a, struct zspatialidx_cell b)
{
    return a.x <= b.x && a.y <= b.y && a.z <= b.z;
}

/* Max corner of a node: every axis spans 2^(21 - level) cells. */
static struct zspatialidx_cell zsi_node_max(struct zspatialidx_cell lo,
                                            uint32_t level)
{
    uint32_t side = UINT32_C(1) << (ZSPATIALIDX_AXIS_BITS - level);
    struct zspatialidx_cell hi = {
        lo.x + side - 1, lo.y + side - 1, lo.z + side - 1
    };
    return hi;
}

static int zsi_classify_box(const void *query, uint64_t lo_code, uint32_t level)
{
    const struct zspatialidx_box *box = query;
    struct zspatialidx_cell lo = zspatialidx_decode(lo_code);
    struct zspatialidx_cell hi = zsi_node_max(lo, level);
    if (!zsi_cell_le(lo, box->max) || !zsi_cell_le(box->min, hi))
        return ZSI_PRUNE;
    if (zsi_cell_le(box->min, lo) && zsi_cell_le(hi, box->max))
        return ZSI_EMIT;
    return ZSI_DESCEND;
}

static bool zsi_test_box(const void *query, struct zspatialidx_cell cell)
{
    const struct zspatialidx_box *box = query;
    return zsi_cell_le(box->min, cell) && zsi_cell_le(cell, box->max);
}

/* ---------- sphere ---------- */

/* Centers span int32_t and cells span 21 bits, so an axis difference stays
 * below 2^31 + 2^21 in magnitude and three squares always fit in uint64_t. */
static_assert(3 * ((UINT64_C(1) << 31) + (UINT64_C(1) << 21)) *
                 ((UINT64_C(1) << 31) + (UINT64_C(1) << 21)) < UINT64_MAX);

static uint64_t zsi_square(int64_t d)
{
    uint64_t magnitude = (uint64_t)(d < 0 ? -d : d);
    return magnitude * magnitude;
}

typedef uint64_t zsi_axis_fn(int64_t center, int64_t lo, int64_t hi);

/* Squared distance from center to the nearest point of the interval. */
static uint64_t zsi_axis_near(int64_t center, int64_t lo, int64_t hi)
{
    if (center < lo)
        return zsi_square(lo - center);
    if (center > hi)
        return zsi_square(center - hi);
    return 0;
}

/* Squared distance from center to the farther end of the interval. */
static uint64_t zsi_axis_far(int64_t center, int64_t lo, int64_t hi)
{
    uint64_t to_lo = zsi_square(lo - center), to_hi = zsi_square(hi - center);
    return to_lo > to_hi ? to_lo : to_hi;
}

static uint64_t zsi_distance2(const struct zspatialidx_sphere *sphere,
                              struct zspatialidx_cell lo,
                              struct zspatialidx_cell hi, zsi_axis_fn *axis)
{
    return axis(sphere->x, lo.x, hi.x) + axis(sphere->y, lo.y, hi.y) +
           axis(sphere->z, lo.z, hi.z);
}

/* A node is outside when its nearest point is beyond the radius, and wholly
 * inside when its farthest corner is within it. */
static int zsi_classify_sphere(const void *query, uint64_t lo_code,
                               uint32_t level)
{
    const struct zspatialidx_sphere *sphere = query;
    struct zspatialidx_cell lo = zspatialidx_decode(lo_code);
    struct zspatialidx_cell hi = zsi_node_max(lo, level);
    uint64_t radius2 = (uint64_t)sphere->radius * sphere->radius;
    if (zsi_distance2(sphere, lo, hi, zsi_axis_near) > radius2)
        return ZSI_PRUNE;
    if (zsi_distance2(sphere, lo, hi, zsi_axis_far) <= radius2)
        return ZSI_EMIT;
    return ZSI_DESCEND;
}

static bool zsi_test_sphere(const void *query, struct zspatialidx_cell cell)
{
    const struct zspatialidx_sphere *sphere = query;
    uint64_t radius2 = (uint64_t)sphere->radius * sphere->radius;
    return zsi_distance2(sphere, cell, cell, zsi_axis_near) <= radius2;
}

static const struct zsi_shape zsi_box_shape = {zsi_classify_box, zsi_test_box};
static const struct zsi_shape zsi_sphere_shape = {zsi_classify_sphere,
                                                  zsi_test_sphere};

/* ---------- octree descent ---------- */

/* Appends entry i while the output has room and counts it either way. */
static void zsi_append(struct zsi_sink *sink, uint32_t i)
{
    if (sink->total < sink->cap)
        sink->out[sink->total] = sink->entries[i].entity_id;
    ++sink->total;
}

/* Depth-first octree descent from the root. Children are pushed in reverse so
 * the node with the smallest code is visited first, and the entries collected
 * ascend. A node wholly inside the query is taken as one range. One straddling
 * the boundary is split while it holds many entries and scanned entry by entry
 * once it holds few, so empty space is never subdivided. Returns false when
 * the node budget is exhausted. */
static bool zsi_walk(const void *query, const struct zsi_shape *shape,
                     struct zsi_sink *sink)
{
    struct zsi_node stack[ZSI_STACK_MAX];
    uint32_t sp = 0;
    stack[sp++] = (struct zsi_node){0, 0, 0, sink->count};
    while (sp > 0) {
        struct zsi_node node = stack[--sp];
        uint32_t shift = 63 - 3 * node.level; /* bits below the node prefix */
        uint64_t hi = node.lo + (UINT64_C(1) << shift) - 1;
        int verdict = shape->classify(query, node.lo, node.level);
        if (verdict == ZSI_PRUNE)
            continue;
        uint32_t begin = zsi_search(sink->entries, node.first, node.last, node.lo, false);
        uint32_t end = zsi_search(sink->entries, node.first, node.last, hi, true);
        if (verdict == ZSI_DESCEND && end - begin > ZSI_SCAN_MAX &&
            node.level < ZSPATIALIDX_AXIS_BITS) {
            if (sp + ZSI_BRANCHES > ZSI_STACK_MAX)
                return false;
            for (uint32_t child = ZSI_BRANCHES; child-- > 0;)
                stack[sp++] = (struct zsi_node){
                    node.lo + ((uint64_t)child << (shift - 3)), node.level + 1,
                    begin, end};
            continue;
        }
        for (uint32_t i = begin; i < end; ++i)
            if (verdict == ZSI_EMIT ||
                shape->test(query, zspatialidx_decode(sink->entries[i].morton_code)))
                zsi_append(sink, i);
    }
    return true;
}

/* ---------- public queries ---------- */

static bool zsi_query_valid(const struct zspatialidx_index *index,
                            const uint32_t *out, uint32_t out_cap,
                            const uint32_t *out_total)
{
    if (!index || !out_total || (!out && out_cap) ||
        (!index->entries && index->count))
        return false;
    if (!out || !index->count)
        return true;
    return !zsi_overlap(index->entries,
                        (size_t)index->count * sizeof *index->entries, out,
                        (size_t)out_cap * sizeof *out);
}

static bool zsi_run(const struct zspatialidx_index *index, const void *query,
                    const struct zsi_shape *shape, uint32_t *out,
                    uint32_t out_cap, uint32_t *out_total)
{
    struct zsi_sink sink = {index->entries, index->count, out, out_cap, 0};
    if (!zsi_walk(query, shape, &sink))
        return false;
    *out_total = sink.total;
    return true;
}

static uint32_t zsi_min(uint32_t a, uint32_t b)
{
    return a < b ? a : b;
}

/* Intersects box with the domain. False when nothing remains. */
static bool zsi_clip_box(struct zspatialidx_box *box)
{
    struct zspatialidx_box in = *box;
    if (!zspatialidx_cell_valid(in.min))
        return false;
    box->max = (struct zspatialidx_cell){
        zsi_min(in.max.x, ZSPATIALIDX_CELL_MAX),
        zsi_min(in.max.y, ZSPATIALIDX_CELL_MAX),
        zsi_min(in.max.z, ZSPATIALIDX_CELL_MAX)
    };
    return zsi_cell_le(in.min, box->max);
}

bool zspatialidx_query_aabb(const struct zspatialidx_index *index,
                            struct zspatialidx_box box, uint32_t *out,
                            uint32_t out_cap, uint32_t *out_total)
{
    if (!zsi_query_valid(index, out, out_cap, out_total))
        return false;
    *out_total = 0;
    if (!zsi_clip_box(&box))
        return true;
    return zsi_run(index, &box, &zsi_box_shape, out, out_cap, out_total);
}

bool zspatialidx_query_sphere(const struct zspatialidx_index *index,
                              struct zspatialidx_sphere sphere, uint32_t *out,
                              uint32_t out_cap, uint32_t *out_total)
{
    if (!zsi_query_valid(index, out, out_cap, out_total))
        return false;
    *out_total = 0;
    return zsi_run(index, &sphere, &zsi_sphere_shape, out, out_cap, out_total);
}
