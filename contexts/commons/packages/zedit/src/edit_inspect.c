/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * Bounded inspection: single-entity reads and compact query tables.
 */
#include "zedit_internal.h"

#include <math.h>
#include <string.h>

typedef enum { BY_TAG, BY_RADIUS, BY_PARENT } query_kind;

typedef struct {
    query_kind kind;
    uint64_t mask;
    uint32_t parent_id;
    double center[3];
    double radius;
} query;

int zedit_get(const zedit_world *world, uint32_t id, zedit_entity *out)
{
    if (!world || !world->entities || !out)
        return ZEDIT_ERR_ARGS;
    zedit_span spans[] = {
        {world, sizeof *world},
        {world->entities, (size_t)world->cap * sizeof *world->entities},
        {out, sizeof *out}};
    if (zedit_spans_overlap(spans, 3u))
        return ZEDIT_ERR_ALIAS;
    const zedit_entity *e = zedit_find(world->entities, world->count, id);
    if (!e)
        return ZEDIT_ERR_STALE;
    *out = *e;
    return ZEDIT_OK;
}

/* Distance <= radius, scaled by the largest offset so that no square can
 * overflow or vanish. */
static bool within_radius(const double pos[3], const double center[3],
                          double radius)
{
    double dx = pos[0] - center[0];
    double dy = pos[1] - center[1];
    double dz = pos[2] - center[2];
    if (!isfinite(dx) || !isfinite(dy) || !isfinite(dz))
        return false;
    double m = fmax(fabs(dx), fmax(fabs(dy), fabs(dz)));
    if (radius == 0.0)
        return m == 0.0;
    if (m > radius)
        return false;
    if (m == 0.0)
        return true;
    double x = dx / m, y = dy / m, z = dz / m, r = radius / m;
    return x * x + y * y + z * z <= r * r;
}

static bool matches(const query *q, const zedit_entity *e)
{
    if (q->kind == BY_TAG)
        return (e->tag_mask & q->mask) == q->mask;
    if (q->kind == BY_PARENT)
        return e->parent_id == q->parent_id;
    return within_radius(e->pos, q->center, q->radius);
}

static int run_query(const zedit_world *world, const query *q,
                     zedit_hits *hits)
{
    if (!world || !world->entities || !hits || !hits->rows || !hits->cap)
        return ZEDIT_ERR_ARGS;
    zedit_span spans[] = {
        {world, sizeof *world},
        {world->entities, (size_t)world->cap * sizeof *world->entities},
        {hits, sizeof *hits},
        {hits->rows, (size_t)hits->cap * sizeof *hits->rows}};
    if (zedit_spans_overlap(spans, 4u))
        return ZEDIT_ERR_ALIAS;
    hits->count = 0u;
    hits->total = 0u;
    for (uint32_t i = 0; i < world->count; ++i) {
        const zedit_entity *e = &world->entities[i];
        if (!matches(q, e))
            continue;
        ++hits->total;
        if (hits->count == hits->cap)
            continue;
        zedit_hit *row = &hits->rows[hits->count++];
        *row = (zedit_hit){e->id, e->generation, e->parent_id,
                           e->material_id, e->tag_mask, {0}};
        memcpy(row->pos, e->pos, sizeof row->pos);
    }
    return ZEDIT_OK;
}

int zedit_query_by_tag(const zedit_world *world, uint64_t mask,
                       zedit_hits *hits)
{
    query q = {.kind = BY_TAG, .mask = mask};
    return run_query(world, &q, hits);
}

int zedit_query_in_radius(const zedit_world *world, const double center[3],
                          double radius, zedit_hits *hits)
{
    if (!center || !isfinite(radius) || radius < 0.0)
        return ZEDIT_ERR_ARGS;
    query q = {.kind = BY_RADIUS, .radius = radius};
    for (unsigned a = 0; a < 3u; ++a) {
        if (!isfinite(center[a]))
            return ZEDIT_ERR_ARGS;
        q.center[a] = center[a];
    }
    return run_query(world, &q, hits);
}

int zedit_query_children(const zedit_world *world, uint32_t parent_id,
                         zedit_hits *hits)
{
    query q = {.kind = BY_PARENT, .parent_id = parent_id};
    return run_query(world, &q, hits);
}
