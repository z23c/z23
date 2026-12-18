/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "grid_internal.h"

#include <float.h>
#include <math.h>

static float endpoint(float center, double offset)
{
    double sum = center + offset;
    if (fabs(sum) > FLT_MAX)
        return INFINITY;
    float rounded = (float)sum;
    /* Recover a residual when the double addition lands exactly on a float. */
    double part = sum - center;
    double residual = (center - (sum - part)) + (offset - part);
    double delta = (sum - rounded) + residual;
    if (offset < 0 && delta < 0)
        return nextafterf(rounded, -INFINITY);
    if (offset > 0 && delta > 0)
        return nextafterf(rounded, INFINITY);
    return rounded;
}

static struct zcol_vec3 corner(struct zcol_vec3 p, double offset)
{
    return (struct zcol_vec3){endpoint(p.x, offset), endpoint(p.y, offset), endpoint(p.z, offset)};
}

static bool finite_vec(struct zcol_vec3 v)
{
    return isfinite(v.x) && isfinite(v.y) && isfinite(v.z);
}

enum zcontract_err zi_prepare(const zigrid *g, const zigrid_instance *i,
                              zigrid_entry *entry, zcell_coord *coord)
{
    if (!isfinite(i->scale) || i->scale <= 0 || !isfinite(i->radius) || i->radius <= 0 ||
        !finite_vec(i->position) || !zcontract_si_quat_unit(i->rotation))
        return ZCONTRACT_INVALID_ARG;
    if (i->mesh >= g->storage.meshes || i->material >= g->storage.materials)
        return ZCONTRACT_OUT_OF_RANGE;
    struct zcol_vec3 p = i->position;
    double radius = (double)i->radius * i->scale;
    struct zcol_aabb bounds = {corner(p, -radius), corner(p, radius)};
    if (!finite_vec(bounds.min) || !finite_vec(bounds.max))
        return ZCONTRACT_OUT_OF_RANGE;
    if (zcell_coord_of(&g->mapping, (zcell_vec3){p.x, p.y, p.z}, coord) != ZCELL_OK)
        return ZCONTRACT_OUT_OF_RANGE;
    *entry = (zigrid_entry){.instance = *i, .bounds = bounds};
    return ZCONTRACT_OK;
}

void zi_expand(struct zcol_aabb *a, struct zcol_aabb b)
{
    a->min = (struct zcol_vec3){fminf(a->min.x, b.min.x), fminf(a->min.y, b.min.y),
                               fminf(a->min.z, b.min.z)};
    a->max = (struct zcol_vec3){fmaxf(a->max.x, b.max.x), fmaxf(a->max.y, b.max.y),
                               fmaxf(a->max.z, b.max.z)};
}

bool zi_touches(struct zcol_aabb a, struct zcol_aabb b)
{
    return a.min.x == b.min.x || a.min.y == b.min.y || a.min.z == b.min.z ||
           a.max.x == b.max.x || a.max.y == b.max.y || a.max.z == b.max.z;
}

void zi_repair(zigrid *g, uint32_t page)
{
    zigrid_page *p = &g->storage.pages[page];
    p->bounds = (struct zcol_aabb){0};
    if (p->count) {
        const zigrid_entry *row = &g->storage.entries[zi_base(g, page)];
        p->bounds = row[0].bounds;
        for (uint32_t i = 1; i < p->count; ++i)
            zi_expand(&p->bounds, row[i].bounds);
    }
}
