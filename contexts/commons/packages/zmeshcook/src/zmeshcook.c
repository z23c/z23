/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmc_internal.h"

static bool leaves(struct zmc_build *b)
{
    uint32_t count;
    if (!zmc_emit_clusters(b, 3 * b->mesh->triangle_count, 0, &count) ||
        count > b->out->group_capacity) return false;
    for (uint32_t i = 0; i < count; ++i) {
        struct zmc_cluster *c = b->out->clusters + i;
        struct zmc_group *g = b->out->groups + i;
        *g = (struct zmc_group){
            .first_cluster = i, .cluster_count = 1, .triangle_count = c->triangle_count,
            .parent = ZMC_NONE,
            .bounds = {{c->bounds.center[0], c->bounds.center[1], c->bounds.center[2]},
                       c->bounds.radius, 0}
        };
        c->group = i;
        b->s->active[i] = i;
    }
    b->out->group_count = b->active_count = count;
    b->out->level_count = 1;
    return true;
}

static bool rounds(struct zmc_build *b)
{
    for (uint32_t round = 1; round < ZMC_MAX_LEVELS && b->active_count > 1; ++round) {
        if (!zmc_adjacency(b, false)) return false;
        zmc_partition(b);
        if (b->batch_count == b->active_count) break;
        for (uint32_t i = 0; i < b->batch_count; ++i)
            if (!zmc_reduce_batch(b, b->s->batches + i, b->s->next + i)) return false;
        for (uint32_t i = 0; i < b->batch_count; ++i) b->s->active[i] = b->s->next[i];
        b->active_count = b->batch_count;
    }
    b->out->root_count = b->active_count;
    return true;
}

static bool valid(const struct zmc_mesh *m, const struct zmc_scratch *s,
                  const struct zmc_hierarchy *out)
{
    return m && s && m->positions && m->indices && m->vertex_count &&
           m->vertex_count <= ZMC_MAX_VERTICES && m->triangle_count &&
           m->triangle_count <= ZMC_MAX_TRIANGLES && out->clusters && out->groups &&
           out->cluster_capacity && out->group_capacity;
}

static void clear_counts(struct zmc_hierarchy *out)
{
    out->group_count = out->cluster_count = out->level_count = out->root_count = 0;
}

bool zmc_cook_hierarchy(const struct zmc_mesh *mesh, struct zmc_scratch *scratch,
                       struct zmc_hierarchy *out)
{
    if (!out) return false;
    clear_counts(out);
    if (!valid(mesh, scratch, out)) return false;
    struct zmc_build b = {.mesh = mesh, .s = scratch, .out = out};
    if (zmc_prepare(&b) && leaves(&b) && rounds(&b)) return true;
    clear_counts(out);
    return false;
}
