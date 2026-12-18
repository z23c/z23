/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zvfx_internal.h"

#include <float.h>
#include <math.h>

static double depth_of(const struct zvfx_particle *particle,
                       const double camera[3], const double forward[3])
{
    double depth = 0.0;
    for (size_t k = 0; k < 3; ++k)
        depth += (particle->position[k] - camera[k]) * forward[k];
    return depth;
}

static bool before(const struct zvfx_draw_inst *a,
                   const struct zvfx_draw_inst *b)
{
    if (a->depth != b->depth)
        return a->depth > b->depth;
    return a->particle_id < b->particle_id;
}

static void sift_down(struct zvfx_draw_inst *instances, size_t count,
                      size_t root)
{
    for (;;) {
        size_t child = root * 2 + 1;
        if (child >= count)
            return;
        size_t largest = root;
        if (before(&instances[largest], &instances[child]))
            largest = child;
        if (child + 1 < count &&
            before(&instances[largest], &instances[child + 1]))
            largest = child + 1;
        if (largest == root)
            return;
        struct zvfx_draw_inst swap = instances[root];
        instances[root] = instances[largest];
        instances[largest] = swap;
        root = largest;
    }
}

static void sort_instances(struct zvfx_draw_inst *instances, size_t count)
{
    for (size_t i = count / 2; i > 0; --i)
        sift_down(instances, count, i - 1);
    for (size_t end = count; end > 1; --end) {
        struct zvfx_draw_inst swap = instances[0];
        instances[0] = instances[end - 1];
        instances[end - 1] = swap;
        sift_down(instances, end - 1, 0);
    }
}

static enum zvfx_err camera_check(const double camera_pos[3],
                                  const double camera_fwd[3], double camera[3],
                                  double forward[3])
{
    if (!camera_pos || !camera_fwd)
        return ZVFX_INVALID_ARG;
    if (!zvfx_finite_n(camera_pos, 3) || !zvfx_finite_n(camera_fwd, 3))
        return ZVFX_NONFINITE;
    for (size_t k = 0; k < 3; ++k) {
        camera[k] = camera_pos[k];
        forward[k] = camera_fwd[k];
    }
    if (!(zvfx_length(forward) > 0.0) || !isfinite(zvfx_length(forward)))
        return ZVFX_OUT_OF_RANGE;
    zvfx_normalize(forward);
    return ZVFX_OK;
}

static enum zvfx_err visible_check(const struct zvfx_graph *graph,
                                   const double camera[3],
                                   const double forward[3], uint32_t out_cap,
                                   uint32_t *visible)
{
    for (uint32_t i = 0; i < graph->particle_count; ++i) {
        const struct zvfx_particle *p = &graph->particles[i];
        double depth = depth_of(p, camera, forward);
        if (!isfinite(depth))
            return ZVFX_NONFINITE;
        if (!(depth > 0.0))
            continue;
        for (size_t k = 0; k < 3; ++k)
            if (!(fabs(p->position[k]) <= (double)FLT_MAX))
                return ZVFX_OUT_OF_RANGE;
        if (!(p->size <= (double)FLT_MAX))
            return ZVFX_OUT_OF_RANGE;
        if (*visible == UINT32_MAX)
            return ZVFX_OVERFLOW;
        ++*visible;
    }
    return *visible <= out_cap ? ZVFX_OK : ZVFX_CAPACITY;
}

static enum zvfx_err output_check(const struct zvfx_graph *graph,
                                  const struct zvfx_draw_inst *out_inst,
                                  uint32_t out_cap, const uint32_t *out_count)
{
    if (!out_count || (out_cap && !out_inst))
        return ZVFX_INVALID_ARG;
    struct zvfx_span output = {out_inst, (size_t)out_cap * sizeof *out_inst};
    struct zvfx_span count = {out_count, sizeof *out_count};
    if (zvfx_overlap(output, count))
        return ZVFX_ALIAS;
    enum zvfx_err status = zvfx_extra_disjoint(graph, out_count,
                                               sizeof *out_count);
    if (status == ZVFX_OK)
        status = zvfx_extra_disjoint(graph, out_inst, output.bytes);
    return status;
}

enum zvfx_err zvfx_extract_sorted(const struct zvfx_graph *graph,
                                  const double camera_pos[3],
                                  const double camera_fwd[3],
                                  struct zvfx_draw_inst *out_inst,
                                  uint32_t out_cap, uint32_t *out_count)
{
    enum zvfx_err status = zvfx_graph_check(graph);
    if (status != ZVFX_OK)
        return status;
    status = output_check(graph, out_inst, out_cap, out_count);
    if (status != ZVFX_OK)
        return status;
    double camera[3], forward[3];
    status = camera_check(camera_pos, camera_fwd, camera, forward);
    if (status != ZVFX_OK)
        return status;
    uint32_t visible = 0;
    status = visible_check(graph, camera, forward, out_cap, &visible);
    if (status != ZVFX_OK)
        return status;
    uint32_t write = 0;
    for (uint32_t i = 0; i < graph->particle_count; ++i) {
        const struct zvfx_particle *p = &graph->particles[i];
        double depth = depth_of(p, camera, forward);
        if (!(depth > 0.0))
            continue;
        struct zvfx_draw_inst instance = {
            .size = (float)p->size, .depth = depth, .particle_id = p->particle_id
        };
        for (size_t k = 0; k < 3; ++k)
            instance.position[k] = (float)p->position[k];
        for (size_t k = 0; k < 4; ++k)
            instance.color[k] = (float)p->color[k];
        out_inst[write++] = instance;
    }
    sort_instances(out_inst, visible);
    *out_count = visible;
    return ZVFX_OK;
}
