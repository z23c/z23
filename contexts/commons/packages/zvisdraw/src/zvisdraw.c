/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zvisdraw/zvisdraw.h"

#include <math.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static_assert(sizeof(zrender_indirect_cmd) == ZCMDBUF_INDEXED_INDIRECT_RECORD_SIZE);
static_assert(offsetof(zrender_indirect_cmd, vertex_offset) == 12);
static_assert(offsetof(zrender_indirect_cmd, first_instance) == 16);

static bool finite_eye(struct zmsh_vec3 eye)
{
    return isfinite(eye.x) && isfinite(eye.y) && isfinite(eye.z);
}

bool zvisdraw_view_init(zvisdraw_view *out, const float vp[16], struct zmsh_vec3 eye)
{
    zvisdraw_view view = {.eye = eye};
    if (!out || !finite_eye(eye) || !zrender_frustum_from_vp(&view.frustum, vp))
        return false;
    memcpy(view.vp, vp, sizeof(view.vp));
    *out = view;
    return true;
}

static bool valid_sphere(const struct zmsh_meshlet *m)
{
    return isfinite(m->bounds_center[0]) && isfinite(m->bounds_center[1]) &&
           isfinite(m->bounds_center[2]) && isfinite(m->bounds_radius) &&
           m->bounds_radius >= 0;
}

static bool valid_candidate(const zvisdraw_candidate *c)
{
    for (unsigned a = 0; a < 3; ++a)
        if (!isfinite(c->draw.min[a]) || !isfinite(c->draw.max[a]) ||
            c->draw.min[a] > c->draw.max[a])
            return false;
    return !c->meshlet || valid_sphere(c->meshlet);
}

static double plane_distance(const zrender_plane *p, const float v[3])
{
    return (double)p->n[0] * v[0] + (double)p->n[1] * v[1] +
           (double)p->n[2] * v[2] + p->d;
}

static bool sphere_outside(const zrender_plane *p, const struct zmsh_meshlet *m)
{
    double side = plane_distance(p, m->bounds_center);
    if (side >= 0) return false;
    double x = p->n[0], y = p->n[1], z = p->n[2];
    double radius = m->bounds_radius;
    return side * side > radius * radius * (x*x + y*y + z*z);
}

static bool outside(const zvisdraw_view *view, const zvisdraw_candidate *c)
{
    for (unsigned i = 0; i < 6; ++i) {
        const zrender_plane *p = &view->frustum.planes[i];
        float support[3];
        for (unsigned a = 0; a < 3; ++a)
            support[a] = p->n[a] < 0 ? c->draw.min[a] : c->draw.max[a];
        if (plane_distance(p, support) < 0 ||
            (c->meshlet && sphere_outside(p, c->meshlet)))
            return true;
    }
    return false;
}

bool zvisdraw_classify(const zvisdraw_view *view, const zrender_hiz *previous,
                       const zvisdraw_candidate *input, uint32_t count,
                       zvisdraw_visibility *visibility)
{
    if (!view || (count && (!input || !visibility))) return false;
    for (uint32_t i = 0; i < count; ++i)
        if (!valid_candidate(&input[i])) return false;
    for (uint32_t i = 0; i < count; ++i) {
        const zvisdraw_candidate *c = &input[i];
        visibility[i] = (zvisdraw_visibility){.outside = outside(view, c)};
        if (!visibility[i].outside)
            visibility[i].deferred = !previous ||
                !zrender_hiz_visible_aabb(previous, view->vp, c->draw.min, c->draw.max);
    }
    return true;
}

static bool batches_ordered(const zvisdraw_batch *batches, uint32_t count)
{
    for (uint32_t i = 1; i < count; ++i) {
        const zvisdraw_batch *prev = &batches[i - 1], *b = &batches[i];
        if (prev->pipeline > b->pipeline ||
            (prev->pipeline == b->pipeline && prev->material >= b->material))
            return false;
    }
    return true;
}

static bool candidates_in_batches(const zvisdraw_candidate *input, uint32_t count,
                                  uint32_t batch_count)
{
    for (uint32_t i = 0; i < count; ++i)
        if (input[i].batch >= batch_count) return false;
    return true;
}

static void reset_ranges(zvisdraw_batch *batches, uint32_t count)
{
    for (uint32_t i = 0; i < count; ++i) {
        batches[i].first = 0;
        batches[i].count = 0;
    }
}

static uint32_t count_visible_pass(const zvisdraw_view *view, const zrender_hiz *current,
                                   const zvisdraw_candidate *input,
                                   const zvisdraw_visibility *mask, uint32_t count)
{
    uint32_t emitted = 0;
    for (uint32_t i = 0; i < count; ++i) {
        if (mask[i].outside) continue;
        if (zrender_hiz_visible_aabb(current, view->vp, input[i].draw.min, input[i].draw.max))
            ++emitted;
    }
    return emitted;
}

static void apply_visible(const zvisdraw_view *view, const zrender_hiz *current,
                          const zvisdraw_candidate *input, zvisdraw_visibility *mask,
                          zvisdraw_batch *batches, zvisdraw_stats *stats)
{
    for (uint32_t i = 0; i < stats->total; ++i) {
        const zvisdraw_candidate *c = &input[i];
        mask[i].visible = false;
        if (mask[i].outside) {
            ++stats->frustum_culled;
            continue;
        }
        stats->deferred += mask[i].deferred;
        if (!zrender_hiz_visible_aabb(current, view->vp, c->draw.min, c->draw.max)) {
            ++stats->occluded;
            continue;
        }
        mask[i].visible = true;
        stats->recovered += mask[i].deferred;
        ++stats->emitted;
        ++batches[c->batch].count;
    }
}

static void scatter(const zvisdraw_candidate *input, const zvisdraw_visibility *mask,
                    zvisdraw_batch *batches, uint32_t batch_count,
                    zrender_indirect_cmd *draws, zvisdraw_stats *stats)
{
    uint32_t prefix = 0;
    for (uint32_t i = 0; i < batch_count; ++i) {
        zvisdraw_batch *b = &batches[i];
        b->first = prefix;
        prefix += b->count;
        stats->draw_calls += b->count != 0;
        b->count = 0;
    }
    for (uint32_t i = 0; i < stats->total; ++i) {
        if (mask[i].visible) {
            zvisdraw_batch *b = &batches[input[i].batch];
            draws[b->first + b->count++] = input[i].draw.cmd;
        }
    }
}

static bool disjoint_ranges(const void *a, size_t an, const void *b, size_t bn)
{
    uintptr_t ap = (uintptr_t)a, bp = (uintptr_t)b;
    if (!an || !bn) return true;
    if (ap > UINTPTR_MAX - an || bp > UINTPTR_MAX - bn) return false;
    return ap + an <= bp || bp + bn <= ap;
}

static bool compact_disjoint(const zvisdraw_candidate *input, uint32_t count,
                             const zvisdraw_visibility *visibility,
                             const zvisdraw_batch *batches, uint32_t batch_count,
                             const zrender_indirect_cmd *draws, uint32_t capacity,
                             const zvisdraw_stats *stats)
{
    size_t in_b = count * sizeof(*input), vis_b = count * sizeof(*visibility);
    size_t bat_b = batch_count * sizeof(*batches), dr_b = capacity * sizeof(*draws);
    size_t st_b = sizeof(*stats);
    const void *ptrs[5] = {input, visibility, batches, draws, stats};
    const size_t lens[5] = {in_b, vis_b, bat_b, dr_b, st_b};
    for (unsigned i = 0; i < 5; ++i)
        for (unsigned j = i + 1; j < 5; ++j)
            if (!disjoint_ranges(ptrs[i], lens[i], ptrs[j], lens[j]))
                return false;
    return true;
}

static bool compact_args_valid(const zvisdraw_view *view,
                               const zvisdraw_candidate *input, uint32_t count,
                               const zvisdraw_visibility *visibility,
                               const zvisdraw_batch *batches, uint32_t batch_count,
                               const zrender_indirect_cmd *draws, uint32_t capacity,
                               const zvisdraw_stats *stats)
{
    if (!view || (count && (!input || !visibility))) return false;
    if ((batch_count && !batches) || (capacity && !draws)) return false;
    return compact_disjoint(input, count, visibility, batches, batch_count,
                            draws, capacity, stats);
}

bool zvisdraw_compact(const zvisdraw_view *view, const zrender_hiz *current,
                      const zvisdraw_candidate *input, uint32_t count,
                      zvisdraw_visibility *visibility, zvisdraw_batch *batches,
                      uint32_t batch_count, zrender_indirect_cmd *draws,
                      uint32_t capacity, zvisdraw_stats *stats)
{
    if (!stats) return false;
    if (!compact_args_valid(view, input, count, visibility, batches, batch_count,
                            draws, capacity, stats) ||
        !batches_ordered(batches, batch_count) ||
        !candidates_in_batches(input, count, batch_count)) {
        *stats = (zvisdraw_stats){0};
        return false;
    }
    uint32_t emitted = count_visible_pass(view, current, input, visibility, count);
    if (emitted > capacity ||
        emitted > UINT32_MAX / ZCMDBUF_INDEXED_INDIRECT_RECORD_SIZE) {
        *stats = (zvisdraw_stats){0};
        return false;
    }
    zvisdraw_stats result = {.total = count};
    reset_ranges(batches, batch_count);
    apply_visible(view, current, input, visibility, batches, &result);
    scatter(input, visibility, batches, batch_count, draws, &result);
    if (count) {
        result.reduction = (double)(count - result.emitted) / count;
        result.draw_call_reduction = (double)(count - result.draw_calls) / count;
    }
    *stats = result;
    return true;
}

static double nearest_distance(const zvisdraw_view *view, const struct zmsh_meshlet *m)
{
    double x = (double)m->bounds_center[0] - view->eye.x;
    double y = (double)m->bounds_center[1] - view->eye.y;
    double z = (double)m->bounds_center[2] - view->eye.z;
    return fmax(0, sqrt(x*x + y*y + z*z) - m->bounds_radius);
}

static bool valid_error_budget(float scale, float tolerance)
{
    return isfinite(scale) && scale > 0 && isfinite(tolerance) && tolerance >= 0;
}

bool zvisdraw_meshlet_lod(uint32_t *level, const zvisdraw_view *view,
                         const struct zmsh_meshlet *meshlet,
                         const struct zml_lod_level *levels, uint32_t count,
                         float scale, float tolerance)
{
    if (!level || !view || !meshlet || !levels || !count || !valid_sphere(meshlet))
        return false;
    if (!valid_error_budget(scale, tolerance) || levels[0].error != 0)
        return false;
    double threshold = tolerance * nearest_distance(view, meshlet);
    uint32_t selected = 0;
    float previous = 0;
    for (uint32_t i = 0; i < count; ++i) {
        if (!isfinite(levels[i].error) || levels[i].error < previous)
            return false;
        previous = levels[i].error;
        if ((double)previous * scale <= threshold) selected = i;
    }
    *level = selected;
    return true;
}

bool zvisdraw_cluster_cut(zvm_cut *cut, const zvisdraw_view *view,
                          const zvm_hierarchy *mesh, float scale, float tolerance)
{
    if (!view) return false;
    zvm_view detail = {.eye = {view->eye.x, view->eye.y, view->eye.z},
                       .scale = scale, .threshold = tolerance, .planes = ZVM_PLANES};
    for (unsigned i = 0; i < ZVM_PLANES; ++i) {
        memcpy(detail.plane[i], view->frustum.planes[i].n, 3 * sizeof(float));
        detail.plane[i][3] = view->frustum.planes[i].d;
    }
    return zvm_select_detail(cut, mesh, &detail);
}

static zcmdbuf_result emit_batch(zcmdbuf_encoder *encoder, const zvisdraw_batch *b,
                                 uint32_t material_set, uint32_t size, uint32_t offset)
{
    const uint32_t stride = ZCMDBUF_INDEXED_INDIRECT_RECORD_SIZE;
    if (b->first > (UINT32_MAX - offset) / stride) return ZCMDBUF_ERROR_OVERFLOW;
    zcmdbuf_result status = zcmdbuf_encoder_emit(encoder, ZCMDBUF_OP_BIND_PIPELINE,
                                                &b->pipeline, 1);
    if (status != ZCMDBUF_OK) return status;
    const uint32_t desc[] = {material_set, b->material};
    status = zcmdbuf_encoder_emit(encoder, ZCMDBUF_OP_BIND_DESC_SET, desc, 2);
    if (status != ZCMDBUF_OK) return status;
    const uint32_t draw[] = {size, offset + b->first * stride, b->count, stride};
    return zcmdbuf_encoder_emit(encoder, ZCMDBUF_OP_DRAW_INDEXED_INDIRECT, draw, 4);
}

zcmdbuf_result zvisdraw_emit(zcmdbuf_encoder *encoder, const zvisdraw_batch *batches,
                             uint32_t batch_count, uint32_t material_set,
                             uint32_t buffer_size, uint32_t offset)
{
    if (!encoder || (batch_count && !batches)) return ZCMDBUF_ERROR_NULL;
    if (encoder->error != ZCMDBUF_OK) return encoder->error;
    if (material_set >= ZCMDBUF_DESC_SET_COUNT || offset % sizeof(uint32_t))
        return ZCMDBUF_ERROR_ARGUMENT;
    if (offset > buffer_size) return ZCMDBUF_ERROR_BUFFER_BOUNDS;
    zcmdbuf_encoder next = *encoder;
    for (uint32_t i = 0; i < batch_count; ++i) {
        if (!batches[i].count) continue;
        zcmdbuf_result status = emit_batch(&next, &batches[i], material_set, buffer_size, offset);
        if (status != ZCMDBUF_OK) return status;
    }
    *encoder = next;
    return ZCMDBUF_OK;
}
