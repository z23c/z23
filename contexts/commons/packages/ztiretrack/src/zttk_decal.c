/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zttk_internal.h"

static void zttk_emit_quad_decal(const struct zttk_track_quad *q,
                                 struct zttk_decal_vertex *verts,
                                 uint32_t vbase,
                                 uint32_t *indices,
                                 uint32_t ibase)
{
    float s = sinf(q->heading_rad);
    float c = cosf(q->heading_rad);
    float hl = 0.5f * q->length_m;
    float hw = 0.5f * q->width_m;
    float fx = s * hl;
    float fz = -c * hl;
    float rx = c * hw;
    float rz = s * hw;
    float y_off = 0.008f - 0.15f * q->depth_m;
    float alpha = 0.35f + 0.65f * q->compaction;

    const float signs[4][2] = {
        { -1.0f, -1.0f }, {  1.0f, -1.0f },
        {  1.0f,  1.0f }, { -1.0f,  1.0f }
    };
    const float u_vals[4] = { q->u_start, q->u_start, q->u_end, q->u_end };
    const float v_vals[4] = { 0.0f, 1.0f, 1.0f, 0.0f };

    for (uint32_t k = 0; k < 4u; ++k) {
        struct zttk_decal_vertex *v = &verts[vbase + k];
        v->pos[0] = q->cx + signs[k][0] * rx + signs[k][1] * fx;
        v->pos[1] = y_off;
        v->pos[2] = q->cz + signs[k][0] * rz + signs[k][1] * fz;
        v->normal[0] = 0.0f;
        v->normal[1] = 1.0f;
        v->normal[2] = 0.0f;
        v->uv[0] = u_vals[k];
        v->uv[1] = v_vals[k];
        v->depth_m = q->depth_m;
        v->compaction = q->compaction;
        v->alpha = alpha;
        v->tread_id = (uint32_t)q->tread;
    }

    indices[ibase + 0u] = vbase + 0u;
    indices[ibase + 1u] = vbase + 1u;
    indices[ibase + 2u] = vbase + 2u;
    indices[ibase + 3u] = vbase + 0u;
    indices[ibase + 4u] = vbase + 2u;
    indices[ibase + 5u] = vbase + 3u;
}

static enum zcontract_err zttk_append_cell_decals(const struct zttk_cell *cell,
                                                  double cx, double cz, double r2,
                                                  struct zttk_decal_vertex *verts,
                                                  uint32_t vcap,
                                                  uint32_t *indices,
                                                  uint32_t icap,
                                                  struct zttk_decal_strip *stats)
{
    uint32_t limit = (cell->count <= ZTTK_CELL_QUADS) ? cell->count : ZTTK_CELL_QUADS;
    for (uint32_t i = 0; i < limit; ++i) {
        const struct zttk_track_quad *q = &cell->quads[i];
        double dx = (double)q->cx - cx;
        double dz = (double)q->cz - cz;
        if (dx * dx + dz * dz > r2) continue;
        if (stats->vertex_count + 4u > vcap || stats->index_count + 6u > icap) {
            return ZCONTRACT_CAPACITY;
        }
        zttk_emit_quad_decal(q, verts, stats->vertex_count, indices, stats->index_count);
        stats->vertex_count += 4u;
        stats->index_count += 6u;
        stats->quad_count += 1u;
    }
    return ZCONTRACT_OK;
}

enum zcontract_err zttk_build_decal_strip(const struct zttk_world *world,
                                          double center_x, double center_z,
                                          double radius_m,
                                          struct zttk_decal_vertex *vertices,
                                          uint32_t vertex_cap,
                                          uint32_t *indices,
                                          uint32_t index_cap,
                                          struct zttk_decal_strip *out_stats)
{
    if (!zttk_world_valid(world) || !out_stats ||
        !isfinite(center_x) || !isfinite(center_z) ||
        !isfinite(radius_m) || radius_m <= 0.0) {
        return ZCONTRACT_INVALID_ARG;
    }
    if ((vertex_cap > 0 && !vertices) || (index_cap > 0 && !indices)) {
        return ZCONTRACT_INVALID_ARG;
    }
    struct zttk_decal_strip stats = { 0, 0, 0 };
    double r2 = radius_m * radius_m;
    for (uint32_t c = 0; c < ZTTK_MAX_CELLS; ++c) {
        if (!world->cells[c].occupied) continue;
        enum zcontract_err err = zttk_append_cell_decals(&world->cells[c],
            center_x, center_z, r2, vertices, vertex_cap, indices, index_cap, &stats);
        if (err != ZCONTRACT_OK) return err;
    }
    *out_stats = stats;
    return ZCONTRACT_OK;
}
