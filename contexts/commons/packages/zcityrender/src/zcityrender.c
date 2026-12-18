/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcrn_internal.h"
#include <float.h>
#include <math.h>
#include <string.h>

static_assert(sizeof(struct zcrn_gpu_vertex) == 64,
              "zcrn_gpu_vertex must be 64 bytes (4 vec4s) for GPU VBO upload");

void zcrn_default_city_cfg(struct zcrn_city_cfg *cfg)
{
    if (!cfg) return;
    memset(cfg, 0, sizeof(*cfg));
    cfg->seed = UINT64_C(0x20260404);
    cfg->block_size_m = 48.0f;
    cfg->road_width_m = 12.0f;
    cfg->sidewalk_width_m = 3.0f;
    cfg->snow_depth_m = 0.28f;
    cfg->wetness = 0.78f;
    cfg->streetlamps_per_block = 4;
    cfg->traffic_proxies = 6;
    cfg->pedestrian_proxies = 8;
}

void zcrn_default_stream_cfg(struct zcrn_stream_cfg *cfg)
{
    if (!cfg) return;
    memset(cfg, 0, sizeof(*cfg));
    cfg->lod0_max_dist_m = 75.0f;
    cfg->lod1_max_dist_m = 160.0f;
    cfg->stream_load_radius_m = 220.0f;
    cfg->stream_evict_radius_m = 280.0f;
    cfg->max_loads_per_frame = 2;
    cfg->max_evicts_per_frame = 2;
    cfg->evict_grace_frames = 8;
}

void zcrn_aabb_empty(struct zcrn_aabb *box)
{
    box->min[0] = FLT_MAX;
    box->min[1] = FLT_MAX;
    box->min[2] = FLT_MAX;
    box->max[0] = -FLT_MAX;
    box->max[1] = -FLT_MAX;
    box->max[2] = -FLT_MAX;
}

void zcrn_aabb_expand(struct zcrn_aabb *box, const float p[3])
{
    for (int i = 0; i < 3; ++i) {
        if (p[i] < box->min[i]) box->min[i] = p[i];
        if (p[i] > box->max[i]) box->max[i] = p[i];
    }
}

void zcrn_aabb_merge(struct zcrn_aabb *dst, const struct zcrn_aabb *src)
{
    if (src->min[0] > src->max[0]) return;
    zcrn_aabb_expand(dst, src->min);
    zcrn_aabb_expand(dst, src->max);
}

void zcrn_mesh_reset(struct zcrn_mesh_buf *mesh)
{
    if (!mesh) return;
    mesh->vertex_count = 0;
    mesh->index_count = 0;
    zcrn_aabb_empty(&mesh->bounds);
}

enum zcontract_err zcrn_push_vertex(struct zcrn_mesh_buf *mesh,
                                    const float pos[3],
                                    const float normal[3],
                                    const float uv[2],
                                    const struct zcrn_mat_style *style,
                                    uint32_t *out_idx)
{
    if (mesh->vertex_count >= mesh->vertex_cap) return ZCONTRACT_CAPACITY;
    uint32_t idx = mesh->vertex_count++;
    struct zcrn_gpu_vertex *v = &mesh->vertices[idx];
    v->pos[0] = pos[0];
    v->pos[1] = pos[1];
    v->pos[2] = pos[2];
    v->normal[0] = normal[0];
    v->normal[1] = normal[1];
    v->normal[2] = normal[2];
    v->uv[0] = uv[0];
    v->uv[1] = uv[1];
    v->color[0] = style->rgba[0];
    v->color[1] = style->rgba[1];
    v->color[2] = style->rgba[2];
    v->color[3] = style->rgba[3];
    v->rough_metal_emissive_mat[0] = style->roughness;
    v->rough_metal_emissive_mat[1] = style->metallic;
    v->rough_metal_emissive_mat[2] = style->emissive;
    v->rough_metal_emissive_mat[3] = (float)style->mat_id;
    zcrn_aabb_expand(&mesh->bounds, pos);
    if (out_idx) *out_idx = idx;
    return ZCONTRACT_OK;
}

enum zcontract_err zcrn_push_tri(struct zcrn_mesh_buf *mesh,
                                 uint32_t i0, uint32_t i1, uint32_t i2)
{
    if (mesh->index_cap < 3u || mesh->index_count > mesh->index_cap - 3u) {
        return ZCONTRACT_CAPACITY;
    }
    mesh->indices[mesh->index_count++] = i0;
    mesh->indices[mesh->index_count++] = i1;
    mesh->indices[mesh->index_count++] = i2;
    return ZCONTRACT_OK;
}

enum zcontract_err zcrn_emit_quad(struct zcrn_mesh_buf *mesh,
                                  const float p0[3], const float p1[3],
                                  const float p2[3], const float p3[3],
                                  const float normal[3],
                                  const struct zcrn_mat_style *style)
{
    const float uvs[4][2] = {{0.0f, 0.0f}, {1.0f, 0.0f}, {1.0f, 1.0f}, {0.0f, 1.0f}};
    uint32_t i0, i1, i2, i3;
    enum zcontract_err err = zcrn_push_vertex(mesh, p0, normal, uvs[0], style, &i0);
    if (err != ZCONTRACT_OK) return err;
    err = zcrn_push_vertex(mesh, p1, normal, uvs[1], style, &i1);
    if (err != ZCONTRACT_OK) return err;
    err = zcrn_push_vertex(mesh, p2, normal, uvs[2], style, &i2);
    if (err != ZCONTRACT_OK) return err;
    err = zcrn_push_vertex(mesh, p3, normal, uvs[3], style, &i3);
    if (err != ZCONTRACT_OK) return err;
    err = zcrn_push_tri(mesh, i0, i1, i2);
    if (err != ZCONTRACT_OK) return err;
    return zcrn_push_tri(mesh, i0, i2, i3);
}

static void zcrn_mul_point(const float m[16], const float p[3], float out[3])
{
    out[0] = m[0] * p[0] + m[4] * p[1] + m[8] * p[2] + m[12];
    out[1] = m[1] * p[0] + m[5] * p[1] + m[9] * p[2] + m[13];
    out[2] = m[2] * p[0] + m[6] * p[1] + m[10] * p[2] + m[14];
}

static void zcrn_mul_dir(const float m[16], const float d[3], float out[3])
{
    float x = m[0] * d[0] + m[4] * d[1] + m[8] * d[2];
    float y = m[1] * d[0] + m[5] * d[1] + m[9] * d[2];
    float z = m[2] * d[0] + m[6] * d[1] + m[10] * d[2];
    float len = sqrtf(x * x + y * y + z * z);
    if (len < 1e-6f) len = 1.0f;
    out[0] = x / len;
    out[1] = y / len;
    out[2] = z / len;
}

enum zcontract_err zcrn_emit_xform_box(struct zcrn_mesh_buf *mesh,
                                       const float mat[16],
                                       const float h[3],
                                       const struct zcrn_mat_style *style)
{
    static const float corners[8][3] = {
        {-1, -1, -1}, {1, -1, -1}, {1, 1, -1}, {-1, 1, -1},
        {-1, -1,  1}, {1, -1,  1}, {1, 1,  1}, {-1, 1,  1}
    };
    static const uint8_t faces[6][4] = {
        {4, 5, 6, 7}, {1, 0, 3, 2},
        {5, 1, 2, 6}, {0, 4, 7, 3},
        {7, 6, 2, 3}, {0, 1, 5, 4}
    };
    static const float norms[6][3] = {
        {0, 0, 1}, {0, 0, -1}, {1, 0, 0}, {-1, 0, 0}, {0, 1, 0}, {0, -1, 0}
    };

    float wp[8][3];
    for (int i = 0; i < 8; ++i) {
        float lp[3] = {corners[i][0] * h[0], corners[i][1] * h[1], corners[i][2] * h[2]};
        zcrn_mul_point(mat, lp, wp[i]);
    }
    for (int f = 0; f < 6; ++f) {
        float wn[3];
        zcrn_mul_dir(mat, norms[f], wn);
        enum zcontract_err err = zcrn_emit_quad(
            mesh, wp[faces[f][0]], wp[faces[f][1]], wp[faces[f][2]], wp[faces[f][3]],
            wn, style);
        if (err != ZCONTRACT_OK) return err;
    }
    return ZCONTRACT_OK;
}

enum zcontract_err zcrn_emit_box(struct zcrn_mesh_buf *mesh,
                                 const float center[3],
                                 const float half_ext[3],
                                 const struct zcrn_mat_style *style)
{
    float mat[16] = {
        1, 0, 0, 0,
        0, 1, 0, 0,
        0, 0, 1, 0,
        center[0], center[1], center[2], 1
    };
    return zcrn_emit_xform_box(mesh, mat, half_ext, style);
}

static enum zcontract_err zcrn_bake_cell_lods(const struct zcrn_city_cfg *cfg,
                                              struct zcrn_city_workspace *ws,
                                              uint32_t block_id,
                                              struct zcrn_cell_state *cell,
                                              struct zcrn_mesh_buf *mesh)
{
    const struct zcity_block *blk = &ws->layout.plan.blocks[block_id];
    float pad = cfg->road_width_m * 0.5f;
    cell->cell_id = block_id;
    cell->block_x = block_id % 2u;
    cell->block_z = block_id / 2u;
    cell->bounds.min[0] = (float)blk->min_x * 0.001f - pad;
    cell->bounds.min[1] = -0.25f;
    cell->bounds.min[2] = (float)blk->min_z * 0.001f - pad;
    cell->bounds.max[0] = (float)blk->max_x * 0.001f + pad;
    cell->bounds.max[1] = 42.0f;
    cell->bounds.max[2] = (float)blk->max_z * 0.001f + pad;
    cell->residency = ZCRN_CELL_UNLOADED;
    cell->target_lod = ZCRN_LOD2_LOW;
    cell->resident_lod = ZCRN_LOD2_LOW;
    cell->last_visible_frame = 0;
    cell->visible = false;

    for (uint32_t l = 0; l < ZCRN_LOD_COUNT; ++l) {
        uint32_t start_idx = mesh->index_count;
        enum zcontract_err err = zcrn_bake_block_streets(
            cfg, ws, block_id, &cell->bounds, (enum zcrn_lod)l, mesh);
        if (err != ZCONTRACT_OK) return err;
        err = zcrn_bake_block_buildings(
            cfg, &ws->layout, block_id, (enum zcrn_lod)l, mesh);
        if (err != ZCONTRACT_OK) return err;
        cell->first_index[l] = start_idx;
        cell->index_count[l] = mesh->index_count - start_idx;
    }
    return ZCONTRACT_OK;
}

enum zcontract_err zcrn_bake_city(const struct zcrn_city_cfg *cfg,
                                  struct zcrn_city_workspace *ws,
                                  struct zcrn_mesh_buf *out_mesh)
{
    if (!cfg || !ws || !out_mesh || !out_mesh->vertices || !out_mesh->indices ||
        !ws->cells || ws->cell_cap < 4) {
        return ZCONTRACT_INVALID_ARG;
    }
    zcrn_mesh_reset(out_mesh);
    ws->lamp_count = 0;
    ws->cell_count = 0;

    struct zcity_layout_cfg lcfg = {
        .grid = {
            .seed = cfg->seed,
            .grid_x = 2,
            .grid_z = 2,
            .block_size_m = cfg->block_size_m,
            .road_width_m = cfg->road_width_m,
            .downtown_x = 0,
            .downtown_z = 0
        },
        .arterial_width_mm = (double)cfg->road_width_m * 1000.0,
        .sidewalk_mm = (double)cfg->sidewalk_width_m * 1000.0,
        .min_lot_w = 12000.0,
        .max_lot_w = 22000.0,
        .setback_mm = 1500.0
    };
    if (!zcity_layout_generate(&lcfg, &ws->layout)) {
        return ZCONTRACT_CAPACITY;
    }
    enum zcontract_err err = zcrn_generate_city_roads(cfg, ws);
    if (err != ZCONTRACT_OK) return err;

    uint32_t blocks = ws->layout.plan.block_count;
    if (blocks > ws->cell_cap) blocks = ws->cell_cap;
    for (uint32_t b = 0; b < blocks; ++b) {
        err = zcrn_bake_cell_lods(cfg, ws, b, &ws->cells[b], out_mesh);
        if (err != ZCONTRACT_OK) return err;
    }
    ws->cell_count = blocks;
    return ZCONTRACT_OK;
}

static void zcrn_digest_u32(struct zcontract_digest *d, uint32_t v)
{
    uint8_t le[4] = {
        (uint8_t)(v & 0xffu), (uint8_t)((v >> 8) & 0xffu),
        (uint8_t)((v >> 16) & 0xffu), (uint8_t)((v >> 24) & 0xffu)
    };
    (void)zcontract_digest_update(d, le, sizeof(le));
}

static void zcrn_digest_f32(struct zcontract_digest *d, float v)
{
    int64_t q = (int64_t)llround((double)v * 1000.0);
    uint8_t le[8];
    for (int b = 0; b < 8; ++b) le[b] = (uint8_t)((uint64_t)q >> (8 * b));
    (void)zcontract_digest_update(d, le, sizeof(le));
}

uint64_t zcrn_mesh_digest(const struct zcrn_mesh_buf *mesh)
{
    if (!mesh || !mesh->vertices || !mesh->indices) return 0;
    struct zcontract_digest d;
    zcontract_digest_init(&d);
    zcrn_digest_u32(&d, mesh->vertex_count);
    zcrn_digest_u32(&d, mesh->index_count);
    for (uint32_t i = 0; i < mesh->vertex_count; ++i) {
        float flat[16];
        memcpy(flat, &mesh->vertices[i], sizeof(flat));
        for (int k = 0; k < 16; ++k) zcrn_digest_f32(&d, flat[k]);
    }
    for (uint32_t i = 0; i < mesh->index_count; ++i) {
        zcrn_digest_u32(&d, mesh->indices[i]);
    }
    return zcontract_digest_finish(&d);
}

uint64_t zcrn_rig_digest(const struct zcrn_truck_rig *rig)
{
    if (!rig) return 0;
    struct zcontract_digest d;
    zcontract_digest_init(&d);
    for (uint32_t i = 0; i < ZCRN_TRUCK_NODE_COUNT; ++i) {
        zcrn_digest_u32(&d, rig->nodes[i].id);
        zcrn_digest_u32(&d, (uint32_t)rig->nodes[i].parent);
        for (int k = 0; k < 16; ++k) zcrn_digest_f32(&d, rig->nodes[i].world_mat[k]);
    }
    return zcontract_digest_finish(&d);
}
