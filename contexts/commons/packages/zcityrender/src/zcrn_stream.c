/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcrn_internal.h"
#include <math.h>
#include <string.h>

static void zcrn_norm_plane(float p[4])
{
    float len = sqrtf(p[0] * p[0] + p[1] * p[1] + p[2] * p[2]);
    if (len < 1e-6f) return;
    float inv = 1.0f / len;
    p[0] *= inv;
    p[1] *= inv;
    p[2] *= inv;
    p[3] *= inv;
}

enum zcontract_err zcrn_frustum_from_vp(const float vp[16],
                                        bool vulkan_depth_0_1,
                                        struct zcrn_frustum *out)
{
    if (!vp || !out) return ZCONTRACT_INVALID_ARG;
    float r0[4] = {vp[0], vp[4], vp[8], vp[12]};
    float r1[4] = {vp[1], vp[5], vp[9], vp[13]};
    float r2[4] = {vp[2], vp[6], vp[10], vp[14]};
    float r3[4] = {vp[3], vp[7], vp[11], vp[15]};

    for (int i = 0; i < 4; ++i) {
        out->planes[0][i] = r3[i] + r0[i];
        out->planes[1][i] = r3[i] - r0[i];
        out->planes[2][i] = r3[i] + r1[i];
        out->planes[3][i] = r3[i] - r1[i];
        out->planes[4][i] = vulkan_depth_0_1 ? r2[i] : (r3[i] + r2[i]);
        out->planes[5][i] = r3[i] - r2[i];
    }
    for (int p = 0; p < ZCRN_FRUSTUM_PLANES; ++p) {
        zcrn_norm_plane(out->planes[p]);
    }
    return ZCONTRACT_OK;
}

bool zcrn_frustum_test_aabb(const struct zcrn_frustum *frustum,
                            const struct zcrn_aabb *box)
{
    if (!frustum || !box) return false;
    for (int p = 0; p < ZCRN_FRUSTUM_PLANES; ++p) {
        const float *pl = frustum->planes[p];
        float px = pl[0] >= 0.0f ? box->max[0] : box->min[0];
        float py = pl[1] >= 0.0f ? box->max[1] : box->min[1];
        float pz = pl[2] >= 0.0f ? box->max[2] : box->min[2];
        if (pl[0] * px + pl[1] * py + pl[2] * pz + pl[3] < 0.0f) {
            return false;
        }
    }
    return true;
}

static float zcrn_aabb_distance(const struct zcrn_aabb *box, const float cam[3])
{
    float d2 = 0.0f;
    for (int i = 0; i < 3; ++i) {
        float v = cam[i];
        if (v < box->min[i]) d2 += (box->min[i] - v) * (box->min[i] - v);
        else if (v > box->max[i]) d2 += (v - box->max[i]) * (v - box->max[i]);
    }
    return sqrtf(d2);
}

static enum zcrn_lod zcrn_pick_lod(const struct zcrn_stream_cfg *cfg, float dist)
{
    if (dist <= cfg->lod0_max_dist_m) return ZCRN_LOD0_HIGH;
    if (dist <= cfg->lod1_max_dist_m) return ZCRN_LOD1_MEDIUM;
    return ZCRN_LOD2_LOW;
}

static void zcrn_advance_residency(struct zcrn_cell_state *c,
                                   const struct zcrn_stream_cfg *cfg,
                                   float dist,
                                   uint64_t frame_index,
                                   uint32_t *loads_used,
                                   uint32_t *evicts_used)
{
    if (c->residency == ZCRN_CELL_LOADING) {
        c->residency = ZCRN_CELL_RESIDENT;
        c->resident_lod = c->target_lod;
        return;
    }
    if (c->residency == ZCRN_CELL_EVICTING) {
        c->residency = ZCRN_CELL_UNLOADED;
        return;
    }
    if (dist <= cfg->stream_load_radius_m && c->residency == ZCRN_CELL_UNLOADED) {
        if (*loads_used < cfg->max_loads_per_frame) {
            c->residency = ZCRN_CELL_LOADING;
            (*loads_used)++;
        }
        return;
    }
    if (c->residency == ZCRN_CELL_RESIDENT) {
        bool grace_expired = frame_index >= c->last_visible_frame &&
                             (frame_index - c->last_visible_frame) > cfg->evict_grace_frames;
        if (dist > cfg->stream_evict_radius_m &&
            grace_expired &&
            *evicts_used < cfg->max_evicts_per_frame) {
            c->residency = ZCRN_CELL_EVICTING;
            (*evicts_used)++;
        } else {
            c->resident_lod = c->target_lod;
        }
    }
}

enum zcontract_err zcrn_stream_update(struct zcrn_cell_state *cells,
                                      uint32_t cell_count,
                                      const struct zcrn_stream_cfg *cfg,
                                      const float camera_pos[3],
                                      const struct zcrn_frustum *frustum,
                                      uint64_t frame_index,
                                      struct zcrn_draw_cmd *out_draws,
                                      uint32_t draw_cap,
                                      struct zcrn_stream_stats *out_stats)
{
    if (!cells || !cfg || !camera_pos || !frustum || !out_draws || !out_stats) {
        return ZCONTRACT_INVALID_ARG;
    }
    memset(out_stats, 0, sizeof(*out_stats));
    uint32_t loads_used = 0;
    uint32_t evicts_used = 0;

    for (uint32_t i = 0; i < cell_count; ++i) {
        struct zcrn_cell_state *c = &cells[i];
        float dist = zcrn_aabb_distance(&c->bounds, camera_pos);
        c->target_lod = zcrn_pick_lod(cfg, dist);
        c->visible = zcrn_frustum_test_aabb(frustum, &c->bounds);
        if (c->visible) {
            c->last_visible_frame = frame_index;
            out_stats->visible_cells++;
        } else {
            out_stats->culled_cells++;
        }

        zcrn_advance_residency(c, cfg, dist, frame_index, &loads_used, &evicts_used);

        if (c->residency == ZCRN_CELL_LOADING) out_stats->loading_cells++;
        if (c->residency != ZCRN_CELL_RESIDENT) continue;
        out_stats->resident_cells++;
        if (!c->visible) continue;

        uint32_t idx_n = c->index_count[c->resident_lod];
        if (idx_n == 0) continue;
        if (out_stats->draw_count >= draw_cap) return ZCONTRACT_CAPACITY;

        struct zcrn_draw_cmd *cmd = &out_draws[out_stats->draw_count++];
        cmd->cell_id = c->cell_id;
        cmd->lod = c->resident_lod;
        cmd->first_index = c->first_index[c->resident_lod];
        cmd->index_count = idx_n;
        out_stats->total_triangles += idx_n / 3u;
    }
    return ZCONTRACT_OK;
}
