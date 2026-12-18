/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcrn_internal.h"
#include <math.h>

static struct zcrn_mat_style zcrn_road_surface_style(zrm_surface_kind kind,
                                                     float wetness)
{
    float w = zcrn_clampf(wetness, 0.0f, 1.0f);
    float wet_r = 0.56f * (1.0f - 0.72f * w) + 0.09f * w;
    if (kind == ZRM_LANE_MARKING || kind == ZRM_CROSSWALK) {
        return (struct zcrn_mat_style){
            {0.86f, 0.80f, 0.42f, 1.0f}, wet_r + 0.12f, 0.0f, 0.0f, ZCRN_MAT_LANE_MARKING
        };
    }
    if (kind == ZRM_CURB) {
        return (struct zcrn_mat_style){
            {0.62f, 0.64f, 0.66f, 1.0f}, 0.80f, 0.02f, 0.0f, ZCRN_MAT_CURB_CONCRETE
        };
    }
    if (kind == ZRM_SIDEWALK) {
        return (struct zcrn_mat_style){
            {0.70f, 0.73f, 0.76f, 1.0f}, 0.84f, 0.0f, 0.0f, ZCRN_MAT_SIDEWALK
        };
    }
    return (struct zcrn_mat_style){
        {0.14f, 0.15f, 0.17f, 1.0f}, wet_r, 0.02f, 0.0f, ZCRN_MAT_WET_ASPHALT
    };
}

enum zcontract_err zcrn_generate_city_roads(const struct zcrn_city_cfg *cfg,
                                            struct zcrn_city_workspace *ws)
{
    /* Synthesize the primary downtown boulevard & cross-street via zroadmesh. */
    float span = cfg->block_size_m * 2.0f + cfg->road_width_m * 2.0f;
    float mid = cfg->block_size_m + cfg->road_width_m * 0.5f;

    zs_vec pts_ew[4] = {
        {0.0, 0.0, mid},
        {span * 0.33, 0.0, mid},
        {span * 0.66, 0.0, mid},
        {span, 0.0, mid}
    };
    zs_vec pts_ns[4] = {
        {mid, 0.0, 0.0},
        {mid, 0.0, span * 0.33},
        {mid, 0.0, span * 0.66},
        {mid, 0.0, span}
    };

    zrm_segment_desc segs[2];
    memset(segs, 0, sizeof(segs));

    segs[0].centerline = (zs_curve){
        .points = pts_ew,
        .count = 4,
        .kind = ZS_CENTRIPETAL,
        .closed = false
    };
    segs[0].edge = (struct zcity_road_edge){0, 1, (uint32_t)(span * 1000.0f), 14, 2, 1};
    segs[0].forward_lanes = 1;
    segs[0].lane_width = (double)cfg->road_width_m * 0.35;
    segs[0].shoulder_width = 0.4;
    segs[0].curb_width = 0.25;
    segs[0].curb_height = 0.16;
    segs[0].sidewalk_width = (double)cfg->sidewalk_width_m;
    segs[0].station_step = 8.0;
    segs[0].clearance = 1.0;
    segs[0].skirt_width = 0.5;
    segs[0].tunnel_height = 4.0;

    segs[1] = segs[0];
    segs[1].centerline = (zs_curve){
        .points = pts_ns,
        .count = 4,
        .kind = ZS_CENTRIPETAL,
        .closed = false
    };
    segs[1].edge.from = 2;
    segs[1].edge.to = 3;

    if (!zrm_generate_road(segs, 2, NULL, 0, NULL, &ws->road_mesh)) {
        return ZCONTRACT_CAPACITY;
    }
    return ZCONTRACT_OK;
}

static enum zcontract_err zcrn_emit_zroadmesh_slice(const struct zcrn_city_cfg *cfg,
                                                    const zrm_output *rm,
                                                    const struct zcrn_aabb *box,
                                                    struct zcrn_mesh_buf *mesh)
{
    for (size_t t = 0; t < rm->triangle_count; ++t) {
        const zrm_triangle *tri = &rm->triangles[t];
        const zrm_vertex *v0 = &rm->vertices[tri->index[0]];
        const zrm_vertex *v1 = &rm->vertices[tri->index[1]];
        const zrm_vertex *v2 = &rm->vertices[tri->index[2]];
        float cx = (float)(v0->position.x + v1->position.x + v2->position.x) * (1.0f / 3.0f);
        float cz = (float)(v0->position.z + v1->position.z + v2->position.z) * (1.0f / 3.0f);
        if (cx < box->min[0] || cx > box->max[0] || cz < box->min[2] || cz > box->max[2]) {
            continue;
        }
        struct zcrn_mat_style st = zcrn_road_surface_style(tri->kind, cfg->wetness);
        const zrm_vertex *vs[3] = {v0, v1, v2};
        uint32_t idx[3];
        for (int k = 0; k < 3; ++k) {
            float pos[3] = {(float)vs[k]->position.x, (float)vs[k]->position.y, (float)vs[k]->position.z};
            float nrm[3] = {(float)vs[k]->normal.x, (float)vs[k]->normal.y, (float)vs[k]->normal.z};
            float uv[2] = {(float)vs[k]->u, (float)vs[k]->v};
            enum zcontract_err err = zcrn_push_vertex(mesh, pos, nrm, uv, &st, &idx[k]);
            if (err != ZCONTRACT_OK) return err;
        }
        enum zcontract_err err = zcrn_push_tri(mesh, idx[0], idx[1], idx[2]);
        if (err != ZCONTRACT_OK) return err;
    }
    return ZCONTRACT_OK;
}

static enum zcontract_err zcrn_emit_streetlamp(struct zcrn_city_workspace *ws,
                                               float x, float z,
                                               bool record_anchor,
                                               struct zcrn_mesh_buf *mesh)
{
    struct zcrn_mat_style pole = {
        {0.20f, 0.22f, 0.25f, 1.0f}, 0.42f, 0.85f, 0.0f, ZCRN_MAT_STEEL_DARK
    };
    struct zcrn_mat_style bulb = {
        {1.0f, 0.82f, 0.48f, 1.0f}, 0.20f, 0.0f, 4.5f, ZCRN_MAT_HEADLIGHT_LENS
    };
    float pc[3] = {x, 3.6f, z};
    float ph[3] = {0.09f, 3.6f, 0.09f};
    enum zcontract_err err = zcrn_emit_box(mesh, pc, ph, &pole);
    if (err != ZCONTRACT_OK) return err;

    float arm_c[3] = {x + 0.75f, 7.1f, z};
    float arm_h[3] = {0.80f, 0.08f, 0.08f};
    err = zcrn_emit_box(mesh, arm_c, arm_h, &pole);
    if (err != ZCONTRACT_OK) return err;

    float lc[3] = {x + 1.40f, 6.95f, z};
    float lh[3] = {0.26f, 0.10f, 0.16f};
    err = zcrn_emit_box(mesh, lc, lh, &bulb);
    if (err != ZCONTRACT_OK) return err;

    if (record_anchor && ws->lamps && ws->lamp_count < ws->lamp_cap) {
        struct zcrn_lamp_anchor *a = &ws->lamps[ws->lamp_count++];
        a->pos[0] = lc[0];
        a->pos[1] = lc[1];
        a->pos[2] = lc[2];
        a->color[0] = 1.0f;
        a->color[1] = 0.80f;
        a->color[2] = 0.48f;
        a->intensity = 48.0f;
        a->range_m = 28.0f;
    }
    return ZCONTRACT_OK;
}

static enum zcontract_err zcrn_emit_proxies(const struct zcrn_city_cfg *cfg,
                                            uint32_t block_id,
                                            const struct zcrn_aabb *box,
                                            struct zcrn_mesh_buf *mesh)
{
    struct zcrn_mat_style car = {
        {0.24f, 0.30f, 0.42f, 1.0f}, 0.32f, 0.65f, 0.0f, ZCRN_MAT_PROXY_TRAFFIC
    };
    struct zcrn_mat_style ped = {
        {0.34f, 0.24f, 0.22f, 1.0f}, 0.86f, 0.0f, 0.0f, ZCRN_MAT_PROXY_PEDESTRIAN
    };
    float x_edge = box->min[0] + cfg->road_width_m * 0.35f;
    float z_mid = 0.5f * (box->min[2] + box->max[2]);

    uint32_t cars = (cfg->traffic_proxies + 3u) / 4u;
    for (uint32_t i = 0; i < cars; ++i) {
        float cz = z_mid - 10.0f + (float)i * 11.0f;
        float cc[3] = {x_edge, 0.72f, cz};
        float ch[3] = {0.92f, 0.68f, 2.25f};
        enum zcontract_err err = zcrn_emit_box(mesh, cc, ch, &car);
        if (err != ZCONTRACT_OK) return err;
    }

    uint32_t peds = (cfg->pedestrian_proxies + 3u) / 4u;
    float walk_x = box->min[0] + cfg->road_width_m * 0.5f + 1.1f;
    for (uint32_t i = 0; i < peds; ++i) {
        float pz = box->min[2] + 8.0f + (float)(i + block_id) * 6.5f;
        float pc[3] = {walk_x, 0.90f, pz};
        float ph[3] = {0.24f, 0.85f, 0.20f};
        enum zcontract_err err = zcrn_emit_box(mesh, pc, ph, &ped);
        if (err != ZCONTRACT_OK) return err;
    }
    return ZCONTRACT_OK;
}

enum zcontract_err zcrn_bake_block_streets(const struct zcrn_city_cfg *cfg,
                                           struct zcrn_city_workspace *ws,
                                           uint32_t block_id,
                                           const struct zcrn_aabb *block_box,
                                           enum zcrn_lod lod,
                                           struct zcrn_mesh_buf *mesh)
{
    /* Base wet-asphalt & salted sidewalk slab for this cell. */
    struct zcrn_mat_style asphalt = zcrn_road_surface_style(ZRM_ASPHALT, cfg->wetness);
    float up[3] = {0.0f, 1.0f, 0.0f};
    float p0[3] = {block_box->min[0], -0.02f, block_box->max[2]};
    float p1[3] = {block_box->max[0], -0.02f, block_box->max[2]};
    float p2[3] = {block_box->max[0], -0.02f, block_box->min[2]};
    float p3[3] = {block_box->min[0], -0.02f, block_box->min[2]};
    enum zcontract_err err = zcrn_emit_quad(mesh, p0, p1, p2, p3, up, &asphalt);
    if (err != ZCONTRACT_OK) return err;

    if (lod == ZCRN_LOD2_LOW) return ZCONTRACT_OK;

    err = zcrn_emit_zroadmesh_slice(cfg, &ws->road_mesh, block_box, mesh);
    if (err != ZCONTRACT_OK) return err;

    /* Raised snow-dusted curb & sidewalk pad around block perimeter. */
    struct zcrn_mat_style walk = zcrn_road_surface_style(ZRM_SIDEWALK, cfg->wetness);
    float pad = cfg->road_width_m * 0.5f;
    float cx = 0.5f * (block_box->min[0] + block_box->max[0]);
    float cz = 0.5f * (block_box->min[2] + block_box->max[2]);
    float hx = zcrn_clampf(0.5f * (block_box->max[0] - block_box->min[0]) - pad, 4.0f, 60.0f);
    float hz = zcrn_clampf(0.5f * (block_box->max[2] - block_box->min[2]) - pad, 4.0f, 60.0f);
    float sc[3] = {cx, 0.08f, cz};
    float sh[3] = {hx, 0.08f, hz};
    err = zcrn_emit_box(mesh, sc, sh, &walk);
    if (err != ZCONTRACT_OK) return err;

    if (lod != ZCRN_LOD0_HIGH) return ZCONTRACT_OK;

    static const float k_z_fac[6] = {-0.55f, -0.55f, 0.55f, 0.55f, 0.0f, 0.0f};
    uint32_t lamps = cfg->streetlamps_per_block > 6 ? 6 : cfg->streetlamps_per_block;
    for (uint32_t i = 0; i < lamps; ++i) {
        float sx = (i & 1u) ? (cx + hx - 0.6f) : (cx - hx + 0.6f);
        float sz = cz + hz * k_z_fac[i];
        err = zcrn_emit_streetlamp(ws, sx, sz, true, mesh);
        if (err != ZCONTRACT_OK) return err;
    }
    return zcrn_emit_proxies(cfg, block_id, block_box, mesh);
}
