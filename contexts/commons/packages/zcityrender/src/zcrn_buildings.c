/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcrn_internal.h"
#include <math.h>

static struct zcrn_mat_style zcrn_facade_style(uint64_t seed, uint32_t bid)
{
    float tint = zcrn_hash_01(seed, (uint64_t)bid * 131u + 7u);
    if (tint < 0.45f) {
        return (struct zcrn_mat_style){
            {0.52f + 0.12f * tint, 0.25f + 0.08f * tint, 0.20f, 1.0f},
            0.84f, 0.02f, 0.0f, ZCRN_MAT_BRICK
        };
    }
    return (struct zcrn_mat_style){
        {0.56f + 0.14f * tint, 0.55f + 0.12f * tint, 0.52f + 0.10f * tint, 1.0f},
        0.78f, 0.04f, 0.0f, ZCRN_MAT_STONE
    };
}

static enum zcontract_err zcrn_emit_pitched_snow_roof(struct zcrn_mesh_buf *mesh,
                                                      float cx, float cz,
                                                      float hx, float hz,
                                                      float base_y,
                                                      float ridge_h,
                                                      float snow_depth)
{
    struct zcrn_mat_style snow = {
        {0.92f, 0.95f, 0.98f, 1.0f}, 0.88f, 0.0f, 0.0f, ZCRN_MAT_SNOW_PACK
    };
    float y0 = base_y + snow_depth * 0.5f;
    float y1 = base_y + ridge_h + snow_depth;
    float len = sqrtf(hz * hz + ridge_h * ridge_h);
    float ny = hz / (len + 1e-5f);
    float nz = ridge_h / (len + 1e-5f);

    float p0[3] = {cx - hx, y0, cz + hz};
    float p1[3] = {cx + hx, y0, cz + hz};
    float p2[3] = {cx + hx, y1, cz};
    float p3[3] = {cx - hx, y1, cz};
    float n_south[3] = {0.0f, ny, nz};
    enum zcontract_err err = zcrn_emit_quad(mesh, p0, p1, p2, p3, n_south, &snow);
    if (err != ZCONTRACT_OK) return err;

    float q0[3] = {cx + hx, y0, cz - hz};
    float q1[3] = {cx - hx, y0, cz - hz};
    float q2[3] = {cx - hx, y1, cz};
    float q3[3] = {cx + hx, y1, cz};
    float n_north[3] = {0.0f, ny, -nz};
    return zcrn_emit_quad(mesh, q0, q1, q2, q3, n_north, &snow);
}

static enum zcontract_err zcrn_emit_parapet_roof(struct zcrn_mesh_buf *mesh,
                                                 float cx, float cz,
                                                 float hx, float hz,
                                                 float top_y,
                                                 float snow_depth)
{
    struct zcrn_mat_style cornice = {
        {0.68f, 0.67f, 0.65f, 1.0f}, 0.74f, 0.05f, 0.0f, ZCRN_MAT_CORNICE
    };
    struct zcrn_mat_style snow = {
        {0.92f, 0.95f, 0.98f, 1.0f}, 0.88f, 0.0f, 0.0f, ZCRN_MAT_SNOW_PACK
    };
    float cornice_c[3] = {cx, top_y + 0.35f, cz};
    float cornice_h[3] = {hx + 0.25f, 0.35f, hz + 0.25f};
    enum zcontract_err err = zcrn_emit_box(mesh, cornice_c, cornice_h, &cornice);
    if (err != ZCONTRACT_OK) return err;

    float cap_h = 0.14f + snow_depth * 0.65f;
    float snow_c[3] = {cx, top_y + 0.70f + cap_h * 0.5f, cz};
    float snow_he[3] = {hx + 0.12f, cap_h * 0.5f, hz + 0.12f};
    return zcrn_emit_box(mesh, snow_c, snow_he, &snow);
}

static enum zcontract_err zcrn_emit_storefront_bay(struct zcrn_mesh_buf *mesh,
                                                   float cx, float cz,
                                                   float hx, float hz,
                                                   float ground_h)
{
    struct zcrn_mat_style glass = {
        {1.0f, 0.84f, 0.56f, 1.0f}, 0.16f, 0.08f, 1.65f, ZCRN_MAT_STOREFRONT_GLASS
    };
    struct zcrn_mat_style awning = {
        {0.18f, 0.24f, 0.34f, 1.0f}, 0.72f, 0.10f, 0.0f, ZCRN_MAT_CORNICE
    };
    /* Recessed illuminated storefront glass panels on front (+Z) and back (-Z). */
    float wy0 = 0.45f;
    float wy1 = ground_h - 0.55f;
    float bw = hx * 0.74f;
    float zf = cz + hz + 0.03f;
    float zb = cz - hz - 0.03f;

    float f0[3] = {cx - bw, wy0, zf};
    float f1[3] = {cx + bw, wy0, zf};
    float f2[3] = {cx + bw, wy1, zf};
    float f3[3] = {cx - bw, wy1, zf};
    float nf[3] = {0.0f, 0.0f, 1.0f};
    enum zcontract_err err = zcrn_emit_quad(mesh, f0, f1, f2, f3, nf, &glass);
    if (err != ZCONTRACT_OK) return err;

    float b0[3] = {cx + bw, wy0, zb};
    float b1[3] = {cx - bw, wy0, zb};
    float b2[3] = {cx - bw, wy1, zb};
    float b3[3] = {cx + bw, wy1, zb};
    float nb[3] = {0.0f, 0.0f, -1.0f};
    err = zcrn_emit_quad(mesh, b0, b1, b2, b3, nb, &glass);
    if (err != ZCONTRACT_OK) return err;

    /* Protruding storefront lintel/awning ledge with snow lip. */
    float ac[3] = {cx, ground_h, cz + hz + 0.35f};
    float ah[3] = {bw + 0.3f, 0.16f, 0.38f};
    return zcrn_emit_box(mesh, ac, ah, &awning);
}

static enum zcontract_err zcrn_emit_upper_windows(struct zcrn_mesh_buf *mesh,
                                                  uint64_t seed, uint32_t bid,
                                                  float cx, float cz,
                                                  float hx, float hz,
                                                  uint32_t floors,
                                                  float story_h)
{
    struct zcrn_mat_style lit = {
        {1.0f, 0.88f, 0.64f, 1.0f}, 0.22f, 0.05f, 1.15f, ZCRN_MAT_WINDOW_LIT
    };
    struct zcrn_mat_style dark = {
        {0.14f, 0.18f, 0.24f, 1.0f}, 0.18f, 0.12f, 0.04f, ZCRN_MAT_STOREFRONT_GLASS
    };
    struct zcrn_mat_style trim = {
        {0.66f, 0.65f, 0.62f, 1.0f}, 0.76f, 0.04f, 0.0f, ZCRN_MAT_CORNICE
    };

    uint32_t bays = (uint32_t)zcrn_clampf(hx * 0.55f, 2.0f, 4.0f);
    float bay_span = (2.0f * hx * 0.80f) / (float)bays;
    float x0 = cx - hx * 0.80f;

    for (uint32_t fl = 1; fl < floors && fl < 6; ++fl) {
        float y_bot = (float)fl * story_h + 0.85f;
        float y_top = y_bot + story_h * 0.48f;
        /* Horizontal floor stringcourse molding. */
        float sc_c[3] = {cx, (float)fl * story_h, cz};
        float sc_h[3] = {hx + 0.10f, 0.10f, hz + 0.10f};
        enum zcontract_err err = zcrn_emit_box(mesh, sc_c, sc_h, &trim);
        if (err != ZCONTRACT_OK) return err;

        for (uint32_t k = 0; k < bays; ++k) {
            float wx0 = x0 + ((float)k + 0.22f) * bay_span;
            float wx1 = x0 + ((float)k + 0.78f) * bay_span;
            bool is_lit = zcrn_hash_01(seed, ((uint64_t)bid << 12) + fl * 17u + k) > 0.42f;
            const struct zcrn_mat_style *st = is_lit ? &lit : &dark;
            float zf = cz + hz + 0.04f;
            float p0[3] = {wx0, y_bot, zf};
            float p1[3] = {wx1, y_bot, zf};
            float p2[3] = {wx1, y_top, zf};
            float p3[3] = {wx0, y_top, zf};
            float nf[3] = {0.0f, 0.0f, 1.0f};
            err = zcrn_emit_quad(mesh, p0, p1, p2, p3, nf, st);
            if (err != ZCONTRACT_OK) return err;
        }
    }
    return ZCONTRACT_OK;
}

static enum zcontract_err zcrn_bake_one_building(const struct zcrn_city_cfg *cfg,
                                                 const struct zcity_building *b,
                                                 uint32_t bid,
                                                 enum zcrn_lod lod,
                                                 float story_h,
                                                 struct zcrn_mesh_buf *mesh)
{
    float x0 = (float)b->min_x * 0.001f;
    float x1 = (float)b->max_x * 0.001f;
    float z0 = (float)b->min_z * 0.001f;
    float z1 = (float)b->max_z * 0.001f;
    float cx = 0.5f * (x0 + x1);
    float cz = 0.5f * (z0 + z1);
    float hx = zcrn_clampf(0.5f * (x1 - x0) - 0.4f, 2.2f, 14.0f);
    float hz = zcrn_clampf(0.5f * (z1 - z0) - 0.4f, 2.2f, 14.0f);

    uint32_t floors = b->floors < 2 ? 2 : (b->floors > 6 ? 6 : b->floors);
    float total_h = (float)floors * story_h;
    struct zcrn_mat_style facade = zcrn_facade_style(cfg->seed, bid);

    float body_c[3] = {cx, total_h * 0.5f, cz};
    float body_h[3] = {hx, total_h * 0.5f, hz};
    enum zcontract_err err = zcrn_emit_box(mesh, body_c, body_h, &facade);
    if (err != ZCONTRACT_OK) return err;

    if (lod == ZCRN_LOD2_LOW) {
        return ZCONTRACT_OK;
    }

    bool pitched = (bid % 3u) == 0u && floors <= 3;
    if (pitched) {
        err = zcrn_emit_pitched_snow_roof(mesh, cx, cz, hx + 0.2f, hz + 0.2f,
                                          total_h, 2.4f, cfg->snow_depth_m);
    } else {
        err = zcrn_emit_parapet_roof(mesh, cx, cz, hx, hz, total_h, cfg->snow_depth_m);
    }
    if (err != ZCONTRACT_OK) return err;

    if (lod == ZCRN_LOD1_MEDIUM) {
        return ZCONTRACT_OK;
    }

    err = zcrn_emit_storefront_bay(mesh, cx, cz, hx, hz, story_h);
    if (err != ZCONTRACT_OK) return err;
    return zcrn_emit_upper_windows(mesh, cfg->seed, bid, cx, cz, hx, hz, floors, story_h);
}

enum zcontract_err zcrn_bake_block_buildings(const struct zcrn_city_cfg *cfg,
                                             const struct zcity_layout *layout,
                                             uint32_t block_id,
                                             enum zcrn_lod lod,
                                             struct zcrn_mesh_buf *mesh)
{
    /* Use zbuilding stair solver to validate architectural floor-to-floor rhythm. */
    struct zbld_stair stair;
    float story_h = 3.4f;
    if (zbld_solve_stair(3.4, 0.25, &stair) && stair.steps > 0) {
        story_h = (float)((double)stair.steps * stair.riser);
    }

    const struct zcity_plan *plan = &layout->plan;
    for (uint32_t i = 0; i < plan->building_count; ++i) {
        if (plan->buildings[i].block_id != block_id) continue;
        enum zcontract_err err = zcrn_bake_one_building(
            cfg, &plan->buildings[i], i, lod, story_h, mesh);
        if (err != ZCONTRACT_OK) return err;
    }
    return ZCONTRACT_OK;
}
