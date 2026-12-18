/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZCRN_INTERNAL_H
#define ZCRN_INTERNAL_H

#include "zcityrender/zcityrender.h"
#include <math.h>
#include <string.h>

struct zcrn_mat_style {
    float rgba[4];
    float roughness;
    float metallic;
    float emissive;
    enum zcrn_material_id mat_id;
};

static inline float zcrn_clampf(float v, float lo, float hi)
{
    if (!(v >= lo)) return lo;
    if (v > hi) return hi;
    return v;
}

static inline uint64_t zcrn_hash_u64(uint64_t x)
{
    x += UINT64_C(0x9e3779b97f4a7c15);
    x = (x ^ (x >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    x = (x ^ (x >> 27)) * UINT64_C(0x94d049bb133111eb);
    return x ^ (x >> 31);
}

static inline float zcrn_hash_01(uint64_t seed, uint64_t salt)
{
    return (float)(zcrn_hash_u64(seed ^ salt) >> 40) * (1.0f / 16777216.0f);
}

void zcrn_aabb_empty(struct zcrn_aabb *box);
void zcrn_aabb_expand(struct zcrn_aabb *box, const float p[3]);
void zcrn_aabb_merge(struct zcrn_aabb *dst, const struct zcrn_aabb *src);

enum zcontract_err zcrn_push_vertex(struct zcrn_mesh_buf *mesh,
                                    const float pos[3],
                                    const float normal[3],
                                    const float uv[2],
                                    const struct zcrn_mat_style *style,
                                    uint32_t *out_idx);

enum zcontract_err zcrn_push_tri(struct zcrn_mesh_buf *mesh,
                                 uint32_t i0, uint32_t i1, uint32_t i2);

enum zcontract_err zcrn_emit_quad(struct zcrn_mesh_buf *mesh,
                                  const float p0[3], const float p1[3],
                                  const float p2[3], const float p3[3],
                                  const float normal[3],
                                  const struct zcrn_mat_style *style);

enum zcontract_err zcrn_emit_box(struct zcrn_mesh_buf *mesh,
                                 const float center[3],
                                 const float half_ext[3],
                                 const struct zcrn_mat_style *style);

enum zcontract_err zcrn_emit_xform_box(struct zcrn_mesh_buf *mesh,
                                       const float mat[16],
                                       const float half_ext[3],
                                       const struct zcrn_mat_style *style);

enum zcontract_err zcrn_bake_block_buildings(const struct zcrn_city_cfg *cfg,
                                             const struct zcity_layout *layout,
                                             uint32_t block_id,
                                             enum zcrn_lod lod,
                                             struct zcrn_mesh_buf *mesh);

enum zcontract_err zcrn_generate_city_roads(const struct zcrn_city_cfg *cfg,
                                            struct zcrn_city_workspace *ws);

enum zcontract_err zcrn_bake_block_streets(const struct zcrn_city_cfg *cfg,
                                           struct zcrn_city_workspace *ws,
                                           uint32_t block_id,
                                           const struct zcrn_aabb *block_box,
                                           enum zcrn_lod lod,
                                           struct zcrn_mesh_buf *mesh);

#endif
