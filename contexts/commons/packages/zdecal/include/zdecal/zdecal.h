/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZDECAL_H
#define ZDECAL_H

#include <stdint.h>

struct zdc_vec3 { float x, y, z; };
struct zdc_tri { struct zdc_vec3 v[3]; };
struct zdc_vert {
    struct zdc_vec3 pos, normal;
    float u, v;
};

struct zdc_projector {
    struct zdc_vec3 center, right, up, forward;
    float half_extents[3];
    float min_normal_dot;
    float normal_bias;
};

struct zdc_instance {
    uint32_t decal_id, material_id;
    struct zdc_projector proj;
    float age_s, lifetime_s, fade_s;
    bool active;
};

struct zdc_pool {
    struct zdc_instance *items;
    uint32_t cap, next_slot, next_id;
};

/* Triangle list in world space. UV axes follow right and up. */
bool zdc_project_mesh(const struct zdc_projector *proj, const struct zdc_tri *tris,
                      uint32_t tri_count, struct zdc_vert *out_verts,
                      uint32_t vert_cap, uint32_t *out_vert_count);

bool zdc_pool_init(struct zdc_pool *pool, struct zdc_instance *items, uint32_t cap);
bool zdc_pool_spawn(struct zdc_pool *pool, uint32_t material_id,
                    const struct zdc_projector *proj, float lifetime_s,
                    float fade_s, uint32_t *out_id);
bool zdc_pool_step(struct zdc_pool *pool, float dt_s, uint32_t *out_active_count);
float zdc_instance_opacity(const struct zdc_instance *inst);

#endif
