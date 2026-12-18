/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zdecal/zdecal.h"

#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    const struct zdc_projector p = {
        .right = {1,0,0}, .up = {0,1,0}, .forward = {0,0,-1},
        .half_extents = {1,1,0.25f}, .min_normal_dot = 0.5f, .normal_bias = 0.01f
    };
    const struct zdc_tri wall[] = {
        {{{-2,-2,0}, {2,-2,0}, {2,2,0}}},
        {{{-2,-2,0}, {2,2,0}, {-2,2,0}}}
    };
    struct zdc_vert verts[42];
    struct zdc_pool pool;
    struct zdc_instance items[2];
    uint32_t count, id, active;
    if (!zdc_project_mesh(&p, wall, 2, verts, 42, &count) ||
        !zdc_pool_init(&pool, items, 2) || !zdc_pool_spawn(&pool, 7, &p, 4, 2, &id))
        return 1;
    printf("Decal %" PRIu32 " projected onto %" PRIu32 " triangles\n", id, count / 3);
    for (uint32_t i = 0; i < count; ++i)
        printf("  (%g, %g, %g) UV (%g, %g)\n", verts[i].pos.x, verts[i].pos.y,
               verts[i].pos.z, verts[i].u, verts[i].v);
    for (int t = 0; t <= 4; ++t) {
        if (!zdc_pool_step(&pool, t ? 1 : 0, &active))
            return 1;
        printf("%ds active=%" PRIu32 " opacity=%.1f\n", t, active,
               zdc_instance_opacity(items));
    }
    return 0;
}
