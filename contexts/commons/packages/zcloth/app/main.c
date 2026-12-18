/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcloth/zcloth.h"

#include <stdio.h>

enum { cols = 10, rows = 12, count = cols*rows };

static struct zcl_vec3 pos[count], prev[count], vel[count], rest[count];
static struct zcl_dist_constraint links[6*count];
static uint8_t torn[6*count];
static float weights[count];
static uint32_t tris[6*count], cell_start[257], entries[count];

static int hang(struct zcl_cloth *cloth, float mass, float bend)
{
    if (!zcl_cloth_init_grid(cloth, cols, rows, 0.1f, mass, 1e-6f, bend,
                             pos, prev, vel, weights, links, 6*count))
        return 1;
    for (unsigned i = 0; i < cols; ++i)
        if (!zcl_cloth_pin(cloth, i, true, 0))
            return 1;
    return 0;
}

static int particle_wind(void)
{
    struct zcl_cloth cloth;
    struct zcl_vec3 lo, hi;
    if (hang(&cloth, 1, 0.001f))
        return 1;
    cloth.wind[0] = 8;
    cloth.wind[2] = 6;
    for (int frame = 1; frame <= 180; ++frame) {
        if (!zcl_cloth_step(&cloth, NULL, 0, 1.0f/60, 4, 8))
            return 1;
        if (frame % 60 == 0) {
            if (!zcl_cloth_compute_bounds(&cloth, &lo, &hi))
                return 1;
            printf("%d s  bottom left (% .4f, % .4f, % .4f)  height %.4f\n",
                   frame/60, pos[count-cols].x, pos[count-cols].y, pos[count-cols].z,
                   hi.y-lo.y);
        }
    }
    return 0;
}

/* A light cape with triangle aerodynamics, self contact and tearable seams. */
static int cape(void)
{
    struct zcl_cloth cloth;
    uint32_t tri_count;
    if (hang(&cloth, 0.002f, 0.05f) ||
        !zcl_cloth_grid_triangles(cols, rows, tris, 2*count, &tri_count))
        return 1;
    for (unsigned i = 0; i < count; ++i)
        rest[i] = pos[i];
    struct zcl_aero aero = {.tris=tris, .tri_count=tri_count, .wind={2,0,14},
        .air_density=1.2f, .drag=1.2f, .lift=0.8f};
    struct zcl_selfcol self = {.min_thickness=0.07f, .friction=0.2f, .rest_pos=rest,
        .cell_start=cell_start, .table_size=256, .entries=entries, .iterations=2};
    struct zcl_tear_report report = {0};
    struct zcl_cloth_advanced adv = {.aero=&aero, .selfcol=&self,
        .tear_threshold=1.6f, .tear_report=&report, .torn_flags=torn};
    for (int frame = 1; frame <= 180; ++frame) {
        if (!zcl_cloth_step_advanced(&cloth, &adv, NULL, 0, 1.0f/60, 4, 8))
            return 1;
        if (frame % 60 == 0)
            printf("cape %d s  bottom left (% .4f, % .4f, % .4f)  torn %u\n",
                   frame/60, pos[count-cols].x, pos[count-cols].y, pos[count-cols].z,
                   report.torn_total);
    }
    return 0;
}

int main(void)
{
    return particle_wind() || cape();
}
