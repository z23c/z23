/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: compare two skies, then bake and sample a small lit room. */
#include "zgi/zgi.h"

#include <inttypes.h>
#include <math.h>
#include <stdio.h>

#define RAD 0.01745329252f

static void show(const char *label, struct zgi_vec3 v)
{
    struct zgi_vec3 t = zgi_tonemap_aces(v);
    printf("%-18s hdr %.4f %.4f %.4f  display %.3f %.3f %.3f\n", label, (double)v.x, (double)v.y, (double)v.z, (double)t.x, (double)t.y,
           (double)t.z);
}

static bool sky_report(const char *name, float elevation_deg)
{
    struct zgi_sky sky;
    if (!zgi_sky_init(&sky, elevation_deg * RAD, 0))
        return false;
    printf("%s (sun %.0f degrees)\n", name, (double)elevation_deg);
    show("  zenith", zgi_sky_eval(&sky, zgi_v3(0, 1, 0)));
    show("  horizon to sun", zgi_sky_eval(&sky, zgi_v3(0, 0.05f, 1)));
    show("  fog at 2 km", zgi_aerial_fog(&sky, zgi_v3(0.1f, 0.1f, 0.1f), zgi_v3(0, 0, 1), 2000));
    return true;
}

/* A 4 by 2.5 by 4 metre room: warm lamp overhead, glowing wall at x = 0. */
static bool bake_room(struct zgi_probe_grid *g)
{
    struct zgi_vec3 lamp = {2.0f, 2.4f, 2.0f}, warm = {6.0f, 4.2f, 2.4f};
    struct zgi_patch wall = {.pos = {0, 1.2f, 2},
                             .normal = {1, 0, 0},
                             .emission = {0.2f, 1.2f, 1.6f},
                             .albedo = {0.5f, 0.5f, 0.5f},
                             .area_m2 = 3.0f};
    if (!zgi_grid_init(g, 4, 2, 4, zgi_v3(0.5f, 0.5f, 0.5f), zgi_v3(1.0f, 1.4f, 1.0f)) ||
        !zgi_grid_add_point_light(g, lamp, warm))
        return false;
    /* The wall also reflects the lamp: inverse square at its centre. */
    struct zgi_vec3 to = zgi_sub(lamp, wall.pos);
    float d2 = zgi_dot(to, to), cos_in = to.x / sqrtf(d2);
    return zgi_grid_add_patch(g, &wall, zgi_scale(warm, cos_in / d2));
}

int main(void)
{
    static struct zgi_probe_grid grid;
    if (!sky_report("noon", 58) || !sky_report("golden hour", 4) || !bake_room(&grid))
        return 1;
    printf("room irradiance, normal facing the wall\n");
    for (int i = 0; i < 4; ++i) {
        struct zgi_sh9 sh;
        char label[32];
        float x = 0.5f + (float)i;
        if (!zgi_grid_sample(&grid, zgi_v3(x, 1.2f, 2), &sh))
            return 1;
        snprintf(label, sizeof label, "  x = %.1f m", (double)x);
        show(label, zgi_sh9_eval_irradiance(&sh, zgi_v3(-1, 0, 0)));
    }
    return printf("digest %016" PRIx64 "\n", zgi_digest(&grid)) < 0;
}
