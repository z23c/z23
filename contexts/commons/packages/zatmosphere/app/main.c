/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zatmosphere/zatmosphere.h"

#include <stdio.h>

int main(void)
{
    struct zatm_planet_cfg earth;
    zatm_earth_default(&earth);
    struct zatm_vec3 eye = {0, earth.planet_radius_m + 2, 0};
    struct zatm_vec3 up = {0, 1, 0}, sun = {1, 2, 0}, origin = {0};
    struct zatm_fog_cfg fog = {0.001f, 0.002f, 0, {0.6f, 0.7f, 0.9f}, 1};
    struct zatm_cloud_cfg cloud = {1500, 2500, 0.9f, 0.003f, 0, 0, 42};
    float sky[3], t[3], scene[3] = {0.2f, 0.3f, 0.1f}, beer, powder;
    if (!zatm_eval_sky(&earth, eye, up, sun, 48, 24, sky, t)
        || !zatm_apply_height_fog(&fog, origin, (struct zatm_vec3){1000, 0, 0}, scene, scene)
        || !zatm_sample_cloud_layer(&cloud, origin, up, &beer, &powder)) return 1;
    printf("Zenith RGB %.6f %.6f %.6f   transmission %.6f %.6f %.6f\n",
           sky[0], sky[1], sky[2], t[0], t[1], t[2]);
    printf("Fogged terrain RGB %.6f %.6f %.6f\n", scene[0], scene[1], scene[2]);
    printf("Cloud transmission %.6f   inscatter %.6f\n", beer, powder);
    return 0;
}
