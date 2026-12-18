// SPDX-License-Identifier: Apache-2.0
#include "zrestir/zrestir.h"
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    static zrs_light lights[ZRS_MAX_LIGHTS];
    uint64_t rng = 518;
    zrs_surface s = {.normal = {0, 0, 1}, .depth = 1, .diffuse = 1};
    zrs_scene scene = {lights, ZRS_MAX_LIGHTS};
    for (uint32_t i = 0; i < scene.count; ++i)
        lights[i] = (zrs_light){{zrs_random(&rng), zrs_random(&rng), 2}, 1 + i % 17};
    zrs_pixel pixels[9];
    for (int i = 0; i < 9; ++i) {
        s.pos.x = 0.01 * i;
        pixels[i] = (zrs_pixel){s, zrs_di_initial(s, scene, 16, &rng)};
    }
    zrs_frame frame = {pixels, 3, 3, scene};
    zrs_pixel p = pixels[4];
    zrs_di_spatial(&p, frame, 1, 1, 1, &rng);
    zrs_sample hit = {.sample_pos = {0, 0, 1}, .sample_normal = {0, 0, -1}, .radiance = 2};
    zrs_reservoir gi = zrs_gi_initial(p.surface, hit, 0.25);
    printf("lights=%u direct=%.6f indirect=%.6f digest=%016" PRIx64 "\n",
           scene.count, p.res.target * p.res.W, gi.target * gi.W, zrs_digest(&p.res));
    return !(p.res.W > 0 && gi.W > 0);
}
