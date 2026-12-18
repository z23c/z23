/* SPDX-License-Identifier: Apache-2.0 */
#include "zdecals/zdecals.h"
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    zdec_slot slots[4];
    zdec_pool pool;
    zdec_decal mark = {
        .half = {1, 1, 0.5f}, .rot.w = 1, .cos_max_angle = 0.25f,
        .depth_fade = 0.5f, .lifetime = 100, .fade_out = 20, .clusters = 1
    };
    zdec_view view = {.clusters = 1};
    size_t visible[4];
    if (!zdec_init(&pool, slots, 4) || !zdec_spawn(&pool, &mark)
        || !zdec_tick(&pool, 90) || zdec_visible(&pool, &view, visible, 4) != 1)
        return 1;
    const zdec_slot *s = &slots[visible[0]];
    const zdec_vec floor_tri[] = {{-5,-5,0}, {5,-5,0}, {0,5,0}};
    zdec_polygon polygon;
    if (!zdec_clip(&s->decal, floor_tri, 0.001f, pool.now - s->born, &polygon))
        return 1;
    printf("vertices=%zu weight=%.3f zdec_digest=%016" PRIx64 "\n",
           polygon.count, polygon.vertices[0].hit.weight, zdec_digest(&pool));
    return 0;
}
