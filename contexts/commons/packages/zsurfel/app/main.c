/* SPDX-License-Identifier: Apache-2.0 */
#include "zsurfel/zsurfel.h"
#include <inttypes.h>
#include <stdio.h>

static bool divider(zsr_vec a, zsr_vec b, void *context)
{
    (void)context;
    return (a.v[2] < 1) != (b.v[2] < 1);
}

int main(void)
{
    zsr_grid grid;
    zsr_surfel slots[2];
    uint32_t heads[5];
    zsr_disk floor = {.unit_normal = {{0,0,1}}, .radius = 1};
    zsr_disk light = {.pos = {{0,0,2}}, .unit_normal = {{0,0,-1}}, .radius = 1,
                      .albedo = {{1,1,1}}, .direct_radiance = {{5,0,0}}};
    zsr_vec open, closed;
    if (!zsr_reference() || !zsr_init(&grid, slots, 2, heads, 5, 2) ||
        zsr_place(&grid, floor, 0, 0.5) != 0 || zsr_place(&grid, light, 0, 0.5) != 1 ||
        !zsr_gather(&grid, 0.1, NULL, NULL) ||
        !zsr_query(&grid, floor.pos, floor.unit_normal, &open) ||
        !zsr_gather(&grid, 0.1, divider, NULL) ||
        !zsr_query(&grid, floor.pos, floor.unit_normal, &closed)) {
        fputs("Surfel reference or lighting update failed.\n", stderr);
        return 1;
    }
    printf("Red irradiance with divider open %.6f, closed %.6f, digest %016" PRIx64 "\n",
           open.v[0], closed.v[0], zsr_digest(&grid));
    return open.v[0] == 1 && closed.v[0] == 0 ? 0 : 1;
}
