#include "zradcache/zradcache.h"
#include <stdio.h>

int main(void)
{
    zradcache cache;
    zradcache_cell cells[16];
    zradcache_point point = {.normal = {0, 1, 0}, .distance = 4};
    float field[8] = {2, 2, 2, 2, 2, 2, 2, 2};
    if (!zradcache_init(&cache, cells, 16, 1, 4, 64)) return 1;
    for (unsigned i = 0; i < 16; ++i)
        if (!zradcache_update(&cache, point, field)) return 1;
    zradcache_result r = zradcache_read(&cache, point, 1);
    if (!r.hit) return 1;
    printf("level %u  irradiance %.8f  cube flux %.8f  reference %.8f\n",
           r.cell.key.lod, r.irradiance, 6 * r.irradiance, zradcache_box_flux(1, 2));
    return 0;
}
