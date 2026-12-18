/* SPDX-License-Identifier: Apache-2.0 */
#include <zlightmap/zlightmap.h>
#include <inttypes.h>
#include <stdio.h>
int main(void)
{
    zlm_vec up = {0, 0, 1}, down = {0, 0, -1};
    zlm_triangle mesh[] = {
        {.vertex = {{{0, 0, 0}, up, 0, 0}, {{1, 0, 0}, up, 1, 0}, {{0, 1, 0}, up, 0, 1}}},
        {.vertex = {{{0, 0, 1}, down, 0, 0}, {{0, 1, 1}, down, 0, 0}, {{1, 0, 1}, down, 0, 0}},
         .emission = {8, 4, 2}}};
    zlm_sum sum[4];
    zlm_pixel pixels[4];
    zlm_buffer out = {{2, 2, 0, 0, 2, 2}, sum, 4};
    if (!zlm_bake((zlm_scene){mesh, 2}, (zlm_job){7, 0, 1024, 3}, out) ||
        !zlm_resolve(out, pixels, 4) || !zlm_dilate_gutters(out.tile, pixels, 4, 1)) {
        fputs("lightmap bake failed\n", stderr);
        return 1;
    }
    zlm_vec v = pixels[0].rgb;
    printf("E/pi %.6f %.6f %.6f digest %016" PRIx64 "\n", v.x, v.y, v.z, zlm_digest(out));
    return v.x > 0 && pixels[3].valid ? 0 : 1;
}
