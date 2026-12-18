/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include <zterrainclip/zterrainclip.h>
#include <stdio.h>

enum { GRID = 31, SIDE = GRID - 1, LEVELS = 11, STEPS = 240, CAP = GRID * GRID * LEVELS };
static struct zterrainclip_sample resident[CAP], scratch[CAP];
static struct zterrainclip_vertex vertices[GRID * GRID];
static uint32_t indices[6 * SIDE * SIDE];

static double hills(double x, double z, void *context)
{
    (void)context;
    double u = x / 4096, v = z / 4096;
    return 12 + 3 * u * u + 2 * v * v + u * v;
}

int main(void)
{
    struct zterrainclip clip;
    const struct zterrainclip_config config = {GRID, LEVELS, 1};
    struct zcontract_vec3d camera = {-7500, 42, -7500};
    struct zterrainclip_updates updates;
    enum zcontract_err error = zterrainclip_init(&clip, config, camera, hills, NULL,
                                                 resident, CAP, scratch, CAP, &updates);
    size_t touched = 0;
    struct zterrainclip_surface ground;
    if (error != ZCONTRACT_OK) {
        fprintf(stderr, "terrain initialization failed (%d)\n", (int)error);
        return 1;
    }
    for (unsigned step = 1; step <= STEPS; ++step) {
        camera.x = camera.z = -7500 + 15000.0 * step / STEPS;
        error = zterrainclip_update(&clip, camera, scratch, CAP, &updates);
        if (error == ZCONTRACT_OK)
            error = zterrainclip_sample_height(&clip, camera.x, camera.z, &ground);
        if (error != ZCONTRACT_OK) {
            fprintf(stderr, "terrain flight failed at step %u (%d)\n", step, (int)error);
            return 1;
        }
        touched += updates.samples_updated;
    }
    struct zterrainclip_block blocks[ZTERRAINCLIP_MAX_BLOCKS];
    struct zterrainclip_visibility visible;
    const struct zterrainclip_frustum frustum = {.planes = {{1, 0, 0, 0}}, .count = 1};
    error = zterrainclip_blocks(&clip, &frustum, blocks, ZTERRAINCLIP_MAX_BLOCKS, &visible);
    if (error != ZCONTRACT_OK || !visible.visible_blocks) {
        fprintf(stderr, "terrain culling failed (%d)\n", (int)error);
        return 1;
    }
    size_t index_count;
    error = zterrainclip_extract(&clip, blocks[0], vertices, GRID * GRID,
                                 indices, 6 * SIDE * SIDE, &index_count);
    if (error != ZCONTRACT_OK) {
        fprintf(stderr, "terrain mesh extraction failed (%d)\n", (int)error);
        return 1;
    }
    printf("levels=%d steps=%d samples_updated=%zu full_refresh_samples=%zu\n",
           LEVELS, STEPS, touched, (size_t)STEPS * CAP);
    printf("ground=%.3f m clearance=%.3f m visible_blocks=%zu/%zu first_block_triangles=%zu\n",
           ground.height, camera.y - ground.height, visible.visible_blocks, visible.total_blocks,
           index_count / 3);
    return 0;
}
