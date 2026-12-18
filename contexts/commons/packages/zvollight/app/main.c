/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zvollight/zvollight.h"

#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <time.h>

enum { NX = 16, NY = 9, NZ = 24, FRAMES = 6 };
enum { CELLS = NX * NY * NZ, PLANES = NX * NY * (NZ + 1) };

static float window_visibility(void *user, size_t light, zvl_vec3 world,
                               zvl_vec3 to_light, double distance)
{
    (void)user;
    (void)distance;
    if (light != 0 || world.z >= 16 || to_light.z <= 0) {
        return 1;
    }
    double t = (16 - world.z) / to_light.z;
    return (float)(fabs(world.x + t * to_light.x) < 1.6
                   && fabs(world.y + t * to_light.y) < 1.5);
}

static uint64_t hash_component(uint64_t hash, float value)
{
    /* Quantize subpixel floating-point noise, then serialize little endian. */
    uint32_t fixed = (uint32_t)floor(fmin(value, 4000) * 100000.0 + 0.5);
    for (unsigned byte = 0; byte < 4; ++byte) {
        hash ^= (uint8_t)(fixed >> (8 * byte));
        hash *= UINT64_C(1099511628211);
    }
    return hash;
}

static uint64_t hash_frame(uint64_t hash, const zvl_rgba *volume)
{
    for (size_t i = 0; i < PLANES; ++i) {
        for (size_t c = 0; c < 3; ++c) {
            hash = hash_component(hash, volume[i].rgb[c]);
        }
        hash = hash_component(hash, volume[i].a);
    }
    return hash;
}

static bool monotone(const zvl_rgba *volume)
{
    const size_t stride = NX * NY;
    for (size_t xy = 0; xy < stride; ++xy) {
        float previous = 1;
        for (size_t z = 0; z <= NZ; ++z) {
            float t = volume[z * stride + xy].a;
            if (!(t > 0 && t <= previous)) {
                return false;
            }
            previous = t;
        }
    }
    return true;
}

static bool phase_contrast(const zvl_grid *grid, zvl_scene scene,
                           zvl_light sun, zvl_frame_buffers buffers,
                           float *toward, float *away)
{
    scene.lights = &sun;
    scene.light_count = 1;
    scene.visibility = NULL;
    zvl_rgba sample;
    if (!zvl_step_frame(grid, &scene, 0, NULL, 1, buffers)
        || !zvl_sample_volume(grid, buffers.integrated, PLANES, 0.5, 0.5, 14, &sample)) {
        return false;
    }
    *toward = sample.rgb[0];
    sun.direction.z = 1;
    if (!zvl_step_frame(grid, &scene, 0, NULL, 1, buffers)
        || !zvl_sample_volume(grid, buffers.integrated, PLANES, 0.5, 0.5, 14, &sample)) {
        return false;
    }
    *away = sample.rgb[0];
    return *toward > 10 * *away && *away > 0;
}

int main(void)
{
    const zvl_grid grid = {
        NX, NY, NZ, {0, 0, 0}, {1, 0, 0}, {0, 1, 0}, {0, 0, 1},
        0.75f, 0.422f, 0.5f, 14
    };
    const zvl_light lights[] = {
        {.type = ZVL_DIRECTIONAL, .rgb = {2, 1.9f, 1.7f}, .direction = {0, 0, -1}},
        {.type = ZVL_POINT, .rgb = {1.1f, 0.46f, 0.15f},
         .position = {3, -1, 7}, .range = 5}
    };
    const zvl_scene scene = {
        .height_fog = {{0.16f, {0.88f, 0.9f, 0.95f}}, 0, 0.15f},
        .lights = lights, .light_count = 2, .anisotropy = 0.75f,
        .visibility = window_visibility
    };
    zvl_rgba raw[CELLS], filtered[2][CELLS], integrated[PLANES];
    zvl_frame_buffers buffers = {raw, filtered[0], integrated, CELLS, CELLS, PLANES};
    zvl_history history = {.capacity = CELLS, .grid = grid};
    uint64_t digest = UINT64_C(14695981039346656037);
    double frame_ms = 0;
    for (uint32_t frame = 0; frame < FRAMES; ++frame) {
        buffers.filtered = filtered[frame % 2];
        clock_t start = clock();
        if (!zvl_step_frame(&grid, &scene, frame, frame ? &history : NULL,
                            0.22f, buffers)) {
            fprintf(stderr, "frame %" PRIu32 " failed\n", frame);
            return 1;
        }
        clock_t end = clock();
        if (start == (clock_t)-1 || end == (clock_t)-1 || end < start) {
            fputs("frame timer unavailable\n", stderr);
            return 1;
        }
        frame_ms += 1000.0 * ((double)end - (double)start) / CLOCKS_PER_SEC;
        if (!monotone(integrated)) {
            fputs("non-monotonic transmittance\n", stderr);
            return 1;
        }
        history.cells = buffers.filtered;
        digest = hash_frame(digest, integrated);
    }

    zvl_rgba shaft, shadow;
    if (!zvl_sample_volume(&grid, integrated, PLANES, 0.5, 0.5, 14, &shaft)
        || !zvl_sample_volume(&grid, integrated, PLANES, 0.85, 0.5, 14, &shadow)
        || shaft.rgb[0] <= 3 * shadow.rgb[0] + 0.1f) {
        fputs("insufficient window shaft contrast\n", stderr);
        return 1;
    }
    float toward, away;
    if (!phase_contrast(&grid, scene, lights[0], buffers, &toward, &away)) {
        fputs("insufficient anisotropic phase contrast\n", stderr);
        return 1;
    }
    printf("shaft %.6f shadow %.6f | toward sun %.6f away %.6f\n",
           (double)shaft.rgb[0], (double)shadow.rgb[0], (double)toward, (double)away);
    printf("FNV-1a %016" PRIx64 " | %.3f ms/frame (CPU, %d frames)\n",
           digest, frame_ms / FRAMES, FRAMES);
    return 0;
}
