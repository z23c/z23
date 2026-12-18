/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZMC_FIXTURE_H
#define ZMC_FIXTURE_H

#include "zmeshcook/zmeshcook.h"
#include <math.h>
#include <stdio.h>

enum { SIDE = 40, VERTICES = (SIDE+1)*(SIDE+1), TRIANGLES = 2*SIDE*SIDE,
       CLUSTERS = 1024, GROUPS = 512, BUDGET = 2048 };

static struct zmc_scratch scratch;
static struct zmc_cluster clusters[CLUSTERS];
static struct zmc_group groups[GROUPS];
static struct zmsh_vec3 positions[VERTICES];
static uint32_t indices[3*TRIANGLES];
static uint8_t page_buffer[BUDGET];
static struct zmc_hierarchy mesh = {
    .clusters = clusters, .groups = groups, .cluster_capacity = CLUSTERS, .group_capacity = GROUPS
};

static void grid(unsigned width, uint32_t tile, bool flat)
{
    unsigned n = width+1, at = 0;
    for (unsigned y = 0; y < n; ++y) {
        for (unsigned x = 0; x < n; ++x) {
            uint32_t wx = tile*width+x;
            unsigned h = (wx*wx + 3*y*y + 7*wx*y) % 31;
            positions[y*n+x] = (struct zmsh_vec3){(float)wx, (float)y, flat ? 0 : (float)h/128};
        }
    }
    for (unsigned y = 0; y < width; ++y) {
        for (unsigned x = 0; x < width; ++x) {
            uint32_t a = y*n+x, b = a+1, c = a+n, d = c+1;
            indices[at++] = a;
            indices[at++] = b;
            indices[at++] = c;
            indices[at++] = b;
            indices[at++] = d;
            indices[at++] = c;
        }
    }
}

static bool cook_grid(unsigned width, const uint8_t *locks)
{
    struct zmc_mesh input = {positions, indices, (width+1)*(width+1), 2*width*width, locks};
    return zmc_cook_hierarchy(&input, &scratch, &mesh);
}

static bool cook_tile(unsigned width, uint32_t tile, bool flat)
{
    grid(width, tile, flat);
    return cook_grid(width, NULL);
}

static uint64_t digest_step(uint64_t h, const uint8_t *digest)
{
    for (unsigned i = 0; i < ZMC_DIGEST_BYTES; ++i) h = (h ^ digest[i])*UINT64_C(1099511628211);
    return h;
}

#endif
